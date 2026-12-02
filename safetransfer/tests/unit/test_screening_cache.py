"""Screening cache lifecycle (T-26, D-081, N2): TTL, no renewal on read, per-mode entries.

Only the internal TV3 side is covered. Who generates `screening_id` and writes the cache is T-31
(K07 stays PENDING), so nothing here assumes a Guardian output shape beyond `ClaimContext`.
"""

import threading
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from fraudweave.common.contracts import ClaimContext, Mode
from fraudweave.safetransfer import claim_providers
from fraudweave.safetransfer.claim_providers import (
    SCREENING_TTL,
    InMemoryScreeningCache,
    ResolvedClaim,
)

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
JUST_BEFORE_EXPIRY = NOW + SCREENING_TTL - timedelta(seconds=1)


def _ctx(**fields) -> ClaimContext:
    return ClaimContext(source=fields.pop("source", "discord_message"), **fields)


# --- lifecycle (no database) -------------------------------------------------------------------


def test_a_read_never_extends_the_ttl() -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    assert cache.get("scr_1", JUST_BEFORE_EXPIRY, mode="demo") is not None
    # A renewing read would have moved the expiry to JUST_BEFORE_EXPIRY + 30 minutes.
    assert cache.get("scr_1", NOW + SCREENING_TTL, mode="demo") is None


def test_an_entry_can_be_reused_within_the_ttl() -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    first = cache.get("scr_1", NOW + timedelta(minutes=1), mode="demo")
    second = cache.get("scr_1", NOW + timedelta(minutes=2), mode="demo")

    assert first == second == _ctx(claimed_org_raw="EVN-demo")


@pytest.mark.parametrize(("stored", "asked"), [("demo", "live"), ("live", "demo")])
def test_an_entry_does_not_exist_for_the_other_mode(stored: Mode, asked: Mode) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode=stored)

    assert cache.get("scr_1", NOW, mode=asked) is None


def test_a_wrong_mode_read_does_not_evict_the_valid_entry() -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    assert cache.get("scr_1", NOW, mode="live") is None
    assert cache.get("scr_1", NOW, mode="demo") is not None


def test_the_same_id_can_not_be_read_from_both_modes_at_once() -> None:
    # Overwrite semantics belong to the real writer (T-31); only the isolation is asserted here.
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")
    cache.put("scr_1", _ctx(claimed_org_raw="Quy ABC"), NOW, mode="live")

    assert (cache.get("scr_1", NOW, mode="demo") is None) != (
        cache.get("scr_1", NOW, mode="live") is None
    )


def test_mode_is_required_on_put_and_get() -> None:
    cache = InMemoryScreeningCache()

    with pytest.raises(TypeError):
        cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        cache.get("scr_1", NOW)  # type: ignore[call-arg]


def test_a_caller_can_not_change_a_stored_context() -> None:
    cache = InMemoryScreeningCache()
    original = _ctx(claimed_org_raw="EVN-demo", soft_signals=[])
    cache.put("scr_1", original, NOW, mode="demo")

    original.claimed_org_raw = "Quy ABC"  # changing the caller's object after put
    read = cache.get("scr_1", NOW, mode="demo")
    assert read is not None
    read.claimed_org_raw = "Cong an-demo"  # changing what a read returned

    stored = cache.get("scr_1", NOW, mode="demo")
    assert stored is not None and stored.claimed_org_raw == "EVN-demo"


def test_expired_entries_are_dropped_on_the_next_write() -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_old", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    cache.put("scr_new", _ctx(claimed_org_raw="EVN-demo"), NOW + SCREENING_TTL, mode="demo")

    assert list(cache._items) == ["scr_new"]  # noqa: SLF001 - bounded memory is the property


class _RecordingLookup:
    def __init__(self) -> None:
        self.modes: list[Mode] = []

    def get(self, screening_id: str, now: datetime, *, mode: Mode) -> ClaimContext | None:
        self.modes.append(mode)
        return None


@pytest.mark.parametrize("mode", ["demo", "live"])
def test_resolve_claim_passes_the_request_mode_to_the_cache(mode: Mode) -> None:
    lookup = _RecordingLookup()

    claim = claim_providers.resolve_claim(
        None,  # type: ignore[arg-type] - an unknown id with no claim_context never uses the session
        claim_context=None,
        screening_id="scr_1",
        screening=lookup,
        now=NOW,
        mode=mode,
    )

    assert lookup.modes == [mode]
    assert claim.screening_state == "invalid" and claim.org_claim == "none"


# --- through resolve_claim (database) ----------------------------------------------------------


@pytest.fixture
def session(seeded_db: Engine):
    with Session(seeded_db) as session:
        yield session


def _resolve(
    session: Session, cache: InMemoryScreeningCache, mode: Mode, **kwargs
) -> ResolvedClaim:
    return claim_providers.resolve_claim(
        session,
        claim_context=kwargs.get("claim_context"),
        screening_id=kwargs.get("screening_id", "scr_1"),
        screening=cache,
        now=kwargs.get("now", NOW),
        mode=mode,
    )


def test_a_demo_entry_asked_in_live_is_flagged_and_gives_no_claim(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    claim = _resolve(session, cache, "live")

    assert claim.screening_state == "invalid"
    assert claim.org_claim == "none" and claim.org is None and claim.source is None


def test_a_wrong_mode_entry_falls_back_to_the_claim_context(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="Cong an-demo"), NOW, mode="live")

    claim = _resolve(session, cache, "demo", claim_context=_ctx(claimed_org_raw="EVN-demo"))

    assert claim.screening_state == "invalid"
    assert (
        claim.org is not None and claim.org.org_id == "evn_demo"
    )  # the typed claim, not the cache


def test_an_entry_in_its_own_mode_is_used(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    claim = _resolve(session, cache, "demo")

    assert claim.screening_state == "valid"
    assert claim.org is not None and claim.org.org_id == "evn_demo"


# --- concurrency, capacity and observability (T-31, D-095, X8) ---------------------------------


def test_concurrent_puts_of_distinct_ids_lose_nothing() -> None:
    threads_n, per_thread = 8, 500
    cache = InMemoryScreeningCache(max_entries=threads_n * per_thread)
    barrier = threading.Barrier(threads_n)

    def writer(worker: int) -> None:
        barrier.wait()
        for i in range(per_thread):
            cache.put(
                f"scr_{worker}_{i}", _ctx(claimed_org_raw=f"org {worker}-{i}"), NOW, mode="demo"
            )

    workers = [threading.Thread(target=writer, args=(w,)) for w in range(threads_n)]
    for t in workers:
        t.start()
    for t in workers:
        t.join()

    assert len(cache) == threads_n * per_thread
    for worker in range(threads_n):
        for i in range(per_thread):
            read = cache.get(f"scr_{worker}_{i}", NOW, mode="demo")
            assert read is not None and read.claimed_org_raw == f"org {worker}-{i}"


def test_concurrent_put_and_get_of_the_same_ids_never_raise() -> None:
    cache = InMemoryScreeningCache(max_entries=50)
    barrier = threading.Barrier(4)
    errors: list[BaseException] = []

    def run(write: bool) -> None:
        barrier.wait()
        try:
            for i in range(1000):
                sid = f"scr_{i % 80}"
                if write:
                    cache.put(sid, _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")
                else:
                    cache.get(sid, NOW, mode="demo")
        except BaseException as exc:  # noqa: BLE001 - any failure is the finding
            errors.append(exc)

    workers = [threading.Thread(target=run, args=(w,)) for w in (True, False, True, False)]
    for t in workers:
        t.start()
    for t in workers:
        t.join()

    assert errors == []
    assert len(cache) <= 50


def test_len_counts_stored_entries() -> None:
    cache = InMemoryScreeningCache()
    assert len(cache) == 0
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")
    cache.put("scr_2", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="live")
    cache.put("scr_1", _ctx(claimed_org_raw="Quy ABC"), NOW, mode="demo")  # replaces, not adds
    assert len(cache) == 2


def test_default_cap_is_the_module_constant() -> None:
    assert claim_providers.MAX_SCREENING_ENTRIES == 20_000


def test_at_capacity_the_oldest_entry_is_evicted() -> None:
    cache = InMemoryScreeningCache(max_entries=3)
    for i in range(4):
        cache.put(f"scr_{i}", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    assert len(cache) == 3
    assert cache.get("scr_0", NOW, mode="demo") is None  # evicted reads as unknown
    for i in (1, 2, 3):
        assert cache.get(f"scr_{i}", NOW, mode="demo") is not None


def test_re_putting_an_id_makes_it_the_newest() -> None:
    cache = InMemoryScreeningCache(max_entries=3)
    for i in range(3):
        cache.put(f"scr_{i}", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")
    cache.put("scr_0", _ctx(claimed_org_raw="Quy ABC"), NOW, mode="demo")  # now newest

    cache.put("scr_3", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")  # evicts scr_1

    assert cache.get("scr_1", NOW, mode="demo") is None
    kept = cache.get("scr_0", NOW, mode="demo")
    assert kept is not None and kept.claimed_org_raw == "Quy ABC"
    assert len(cache) == 3


def test_expired_entries_are_purged_before_live_ones_are_evicted() -> None:
    cache = InMemoryScreeningCache(max_entries=3)
    for i in range(3):
        cache.put(f"scr_old{i}", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")
    later = NOW + SCREENING_TTL
    cache.put("scr_live", _ctx(claimed_org_raw="EVN-demo"), later, mode="demo")

    assert len(cache) == 1
    assert cache.get("scr_live", later, mode="demo") is not None


@pytest.mark.parametrize(
    "kwargs",
    [{"max_entries": 0}, {"max_entries": -1}, {"ttl": timedelta(0)}, {"ttl": -SCREENING_TTL}],
)
def test_invalid_constructor_arguments_are_rejected(kwargs) -> None:
    with pytest.raises(ValueError):
        InMemoryScreeningCache(**kwargs)
