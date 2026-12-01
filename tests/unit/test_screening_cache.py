"""Screening cache lifecycle (T-26, D-081, N2): TTL, no renewal on read, per-mode entries.

Only the internal TV3 side is covered. Who generates `screening_id` and writes the cache is T-31
(K07 stays PENDING), so nothing here assumes a Guardian output shape beyond `ClaimContext`.
"""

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
    assert claim.screening_expired is True and claim.org_claim == "none"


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

    assert claim.screening_expired is True
    assert claim.org_claim == "none" and claim.org is None and claim.source is None


def test_a_wrong_mode_entry_falls_back_to_the_claim_context(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="Cong an-demo"), NOW, mode="live")

    claim = _resolve(session, cache, "demo", claim_context=_ctx(claimed_org_raw="EVN-demo"))

    assert claim.screening_expired is True
    assert (
        claim.org is not None and claim.org.org_id == "evn_demo"
    )  # the typed claim, not the cache


def test_an_entry_in_its_own_mode_is_used(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="EVN-demo"), NOW, mode="demo")

    claim = _resolve(session, cache, "demo")

    assert claim.screening_expired is False
    assert claim.org is not None and claim.org.org_id == "evn_demo"
