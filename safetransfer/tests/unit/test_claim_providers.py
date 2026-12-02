"""Claim providers (T-18): exact alias matching, group claims, screening_id stub (K07).

T-22a: in `mode=live` synthetic orgs and groups do not exist for a claim; the older tests below run
in `mode=demo` (the wrappers default to it) and the isolation tests at the end cover both modes.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from fraudweave.common.contracts import ClaimContext, Mode
from fraudweave.safetransfer import claim_providers
from fraudweave.safetransfer.claim_providers import (
    NO_CLAIM,
    SCREENING_TTL,
    InMemoryScreeningCache,
    ResolvedClaim,
)
from fraudweave.storage.models import Group, GroupFundAccount, Org, OrgOfficialAccount

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


@pytest.fixture
def session(seeded_db: Engine):
    with Session(seeded_db) as session:
        yield session


def _ctx(**fields) -> ClaimContext:
    return ClaimContext(source=fields.pop("source", "user_declared"), **fields)


def resolve_declared_claim(
    session: Session, context: ClaimContext, mode: Mode = "demo"
) -> ResolvedClaim:
    return claim_providers.resolve_declared_claim(session, context, mode=mode)


def resolve_claim(session: Session, mode: Mode = "demo", **kwargs: Any) -> ResolvedClaim:
    return claim_providers.resolve_claim(session, mode=mode, **kwargs)


# --- resolving the claimed org (SPEC 4.1, D-020) -------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "EVN-demo",
        "evn-demo",
        "  EVN-DEMO  ",
        "EVN   demo",
        "Điện lực Demo",  # accented text matches the unaccented alias "Dien luc demo"
        "ĐIỆN LỰC DEMO",
        "dien luc demo",
    ],
)
def test_claims_that_match_a_name_or_alias_resolve(session: Session, raw: str) -> None:
    claim = resolve_declared_claim(session, _ctx(claimed_org_raw=raw))

    assert claim.org_claim == "resolved"
    assert claim.org is not None
    assert claim.org.org_id == "evn_demo"


@pytest.mark.parametrize(
    "raw",
    ["EVN-dem", "EVN-demoo", "EVN", "EVN-demo2", "Quy ABC", "evn_demo", "Điện lực"],
)
def test_near_misses_and_unknown_names_do_not_resolve(session: Session, raw: str) -> None:
    # no fuzzy, prefix or Levenshtein matching: the result is "claimed but not in the registry"
    claim = resolve_declared_claim(session, _ctx(claimed_org_raw=raw))

    assert claim.org_claim == "unresolved"
    assert claim.org is None


def test_a_known_org_id_wins_over_the_raw_text(session: Session) -> None:
    claim = resolve_declared_claim(
        session, _ctx(claimed_org_id="vcb_demo", claimed_org_raw="EVN-demo")
    )

    assert claim.org is not None
    assert claim.org.org_id == "vcb_demo"


def test_an_unknown_org_id_falls_back_to_the_raw_text(session: Session) -> None:
    claim = resolve_declared_claim(
        session, _ctx(claimed_org_id="no_such_org", claimed_org_raw="EVN-demo")
    )

    assert claim.org is not None
    assert claim.org.org_id == "evn_demo"


def test_an_unknown_org_id_alone_is_unresolved(session: Session) -> None:
    claim = resolve_declared_claim(session, _ctx(claimed_org_id="no_such_org"))

    assert (claim.org_claim, claim.org) == ("unresolved", None)


@pytest.mark.parametrize("raw", [None, "", "   "])
def test_a_blank_org_claim_is_no_org_claim(session: Session, raw) -> None:
    claim = resolve_declared_claim(session, _ctx(claimed_org_raw=raw, claimed_role="police"))

    assert claim.org_claim == "none"
    assert claim.claimed_role == "police"


# --- group and role claims ----------------------------------------------------------------


def test_a_guild_with_declared_accounts_only_policy(session: Session) -> None:
    claim = resolve_declared_claim(
        session, _ctx(guild_hash="g_demo_lop5a", claimed_role="treasurer")
    )

    assert claim.group is not None
    assert claim.group_claim == "declared_accounts_only"
    assert claim.org_claim == "none"
    assert claim.claimed_role == "treasurer"


def test_a_guild_with_policy_none_is_an_open_group_claim(seeded_db: Engine) -> None:
    from fraudweave.storage.models import Group

    with Session(seeded_db) as session:
        session.add(Group(guild_hash="g_open", payment_policy="none", is_synthetic=True))
        session.commit()
        claim = resolve_declared_claim(session, _ctx(guild_hash="g_open"))

    assert claim.group_claim == "open"


def test_an_unknown_guild_is_not_a_group_claim(session: Session) -> None:
    claim = resolve_declared_claim(session, _ctx(guild_hash="g_never_set_up"))

    assert claim is NO_CLAIM  # nothing else was claimed either


def test_a_context_that_claims_nothing_equals_no_claim(session: Session) -> None:
    assert resolve_declared_claim(session, _ctx()) is NO_CLAIM


def test_the_claim_source_is_carried(session: Session) -> None:
    claim = resolve_declared_claim(
        session, _ctx(claimed_org_raw="EVN-demo", source="transfer_memo")
    )

    assert claim.source == "transfer_memo"


# --- screening_id (K07 stub) --------------------------------------------------------------


def test_the_screening_cache_keeps_a_context_for_30_minutes() -> None:
    cache = InMemoryScreeningCache()
    context = _ctx(claimed_org_raw="EVN-demo", source="discord_message")
    cache.put("scr_1", context, NOW, mode="demo")

    assert timedelta(minutes=30) == SCREENING_TTL
    assert cache.get("scr_1", NOW + timedelta(minutes=29, seconds=59), mode="demo") == context
    assert cache.get("scr_1", NOW + timedelta(minutes=30), mode="demo") is None
    assert cache.get("scr_1", NOW, mode="demo") is None  # expired entries are dropped
    assert cache.get("scr_unknown", NOW, mode="demo") is None


def test_screening_id_wins_over_claim_context(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put(
        "scr_1", _ctx(claimed_org_raw="Cong an-demo", source="discord_message"), NOW, mode="demo"
    )

    claim = resolve_claim(
        session,
        claim_context=_ctx(claimed_org_raw="EVN-demo"),
        screening_id="scr_1",
        screening=cache,
        now=NOW,
    )

    assert claim.org is not None
    assert claim.org.org_id == "cong_an_demo"
    assert claim.source == "discord_message"
    assert claim.screening_state == "valid"


@pytest.mark.parametrize("screening_id", ["scr_unknown", "  scr_unknown  "])
def test_an_unknown_screening_id_is_ignored_and_flagged(session: Session, screening_id) -> None:
    claim = resolve_claim(
        session,
        claim_context=None,
        screening_id=screening_id,
        screening=InMemoryScreeningCache(),
        now=NOW,
    )

    assert claim.screening_state == "invalid"
    assert claim.org_claim == "none"
    assert claim.source is None


def test_an_ignored_screening_id_falls_back_to_the_claim_context(session: Session) -> None:
    claim = resolve_claim(
        session,
        claim_context=_ctx(claimed_org_raw="EVN-demo"),
        screening_id="scr_expired",
        screening=InMemoryScreeningCache(),
        now=NOW,
    )

    assert claim.screening_state == "invalid"
    assert claim.org is not None
    assert claim.org.org_id == "evn_demo"
    assert claim.source == "user_declared"


def test_no_screening_id_and_no_context_is_no_claim(session: Session) -> None:
    claim = resolve_claim(
        session,
        claim_context=None,
        screening_id=None,
        screening=InMemoryScreeningCache(),
        now=NOW,
    )

    assert claim is NO_CLAIM


# --- live/demo isolation (T-22a, D-061) ----------------------------------------------------------

REAL_KEY = "rk_" + "1" * 32


def _add_real_org_and_group(session: Session, guild: str = "g_real_guild") -> None:
    session.add(
        Org(
            org_id="evn_real",
            name="EVN Real",
            aliases=["EVN real"],
            domains=[],
            hotlines=[],
            never_asks=[],
            source_url="https://example.invalid/evn-real",
            verified_at=NOW.date(),
            is_synthetic=False,
        )
    )
    session.add(
        Group(guild_hash=guild, payment_policy="declared_accounts_only", is_synthetic=False)
    )
    session.flush()
    session.add(
        OrgOfficialAccount(
            org_id="evn_real", recipient_key=REAL_KEY, account_masked="*********0001"
        )
    )
    session.add(
        GroupFundAccount(guild_hash=guild, recipient_key=REAL_KEY, account_masked="*********0001")
    )
    session.commit()


@pytest.mark.parametrize(
    "fields",
    [{"claimed_org_raw": "EVN-demo"}, {"claimed_org_id": "evn_demo"}],
    ids=["by_text", "by_id"],
)
def test_a_synthetic_org_does_not_resolve_in_live_mode(session: Session, fields) -> None:
    live = resolve_declared_claim(session, _ctx(**fields), mode="live")
    demo = resolve_declared_claim(session, _ctx(**fields), mode="demo")

    assert (live.org, live.org_claim) == (None, "unresolved")  # claimed, but not in the registry
    assert demo.org is not None and demo.org.org_id == "evn_demo"


def test_a_synthetic_org_id_with_matching_text_still_does_not_resolve_in_live(
    session: Session,
) -> None:
    claim = resolve_declared_claim(
        session, _ctx(claimed_org_id="evn_demo", claimed_org_raw="EVN-demo"), mode="live"
    )

    assert claim.org is None and claim.org_claim == "unresolved"


def test_a_synthetic_group_is_no_claim_in_live_mode(session: Session) -> None:
    ctx = _ctx(guild_hash="g_demo_lop5a", claimed_role="treasurer")

    live = resolve_declared_claim(session, ctx, mode="live")
    demo = resolve_declared_claim(session, ctx, mode="demo")

    assert live.group is None and live.group_claim == "none"
    assert demo.group is not None and demo.group_claim == "declared_accounts_only"


def test_real_orgs_and_groups_are_used_in_both_modes(session: Session) -> None:
    _add_real_org_and_group(session)
    ctx = _ctx(claimed_org_raw="EVN real", guild_hash="g_real_guild", claimed_role="treasurer")

    for mode in ("live", "demo"):
        claim = resolve_declared_claim(session, ctx, mode=mode)
        assert claim.org is not None and claim.org.org_id == "evn_real", mode
        assert claim.org.has_official_account(REAL_KEY), mode
        assert claim.group is not None and claim.group.declares_account(REAL_KEY), mode


def test_a_synthetic_org_cannot_make_a_real_org_ambiguous_in_live(session: Session) -> None:
    session.add(
        Org(
            org_id="evn_real",
            name="EVN Real",
            aliases=["EVN-demo"],  # the same text as the synthetic org's name
            domains=[],
            hotlines=[],
            never_asks=[],
            source_url="https://example.invalid/evn-real",
            verified_at=NOW.date(),
            is_synthetic=False,
        )
    )
    session.commit()

    live = resolve_declared_claim(session, _ctx(claimed_org_raw="EVN-demo"), mode="live")
    demo = resolve_declared_claim(session, _ctx(claimed_org_raw="EVN-demo"), mode="demo")

    assert live.org is not None and live.org.org_id == "evn_real"
    assert demo.org is None  # two orgs match: unresolved, as before (D-020)


def test_a_cached_screening_context_is_filtered_like_a_typed_claim(session: Session) -> None:
    # N2 (D-081): an entry only exists for the mode it was cached for, so each mode gets its own
    # entry here; reading an entry from the other mode is covered in test_screening_cache.py
    # (test_an_entry_does_not_exist_for_the_other_mode, test_a_demo_entry_asked_in_live_...).
    def resolve(mode):
        cache = InMemoryScreeningCache()
        context = _ctx(claimed_org_raw="EVN-demo", source="discord_message")
        cache.put("scr_1", context, NOW, mode=mode)
        return resolve_claim(
            session, mode=mode, claim_context=None, screening_id="scr_1", screening=cache, now=NOW
        )

    live = resolve("live")
    assert live.org is None and live.org_claim == "unresolved"  # synthetic org hidden in live
    assert live.screening_state == "valid"  # the entry itself was valid for live
    demo = resolve("demo")
    assert demo.org is not None and demo.org.org_id == "evn_demo"
    assert demo.screening_state == "valid"


def test_the_mode_is_required() -> None:  # fails before any session use, so no database
    with pytest.raises(TypeError):
        claim_providers.resolve_declared_claim(None, _ctx(claimed_org_raw="EVN-demo"))  # type: ignore[call-arg]
