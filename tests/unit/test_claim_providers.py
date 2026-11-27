"""Claim providers (T-18): exact alias matching, group claims, screening_id stub (K07)."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from fraudweave.common.contracts import ClaimContext
from fraudweave.safetransfer.claim_providers import (
    NO_CLAIM,
    SCREENING_TTL,
    InMemoryScreeningCache,
    resolve_claim,
    resolve_declared_claim,
)

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


@pytest.fixture
def session(seeded_db: Engine):
    with Session(seeded_db) as session:
        yield session


def _ctx(**fields) -> ClaimContext:
    return ClaimContext(source=fields.pop("source", "user_declared"), **fields)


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
    cache.put("scr_1", context, NOW)

    assert timedelta(minutes=30) == SCREENING_TTL
    assert cache.get("scr_1", NOW + timedelta(minutes=29, seconds=59)) == context
    assert cache.get("scr_1", NOW + timedelta(minutes=30)) is None
    assert cache.get("scr_1", NOW) is None  # expired entries are dropped
    assert cache.get("scr_unknown", NOW) is None


def test_screening_id_wins_over_claim_context(session: Session) -> None:
    cache = InMemoryScreeningCache()
    cache.put("scr_1", _ctx(claimed_org_raw="Cong an-demo", source="discord_message"), NOW)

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
    assert claim.screening_expired is False


@pytest.mark.parametrize("screening_id", ["scr_unknown", "  scr_unknown  "])
def test_an_unknown_screening_id_is_ignored_and_flagged(session: Session, screening_id) -> None:
    claim = resolve_claim(
        session,
        claim_context=None,
        screening_id=screening_id,
        screening=InMemoryScreeningCache(),
        now=NOW,
    )

    assert claim.screening_expired is True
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

    assert claim.screening_expired is True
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
