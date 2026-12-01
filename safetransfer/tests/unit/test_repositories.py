"""Read repositories for the registry, group trust and evidence (T-16)."""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from fraudweave.common.banks import resolve_bank
from fraudweave.common.hashing import recipient_key
from fraudweave.evidence.repository import TOP_RECORDS, lookup_account_evidence
from fraudweave.registry.repository import find_org_by_claim, get_group_trust, get_org
from fraudweave.storage.models import (
    Evidence,
    Group,
    GroupAnchor,
    GroupFundAccount,
    Org,
)
from fraudweave.storage.seed import apply_seed, load_seed

SEED_DIR = Path(__file__).resolve().parents[2] / "data" / "seed"
NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


def _key(account_no: str, hmac_key: bytes, bank: str = "VCB") -> str:
    return recipient_key(resolve_bank(bank).bank_bin, account_no, hmac_key)


@pytest.fixture
def session(clean_db: Engine, hmac_key: bytes) -> Iterator[Session]:
    """A session on a database seeded with the synthetic golden data."""
    with Session(clean_db) as setup, setup.begin():
        apply_seed(setup, load_seed(SEED_DIR), hmac_key, now=NOW)
    with Session(clean_db) as session:
        yield session


def _add_evidence(session: Session, key: str, **overrides: object) -> None:
    values: dict[str, object] = {
        "indicator_type": "account",
        "indicator_key": key,
        "indicator_display": "*********9999",
        "scam_type": "impersonation_org",
        "source": "mod_confirmed",
        "status": "verified",
        "distinct_reporters": 1,
        "first_seen": NOW,
        "last_seen": NOW,
        "expires_at": NOW + timedelta(days=30),
        "is_synthetic": False,  # real evidence by default; the seed rows are the synthetic ones
    }
    values.update(overrides)
    session.add(Evidence(evidence_id=uuid.uuid4(), **values))
    session.commit()


# --- Org Registry ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "claim",
    ["EVN-demo", "evn-demo", "  EVN-DEMO  ", "EVN demo", "Dien luc demo", "ĐIỆN LỰC DEMO"],
)
def test_claims_resolve_by_name_or_alias_after_normalisation(session: Session, claim: str) -> None:
    org = find_org_by_claim(session, claim, include_synthetic=True)

    assert org is not None
    assert org.org_id == "evn_demo"


@pytest.mark.parametrize("claim", ["Quy ABC", "EVN", "EVN-demo 2", "", "   ", None])
def test_unknown_or_empty_claims_do_not_resolve(session: Session, claim: str | None) -> None:
    assert find_org_by_claim(session, claim, include_synthetic=True) is None


def test_a_claim_matching_two_orgs_is_unresolved(session: Session) -> None:
    session.add(
        Org(
            org_id="dup_demo",
            name="Duplicate",
            aliases=["evn demo"],
            domains=[],
            hotlines=[],
            never_asks=[],
            source_url="https://example.invalid/dup",
            verified_at=NOW.date(),
            is_synthetic=True,
        )
    )
    session.commit()

    assert find_org_by_claim(session, "EVN demo", include_synthetic=True) is None
    assert (
        find_org_by_claim(session, "EVN-demo", include_synthetic=True) is not None
    )  # the name is still unique


def test_org_record_carries_official_keys_and_policy_fields(session: Session, hmac_key) -> None:
    org = find_org_by_claim(session, "EVN-demo", include_synthetic=True)

    assert org is not None
    assert org.name == "EVN-demo"
    assert org.never_asks == ()
    assert org.is_synthetic is True
    assert org.source_url.startswith("https://")
    assert org.has_official_account(_key("9990000000001", hmac_key))  # G1 account A
    assert org.has_official_account(_key("9990000000010", hmac_key))  # A3 account A'
    assert not org.has_official_account(_key("9990000000002", hmac_key))
    assert not org.has_official_account(_key("9990000000001", hmac_key, bank="MB"))  # other bank


def test_never_asks_is_read_for_the_police_org(session: Session) -> None:
    org = find_org_by_claim(session, "Cong an-demo", include_synthetic=True)

    assert org is not None
    assert org.never_asks == ("transfer",)
    assert org.official_account_keys == frozenset()


def test_get_org_by_id(session: Session) -> None:
    assert get_org(session, "vcb_demo", include_synthetic=True) is not None
    assert get_org(session, "missing", include_synthetic=True) is None


# --- Group Trust --------------------------------------------------------------------------


def test_group_trust_has_policy_anchors_and_fund_keys(session: Session, hmac_key: bytes) -> None:
    group = get_group_trust(session, "g_demo_lop5a", include_synthetic=True)

    assert group is not None
    assert group.payment_policy == "declared_accounts_only"
    assert [a.role for a in group.anchors] == ["teacher", "treasurer"]
    assert group.declares_account(_key("9990000000002", hmac_key, bank="MB"))  # G2 account B
    assert not group.declares_account(_key("9990000000005", hmac_key, bank="MB"))  # R3 account E
    assert not group.declares_account(_key("9990000000002", hmac_key, bank="VCB"))  # other bank


def test_group_trust_never_mixes_two_guilds(session: Session, hmac_key: bytes) -> None:
    # a fund account declared by one guild must not count as declared for another (green by mistake)
    other_key = _key("9990000000030", hmac_key, bank="MB")
    session.add(
        Group(guild_hash="g_other", payment_policy="declared_accounts_only", is_synthetic=True)
    )
    session.flush()
    session.add(
        GroupFundAccount(
            guild_hash="g_other", recipient_key=other_key, account_masked="*********0030"
        )
    )
    session.add(GroupAnchor(guild_hash="g_other", member_hash="m_other", role="admin"))
    session.commit()

    demo = get_group_trust(session, "g_demo_lop5a", include_synthetic=True)
    other = get_group_trust(session, "g_other", include_synthetic=True)

    assert demo is not None and other is not None
    assert not demo.declares_account(other_key)
    assert not other.declares_account(_key("9990000000002", hmac_key, bank="MB"))
    assert other.fund_account_keys == frozenset({other_key})
    assert [a.role for a in other.anchors] == ["admin"]
    assert [a.role for a in demo.anchors] == ["teacher", "treasurer"]


@pytest.mark.parametrize("guild_hash", ["g_unknown", "", None])
def test_a_guild_without_setup_has_no_trust_record(session: Session, guild_hash) -> None:
    assert get_group_trust(session, guild_hash, include_synthetic=True) is None


# --- Evidence ----------------------------------------------------------------------------


def test_verified_evidence_is_counted_and_listed(session: Session, hmac_key: bytes) -> None:
    found = lookup_account_evidence(session, _key("9990000000003", hmac_key), mode="demo", now=NOW)

    assert (found.verified, found.unverified) == (1, 0)  # R1 account C (a synthetic seed row)
    assert found.demo_data_used is True
    assert found.scam_types == ("impersonation_role",)
    assert found.last_seen == NOW
    assert [r.status for r in found.records] == ["verified"]
    assert found.records[0].indicator.display == "*********0003"


def test_unverified_evidence_is_counted_separately(session: Session, hmac_key: bytes) -> None:
    found = lookup_account_evidence(session, _key("9990000000006", hmac_key), mode="demo", now=NOW)

    assert (found.verified, found.unverified) == (0, 1)  # A1 account F


def test_an_account_without_evidence_gives_an_empty_lookup(session: Session, hmac_key) -> None:
    found = lookup_account_evidence(session, _key("9990000000008", hmac_key), mode="live", now=NOW)

    assert (found.verified, found.unverified, found.distinct_reporters) == (0, 0, 0)
    assert found.scam_types == ()
    assert found.last_seen is None
    assert found.records == ()
    assert found.demo_data_used is False


def test_official_account_with_verified_evidence_is_reported_as_evidence(session, hmac_key) -> None:
    found = lookup_account_evidence(session, _key("9990000000010", hmac_key), mode="demo", now=NOW)

    assert found.verified == 1  # A3: policy turns this into registry_conflict


def test_expired_evidence_is_not_counted(session: Session, hmac_key: bytes) -> None:
    key = _key("9990000000003", hmac_key)

    before = lookup_account_evidence(session, key, mode="demo", now=NOW + timedelta(days=179))
    at_expiry = lookup_account_evidence(session, key, mode="demo", now=NOW + timedelta(days=180))
    after = lookup_account_evidence(session, key, mode="demo", now=NOW + timedelta(days=181))

    assert before.verified == 1
    assert at_expiry.verified == 0  # expires_at itself is already expired
    assert after.verified == 0
    assert after.records == ()


def test_retracted_evidence_is_never_counted(session: Session, hmac_key: bytes) -> None:
    key = _key("9990000000020", hmac_key)
    _add_evidence(session, key, status="retracted")

    for mode in ("live", "demo"):
        found = lookup_account_evidence(session, key, mode=mode, now=NOW)
        assert (found.verified, found.unverified, found.records) == (0, 0, ())


def test_simulation_evidence_is_ignored_in_live_mode(session: Session, hmac_key: bytes) -> None:
    key = _key("9990000000021", hmac_key)
    _add_evidence(session, key, source="simulation", status="simulation", is_synthetic=True)

    found = lookup_account_evidence(session, key, mode="live", now=NOW)

    assert (found.verified, found.unverified, found.records) == (0, 0, ())
    assert found.demo_data_used is False


def test_simulation_evidence_counts_as_verified_in_demo_mode(session: Session, hmac_key) -> None:
    key = _key("9990000000021", hmac_key)
    _add_evidence(session, key, source="simulation", status="simulation", is_synthetic=True)

    found = lookup_account_evidence(session, key, mode="demo", now=NOW)

    assert (found.verified, found.unverified) == (1, 0)
    assert found.demo_data_used is True
    assert found.records[0].status == "simulation"


def test_demo_mode_flags_demo_data_only_when_a_synthetic_row_is_counted(
    session: Session, hmac_key: bytes
) -> None:
    real = _key("9990000000027", hmac_key)
    _add_evidence(session, real)  # a real row, is_synthetic = False

    seeded = lookup_account_evidence(session, _key("9990000000003", hmac_key), mode="demo", now=NOW)
    only_real = lookup_account_evidence(session, real, mode="demo", now=NOW)

    assert seeded.demo_data_used is True  # synthetic seed evidence, no simulation status
    assert (only_real.verified, only_real.demo_data_used) == (1, False)  # mode alone does not flag


def test_live_mode_ignores_synthetic_evidence_but_counts_real_evidence(
    session: Session, hmac_key: bytes
) -> None:
    seeded = _key("9990000000003", hmac_key)  # synthetic seed row (R1)
    real = _key("9990000000028", hmac_key)
    _add_evidence(session, real)
    _add_evidence(session, real, scam_type="loan", status="unverified", source="user_report")

    live_seed = lookup_account_evidence(session, seeded, mode="live", now=NOW)
    live_real = lookup_account_evidence(session, real, mode="live", now=NOW)

    assert (live_seed.verified, live_seed.unverified, live_seed.records) == (0, 0, ())
    assert live_seed.demo_data_used is False
    assert (live_real.verified, live_real.unverified, live_real.demo_data_used) == (1, 1, False)


def test_a_synthetic_unverified_row_is_ignored_in_live_and_counted_in_demo(
    session: Session, hmac_key: bytes
) -> None:
    key = _key("9990000000006", hmac_key)  # A1: synthetic unverified seed row

    live = lookup_account_evidence(session, key, mode="live", now=NOW)
    demo = lookup_account_evidence(session, key, mode="demo", now=NOW)

    assert (live.unverified, live.demo_data_used) == (0, False)
    assert (demo.unverified, demo.demo_data_used) == (1, True)


def test_only_the_top_three_records_are_listed_verified_first_then_newest(
    session: Session, hmac_key: bytes
) -> None:
    key = _key("9990000000022", hmac_key)
    scams = ["investment", "job_task", "loan", "phishing_link", "other"]
    for day, scam in enumerate(scams):
        _add_evidence(
            session,
            key,
            scam_type=scam,
            status="unverified" if scam == "other" else "verified",
            source="user_report" if scam == "other" else "mod_confirmed",
            last_seen=NOW + timedelta(days=day),
        )

    found = lookup_account_evidence(session, key, mode="live", now=NOW)

    assert (found.verified, found.unverified) == (4, 1)  # counts cover every row
    assert len(found.records) == TOP_RECORDS
    assert [r.scam_type for r in found.records] == ["phishing_link", "loan", "job_task"]
    assert found.scam_types == ("investment", "job_task", "loan", "other", "phishing_link")
    assert found.last_seen == NOW + timedelta(days=4)


def test_records_with_the_same_last_seen_come_back_in_a_stable_order(session, hmac_key) -> None:
    key = _key("9990000000026", hmac_key)
    for scam in ("investment", "job_task", "loan", "phishing_link"):
        _add_evidence(session, key, scam_type=scam)

    orders = {
        tuple(
            r.evidence_id
            for r in lookup_account_evidence(session, key, mode="live", now=NOW).records
        )
        for _ in range(5)
    }

    assert len(orders) == 1


def test_evidence_on_other_indicators_is_not_mixed_in(session: Session, hmac_key: bytes) -> None:
    key = _key("9990000000023", hmac_key)
    _add_evidence(session, key, indicator_type="domain", indicator_display=key)
    _add_evidence(session, _key("9990000000024", hmac_key))

    found = lookup_account_evidence(session, key, mode="live", now=NOW)

    assert (found.verified, found.unverified) == (0, 0)


def test_summary_matches_the_contract_model(session: Session, hmac_key: bytes) -> None:
    found = lookup_account_evidence(session, _key("9990000000003", hmac_key), mode="demo", now=NOW)

    summary = found.summary()

    assert (summary.verified, summary.unverified) == (1, 0)
    assert summary.scam_types == ["impersonation_role"]
    assert summary.last_seen == NOW


def test_lookup_defaults_to_the_current_time(session: Session, hmac_key: bytes) -> None:
    key = _key("9990000000025", hmac_key)
    _add_evidence(session, key, expires_at=datetime(2999, 12, 31, tzinfo=UTC))
    _add_evidence(session, key, scam_type="loan", expires_at=datetime(2001, 1, 1, tzinfo=UTC))

    found = lookup_account_evidence(session, key, mode="live")  # real clock

    assert found.verified == 1


def test_the_synthetic_flag_has_no_default_so_a_caller_cannot_forget_it() -> None:  # no database
    from fraudweave.registry.repository import get_group_trust as group
    from fraudweave.registry.repository import get_org as org

    with pytest.raises(TypeError):
        org(None, "evn_demo")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        find_org_by_claim(None, "EVN-demo")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        group(None, "g_demo_lop5a")  # type: ignore[call-arg]
