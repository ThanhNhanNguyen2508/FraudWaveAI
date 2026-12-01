"""Group trust writes and registry search on Postgres (T-22, K09 PENDING).

Everything here needs the throwaway database and is skipped without FW_TEST_DATABASE_URL, except
the tests marked "no database".
"""

import logging
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError
from fraudweave.common.contracts import (
    ClaimContext,
    FundAccountInput,
    GroupAnchorInput,
    GroupTrustRequest,
    RecipientInput,
    TransferRiskRequest,
)
from fraudweave.common.hashing import recipient_key
from fraudweave.registry.repository import get_group_trust, search_orgs
from fraudweave.registry.service import GroupTrustService, OrgRegistryService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Group, GroupAnchor, GroupFundAccount

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
GUILD = "g_unit_guild_01"
OTHER_GUILD = "g_unit_guild_02"
A, B, C = "9990000000042", "9990000000043", "9990000000044"
WRITER = "bot"


def _request(
    *accounts: str,
    anchors: tuple[tuple[str, str], ...] = (("teacher", "m_teacher01"),),
    policy: str = "declared_accounts_only",
    set_by: str = "m_teacher01",
) -> GroupTrustRequest:
    return GroupTrustRequest(
        anchors=[GroupAnchorInput(role=r, member_hash=m) for r, m in anchors],  # type: ignore[arg-type]
        declared_fund_accounts=[FundAccountInput(bank="VCB", account_no=a) for a in accounts],
        payment_policy=policy,  # type: ignore[arg-type]
        set_by_hash=set_by,
    )


def _service(engine: Engine, hmac_key: bytes, clock=lambda: NOW) -> GroupTrustService:
    return GroupTrustService(
        make_session_factory(engine), hmac_key, frozenset({WRITER}), clock=clock
    )


def _key(account: str, hmac_key: bytes) -> str:
    return recipient_key("970436", account, hmac_key)


# --- no database -----------------------------------------------------------------------------


def test_a_denied_client_never_reaches_the_database(hmac_key: bytes) -> None:
    def unreachable():
        raise AssertionError("must be stopped before the database")

    service = GroupTrustService(unreachable, hmac_key, frozenset({"someone-else"}))  # type: ignore[arg-type]

    with pytest.raises(ApiError) as caught:
        service.put(GUILD, _request(A), "req_1", WRITER)

    assert caught.value.status_code == 403


def test_an_invalid_account_is_rejected_before_the_database(hmac_key: bytes) -> None:
    def unreachable():
        raise AssertionError("must be stopped before the database")

    service = GroupTrustService(unreachable, hmac_key, frozenset({WRITER}))  # type: ignore[arg-type]

    with pytest.raises(ApiError) as caught:
        service.put(GUILD, _request("12"), "req_1", WRITER)

    assert caught.value.status_code == 422 and "12" not in caught.value.message


def test_a_storage_failure_is_a_503_that_logs_no_identifier(
    hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    from sqlalchemy.exc import OperationalError

    def broken():
        raise OperationalError("SELECT secret-marker", {}, Exception("secret-marker"))

    service = GroupTrustService(broken, hmac_key, frozenset({WRITER}))  # type: ignore[arg-type]

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        service.put(GUILD, _request(A), "req_1", WRITER)

    assert caught.value.status_code == 503
    assert A not in caplog.text and GUILD not in caplog.text and "secret-marker" not in caplog.text


# --- group trust writes ------------------------------------------------------------------------


def test_a_write_is_logged_by_client_only(
    clean_db: Engine, hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        _service(clean_db, hmac_key).put(GUILD, _request(A), "req_1", WRITER)

    ours = " ".join(r.getMessage() for r in caplog.records if r.name.startswith("fraudweave"))
    assert "client=bot" in ours and "req_1" in ours
    assert A not in ours and GUILD not in ours and "m_teacher01" not in ours


def test_a_new_group_is_stored_with_keys_and_masked_numbers_only(
    clean_db: Engine, hmac_key: bytes
) -> None:
    response = _service(clean_db, hmac_key).put(GUILD, _request(A), "req_1", WRITER)

    assert response.declared_fund_accounts[0].recipient_key == _key(A, hmac_key)
    with Session(clean_db) as session:
        group = session.get(Group, GUILD)
        assert group is not None and group.is_synthetic is False  # API data is never "demo"
        assert (group.payment_policy, group.set_by_hash) == (
            "declared_accounts_only",
            "m_teacher01",
        )
        (fund,) = session.scalars(select(GroupFundAccount)).all()
        assert fund.recipient_key == _key(A, hmac_key) and fund.account_masked.endswith("0042")
        dump = (
            session.execute(text("SELECT row_to_json(t)::text FROM group_fund_accounts t"))
            .scalars()
            .all()
        )
    assert not any(A in row for row in dump)  # the raw number is nowhere in the table


def test_a_put_replaces_the_previous_anchors_and_fund_accounts(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.put(
        GUILD, _request(A, B, anchors=(("teacher", "m_one"), ("admin", "m_two"))), "r1", WRITER
    )

    service.put(
        GUILD, _request(C, anchors=(("treasurer", "m_three"),), policy="none"), "r2", WRITER
    )

    with Session(clean_db) as session:
        trust = get_group_trust(session, GUILD, include_synthetic=True)
    assert trust is not None
    assert trust.fund_account_keys == {_key(C, hmac_key)}
    assert [(a.role, a.member_hash) for a in trust.anchors] == [("treasurer", "m_three")]
    assert trust.payment_policy == "none"


def test_a_retry_of_the_same_put_changes_nothing_but_the_timestamp(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    first = service.put(GUILD, _request(A), "r1", WRITER)
    clock[0] = NOW + timedelta(minutes=1)

    again = service.put(GUILD, _request(A), "r2", WRITER)

    assert again.declared_fund_accounts == first.declared_fund_accounts
    assert again.anchors == first.anchors
    assert again.updated_at == clock[0]
    with Session(clean_db) as session:
        assert len(session.scalars(select(GroupFundAccount)).all()) == 1
        assert len(session.scalars(select(GroupAnchor)).all()) == 1


def test_the_same_account_written_two_ways_is_stored_once(
    clean_db: Engine, hmac_key: bytes
) -> None:
    response = _service(clean_db, hmac_key).put(
        GUILD, _request(A, f"{A[:4]} {A[4:]}"), "r1", WRITER
    )

    assert len(response.declared_fund_accounts) == 1


def test_two_groups_never_share_rows(clean_db: Engine, hmac_key: bytes) -> None:
    service = _service(clean_db, hmac_key)
    service.put(GUILD, _request(A), "r1", WRITER)
    service.put(OTHER_GUILD, _request(B, anchors=(("admin", "m_other"),)), "r2", WRITER)

    with Session(clean_db) as session:
        one, two = (
            get_group_trust(session, GUILD, include_synthetic=True),
            get_group_trust(session, OTHER_GUILD, include_synthetic=True),
        )
    assert one is not None and two is not None
    assert one.fund_account_keys == {_key(A, hmac_key)} and two.fund_account_keys == {
        _key(B, hmac_key)
    }
    assert [a.member_hash for a in one.anchors] == ["m_teacher01"]


def test_a_synthetic_demo_group_cannot_be_changed_through_the_api(
    seeded_db: Engine, hmac_key: bytes
) -> None:
    with Session(seeded_db) as session:
        before = get_group_trust(session, "g_demo_lop5a", include_synthetic=True)
    assert before is not None and before.is_synthetic

    with pytest.raises(ApiError) as caught:
        _service(seeded_db, hmac_key).put("g_demo_lop5a", _request(A, policy="none"), "r1", WRITER)

    assert caught.value.status_code == 400
    with Session(seeded_db) as session:
        assert (
            get_group_trust(session, "g_demo_lop5a", include_synthetic=True) == before
        )  # nothing changed, not even a child


def test_a_failed_validation_in_the_database_rolls_everything_back(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.put(GUILD, _request(A), "r1", WRITER)
    bad = GroupTrustRequest.model_construct(  # bypasses the model checks on purpose
        anchors=[
            GroupAnchorInput.model_construct(
                role="not-a-role", member_hash="m_x", display_name=None
            )
        ],
        declared_fund_accounts=[],
        payment_policy="none",
        set_by_hash="m_teacher01",
    )

    with pytest.raises(ApiError):
        service.put(GUILD, bad, "r2", WRITER)  # the role CHECK constraint fails mid-transaction

    with Session(clean_db) as session:
        trust = get_group_trust(session, GUILD, include_synthetic=True)
    assert trust is not None and trust.fund_account_keys == {_key(A, hmac_key)}  # old state intact
    assert trust.payment_policy == "declared_accounts_only"


def test_concurrent_puts_on_one_group_leave_one_whole_request(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    accounts = [A, B, C, "9990000000045"]
    requests = [
        _request(a, anchors=((("teacher"), f"m_writer{n}"),), set_by=f"m_writer{n}")
        for n, a in enumerate(accounts)
    ]

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda r: service.put(GUILD, r, "r", WRITER), requests))

    with Session(clean_db) as session:
        trust = get_group_trust(session, GUILD, include_synthetic=True)
        group = session.get(Group, GUILD)
    assert trust is not None and group is not None
    (account_key,) = trust.fund_account_keys
    (anchor,) = trust.anchors
    n = [_key(a, hmac_key) for a in accounts].index(account_key)
    # the anchor, the set_by_hash and the fund account must all come from the same request
    assert anchor.member_hash == f"m_writer{n}" and group.set_by_hash == f"m_writer{n}"


def test_a_second_put_waits_for_the_first_to_commit_and_then_replaces_it_whole(
    clean_db: Engine, hmac_key: bytes
) -> None:
    """Forced contention: the first transaction holds the row lock, so the overlap is certain."""
    service = _service(clean_db, hmac_key)
    service.put(GUILD, _request(A), "r0", WRITER)
    first = _request(B, anchors=(("treasurer", "m_first"),), set_by="m_first")
    second = _request(C, anchors=(("teacher", "m_second"),), set_by="m_second")

    holder = Session(clean_db)
    try:
        # the same step put() runs, left uncommitted: the group row is now locked by `holder`
        GroupTrustService._replace(
            holder, GUILD, first, service._fund_accounts(first), NOW + timedelta(minutes=1)
        )
        with ThreadPoolExecutor(max_workers=1) as pool:
            waiting = pool.submit(service.put, GUILD, second, "r2", WRITER)
            with pytest.raises(FutureTimeout):
                waiting.result(timeout=1.0)  # still blocked on the lock: the overlap is real
            with Session(clean_db) as other:
                seen = get_group_trust(other, GUILD, include_synthetic=True)
            # an uncommitted write is invisible, and the second request has changed nothing yet
            assert seen is not None and seen.fund_account_keys == {_key(A, hmac_key)}
            holder.commit()
            waiting.result(timeout=15)
    finally:
        holder.close()

    with Session(clean_db) as session:
        trust = get_group_trust(session, GUILD, include_synthetic=True)
        group = session.get(Group, GUILD)
    assert trust is not None and group is not None
    # the second request ran last and replaced everything, leaving nothing of the first
    assert trust.fund_account_keys == {_key(C, hmac_key)}
    assert [a.member_hash for a in trust.anchors] == ["m_second"]
    assert group.set_by_hash == "m_second"


def test_a_declared_account_makes_a_matching_group_claim_green_and_another_red(
    seeded_db: Engine, hmac_key: bytes, make_service
) -> None:
    _service(seeded_db, hmac_key).put(GUILD, _request(A), "r1", WRITER)
    transfer = make_service()
    claim = ClaimContext(source="user_declared", guild_hash=GUILD, claimed_role="treasurer")

    def verdict(account: str) -> str:
        request = TransferRiskRequest(
            recipient=RecipientInput(bank="VCB", account_no=account),
            amount_band="1m_10m",
            claim_context=claim,
        )
        return transfer.assess(request, "req_x").verdict

    assert verdict(A) == "green"  # why only trusted clients may write group trust
    assert verdict(B) == "red"


# --- registry search ---------------------------------------------------------------------------


ALL_ORGS = ["cong_an_demo", "evn_demo", "vcb_demo"]  # sorted by name


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("evn", ["evn_demo"]),
        ("EVN", ["evn_demo"]),
        ("dien luc", ["evn_demo"]),  # an alias
        ("Điện", ["evn_demo"]),  # accents are folded, so it finds the "Dien luc demo" alias
        ("demo", ALL_ORGS),
        ("  ", ALL_ORGS),
        ("", ALL_ORGS),
        (None, ALL_ORGS),
        ("nothing-like-this", []),
        ("%", []),  # a wildcard character is literal text, not a pattern
        ("'; DROP TABLE orgs; --", []),
    ],
)
def test_search_matches_id_name_or_alias_after_normalisation(
    seeded_db: Engine, query, expected
) -> None:
    with Session(seeded_db) as session:
        found = [o.org_id for o in search_orgs(session, query)]

    assert found == expected


def test_search_respects_the_limit(seeded_db: Engine) -> None:
    with Session(seeded_db) as session:
        assert len(search_orgs(session, None, limit=2)) == 2


def test_the_search_service_returns_contract_records(seeded_db: Engine) -> None:
    response = OrgRegistryService(make_session_factory(seeded_db)).search("evn", "req_1")

    (org,) = response.orgs
    assert org.org_id == "evn_demo" and org.is_synthetic is True
    assert org.source_url and org.verified_at
    assert len(org.official_account_keys) == 2 and org.official_account_keys == sorted(
        org.official_account_keys
    )
    assert all(k.startswith("rk_") for k in org.official_account_keys)


def test_describe_hides_a_synthetic_org_unless_asked(seeded_db: Engine) -> None:
    service = OrgRegistryService(make_session_factory(seeded_db))

    demo = service.describe("evn_demo", include_synthetic=True, request_id="r")
    live = service.describe("evn_demo", include_synthetic=False, request_id="r")
    missing = service.describe("no_such_org", include_synthetic=True, request_id="r")

    assert demo is not None and demo.is_synthetic is True and demo.org_id == "evn_demo"
    assert live is None and missing is None
