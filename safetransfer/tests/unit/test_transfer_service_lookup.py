"""Account lookup, history and screening state in the service (T-41, SPEC s4b.2, D-110).

A spy provider records every call; no real provider and no network is ever used. Tests with the
`seeded_db` fixture run on the throwaway Postgres and skip without FW_TEST_DATABASE_URL.
"""

import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError
from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import ClaimContext, RecipientInput, TransferRiskRequest
from fraudweave.common.hashing import recipient_key
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.safetransfer.account_lookup import LookupResult, LookupStatus, MockAccountLookup
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence

REAL = "9991002000001"  # non-synthetic range (test DB only)
SYN = "9990000000099"  # synthetic range, not in the seed
HOLDER = "NGUYEN VAN SECRETNAME"
NOW = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)


class SpyLookup:
    """An AccountLookup that records its calls and returns a fixed result or raises."""

    def __init__(self, status: LookupStatus = "ok", *, error: Exception | None = None) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.events: list[str] | None = None
        self._status = status
        self._error = error

    def lookup(self, bank, account_no, *, client, retry_permit=None) -> LookupResult:
        self.calls.append((bank.bank_bin, account_no, client))
        if self.events is not None:
            self.events.append("lookup")
        if self._error is not None:
            raise self._error
        return LookupResult(self._status, HOLDER if self._status == "ok" else None)


def _request(account_no: str, *, mode: str = "live", bank: str = "VCB", **fields):
    return TransferRiskRequest(
        recipient=RecipientInput(bank=bank, account_no=account_no),
        amount_band="1m_10m",
        mode=mode,
        **fields,
    )


# --- the /v1 path: no provider ---------------------------------------------------------------


def test_without_a_provider_there_is_no_lookup_and_never_no_known_risk(service) -> None:
    response = service.assess(_request(SYN, mode="demo"), "r1")

    assert response.verdict == "grey"
    assert response.reason_codes == ["no_data"]  # not_attempted adds no lookup reason


# --- rule 5b through the service -------------------------------------------------------------


def test_a_successful_lookup_without_a_claim_is_green_no_known_risk(service) -> None:
    spy = SpyLookup("ok")

    response = service.assess(_request(REAL), "r2", account_lookup=spy, lookup_client="web-demo")

    assert (response.verdict, response.recommended_action) == ("green", "proceed")
    assert response.reason_codes == ["no_known_risk"]
    assert spy.calls == [("970436", REAL, "web-demo")]
    assert response.policy_version == "st-policy-0.4"


def test_the_holder_name_never_reaches_the_response(service) -> None:
    response = service.assess(_request(REAL), "r3", account_lookup=SpyLookup("ok"))

    assert HOLDER not in json.dumps(response.model_dump(mode="json"))
    assert response.name_inquiry is not None and response.name_inquiry.holder_type == "unknown"


def test_a_claim_or_screening_id_blocks_no_known_risk(service, screening_cache) -> None:
    claimed = service.assess(
        _request(
            REAL, claim_context=ClaimContext(source="user_declared", claimed_org_raw="Nowhere Inc")
        ),
        "r4",
        account_lookup=SpyLookup("ok"),
    )
    unknown_id = service.assess(
        _request(REAL, screening_id="scr_T41case0001xxxxxxxxxxx"),
        "r5",
        account_lookup=SpyLookup("ok"),
    )
    screening_cache.put(
        "scr_T41valid00000000000x",
        ClaimContext(source="discord_message"),
        datetime.now(UTC),
        mode="live",
    )
    valid_id = service.assess(
        _request(REAL, screening_id="scr_T41valid00000000000x"),
        "r6",
        account_lookup=SpyLookup("ok"),
    )

    assert (claimed.verdict, "org_not_in_registry" in claimed.reason_codes) == ("amber", True)
    assert unknown_id.verdict == "grey" and "screening_expired" in unknown_id.reason_codes
    assert valid_id.verdict == "grey" and "no_known_risk" not in valid_id.reason_codes


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        ("account_invalid", "account_lookup_invalid"),
        ("timeout", "account_lookup_failed"),
        ("quota_exhausted", "account_lookup_failed"),
        ("unavailable", "account_lookup_failed"),
        ("auth_error", "account_lookup_failed"),
        ("unsupported_bank", None),
        ("disabled", None),
        ("not_applicable", None),
    ],
)
def test_every_lookup_status_maps_to_grey_with_the_right_reason(
    service, status: LookupStatus, reason: str | None
) -> None:
    response = service.assess(_request(REAL), "r7", account_lookup=SpyLookup(status))

    assert response.verdict == "grey"
    assert response.reason_codes == ["no_data", *([reason] if reason else [])]


# --- the provider cannot change anything but status --------------------------------------------


def test_a_provider_that_raises_is_unavailable_not_a_crash_and_not_green(service, caplog) -> None:
    spy = SpyLookup(error=RuntimeError(f"boom {REAL} {HOLDER}"))

    with caplog.at_level(logging.DEBUG):
        response = service.assess(_request(REAL), "r8", account_lookup=spy)

    assert (response.verdict, response.reason_codes) == (
        "grey",
        ["no_data", "account_lookup_failed"],
    )
    assert REAL not in caplog.text and HOLDER not in caplog.text
    assert "RuntimeError" in caplog.text  # the type is logged, never the message


def test_a_live_request_on_the_synthetic_range_never_calls_the_provider(service) -> None:
    spy = SpyLookup("ok")

    response = service.assess(_request(SYN, mode="live"), "r9", account_lookup=spy)

    assert spy.calls == []
    assert response.verdict == "grey" and response.reason_codes == ["no_data"]


def test_a_demo_request_on_the_synthetic_range_uses_the_provider(service) -> None:
    spy = SpyLookup("ok")

    response = service.assess(_request(SYN, mode="demo"), "r10", account_lookup=spy)

    assert len(spy.calls) == 1
    assert (response.verdict, response.reason_codes) == ("green", ["no_known_risk"])


def test_the_provider_gets_the_normalised_digits_for_a_qr_too(service) -> None:
    spy = SpyLookup("ok")
    payload = encode_vietqr("970436", REAL, amount=None, memo=None)

    response = service.assess(
        TransferRiskRequest(
            recipient=RecipientInput(vietqr_payload=payload), amount_band="1m_10m", mode="live"
        ),
        "r11",
        account_lookup=spy,
    )

    assert spy.calls == [("970436", REAL, "unknown")]
    assert response.verdict == "green"


def test_the_lookup_runs_between_the_preflight_and_the_final_session(seeded_db, hmac_key) -> None:
    events: list[str] = []
    factory = make_session_factory(seeded_db)

    def tracking_factory():
        events.append("session")
        return factory()

    spy = SpyLookup("ok")
    spy.events = events
    service = TransferRiskService(
        tracking_factory,
        hmac_key,
        NameInquiryMock({}),
        screening=None,  # type: ignore[arg-type]
    )

    service.assess(_request(REAL), "r12", account_lookup=spy)

    # preflight read (session closes first), then the provider, then the final session (T-42)
    assert events == ["session", "lookup", "session"]


def test_the_mock_provider_works_end_to_end(service, hmac_key) -> None:
    mock = MockAccountLookup({("970436", REAL): HOLDER})

    ok = service.assess(_request(REAL), "r13", account_lookup=mock)
    other = service.assess(_request("9991002000002"), "r14", account_lookup=mock)

    assert ok.verdict == "green"
    assert other.reason_codes == ["no_data", "account_lookup_invalid"]  # the mock's "not found"


def test_no_account_number_or_name_reaches_the_log_or_the_audit_row(
    service, seeded_db, caplog
) -> None:
    with caplog.at_level(logging.DEBUG):
        service.assess(_request(REAL), "r15", account_lookup=SpyLookup("ok"))

    assert REAL not in caplog.text and HOLDER not in caplog.text
    from sqlalchemy import text

    with seeded_db.connect() as connection:
        dump = "\n".join(
            row[0] for row in connection.execute(text("SELECT x::text FROM audit_log x"))
        )
    assert REAL not in dump and HOLDER not in dump and "no_known_risk" in dump


# --- history through the service -----------------------------------------------------------------


def _add_verified(
    engine, hmac_key: bytes, account_no: str, expires_at: datetime, *, synthetic: bool = False
) -> None:
    key = recipient_key(resolve_bank("VCB").bank_bin, account_no, hmac_key)
    with Session(engine) as session, session.begin():
        session.add(
            Evidence(
                indicator_type="account",
                indicator_key=key,
                indicator_display="*********0001",
                scam_type="impersonation_role",
                source="mod_confirmed",
                status="verified",
                distinct_reporters=1,
                first_seen=NOW - timedelta(days=300),
                last_seen=NOW - timedelta(days=300),
                expires_at=expires_at,
                is_synthetic=synthetic,
            )
        )


def test_a_synthetic_historical_row_drives_amber_in_demo_and_sets_demo_data_used(
    make_service, seeded_db, hmac_key
) -> None:
    _add_verified(seeded_db, hmac_key, SYN, NOW - timedelta(days=20), synthetic=True)
    service = make_service(clock=lambda: NOW)

    demo = service.assess(_request(SYN, mode="demo"), "r16d")
    live = service.assess(_request(SYN, mode="live"), "r16l")

    assert (demo.verdict, demo.reason_codes) == ("amber", ["historical_fraud_report"])
    assert demo.demo_data_used is True
    assert (live.verdict, live.reason_codes) == ("grey", ["no_data"])  # the row is ignored
    assert live.demo_data_used is False


def test_history_makes_amber_and_blocks_no_known_risk(make_service, seeded_db, hmac_key) -> None:
    _add_verified(seeded_db, hmac_key, REAL, NOW - timedelta(days=20))
    service = make_service(clock=lambda: NOW)

    response = service.assess(_request(REAL), "r16", account_lookup=SpyLookup("ok"))

    assert (response.verdict, response.recommended_action) == ("amber", "verify_by_call")
    assert response.reason_codes == ["historical_fraud_report"]
    assert response.evidence == [] and response.evidence_summary.verified == 0  # P2: not active


def test_history_outside_the_window_is_ignored(make_service, seeded_db, hmac_key) -> None:
    _add_verified(seeded_db, hmac_key, REAL, NOW - timedelta(days=731))
    service = make_service(clock=lambda: NOW)

    response = service.assess(_request(REAL), "r17", account_lookup=SpyLookup("ok"))

    assert (response.verdict, response.reason_codes) == ("green", ["no_known_risk"])


# --- 503 regression ---------------------------------------------------------------


def test_a_database_failure_in_the_preflight_is_a_503_and_the_provider_is_not_called(
    hmac_key: bytes, caplog
) -> None:
    dead = create_engine(
        "postgresql+psycopg://nobody:nothing@127.0.0.1:1/none", connect_args={"connect_timeout": 1}
    )
    service = TransferRiskService(
        make_session_factory(dead),
        hmac_key,
        NameInquiryMock({}),
        screening=None,  # type: ignore[arg-type]  # not reached: the database fails first
    )
    spy = SpyLookup("ok")

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        service.assess(_request(REAL), "req_down", account_lookup=spy)

    assert caught.value.status_code == 503
    assert spy.calls == []  # the preflight read fails first (T-42): no provider call, no verdict
    assert REAL not in caplog.text and HOLDER not in caplog.text
    dead.dispose()


# --- T-42 (Q5): the provider is asked only when rule 5b can be reached --------------------------

PROVIDER_FREE = [
    ("role", {"claim_context": ClaimContext(source="user_declared", claimed_role="police")}),
    ("org_raw", {"claim_context": ClaimContext(source="user_declared", claimed_org_raw="EVN")}),
    ("org_id", {"claim_context": ClaimContext(source="user_declared", claimed_org_id="evn")}),
]


@pytest.mark.parametrize(("name", "fields"), PROVIDER_FREE, ids=[n for n, _ in PROVIDER_FREE])
def test_a_claim_means_no_provider_call(service, name, fields) -> None:
    spy = SpyLookup("ok")

    service.assess(_request(REAL, **fields), "q1", account_lookup=spy, lookup_client="web:x")

    assert spy.calls == []


def test_a_valid_screening_id_means_no_provider_call(service, screening_cache) -> None:
    screening_cache.put(
        "scr_T42valid00000000000x",
        ClaimContext(source="discord_message"),
        datetime.now(UTC),
        mode="live",
    )
    spy = SpyLookup("ok")

    response = service.assess(
        _request(REAL, screening_id="scr_T42valid00000000000x"), "q2", account_lookup=spy
    )

    assert spy.calls == [] and "no_known_risk" not in response.reason_codes


@pytest.mark.parametrize(
    "screening_id",
    ["scr_T42unknown000000000x", "not-a-screening-id", "scr_short", "x" * 300],
)
def test_any_non_blank_screening_id_skips_the_lookup_even_when_unknown_or_malformed(
    service, screening_id
) -> None:
    spy = SpyLookup("account_invalid")

    outcome = service.assess_with_lookup(
        _request(REAL, screening_id=screening_id), "q3", account_lookup=spy
    )

    assert spy.calls == [] and outcome.lookup_status == "not_attempted"
    assert not {"account_lookup_invalid", "account_lookup_failed"} & set(
        outcome.response.reason_codes
    )


def test_an_expired_screening_id_skips_the_lookup_and_keeps_screening_expired(service) -> None:
    spy = SpyLookup("ok")

    outcome = service.assess_with_lookup(
        _request(REAL, screening_id="scr_T42expired00000000x"), "q3b", account_lookup=spy
    )

    assert spy.calls == [] and outcome.lookup_status == "not_attempted"
    assert "screening_expired" in outcome.response.reason_codes
    assert "no_known_risk" not in outcome.response.reason_codes


def test_the_gate_is_a_pure_function_of_the_request() -> None:
    from fraudweave.safetransfer.service import may_reach_rule_5b

    assert may_reach_rule_5b(_request(REAL, screening_id="scr_T42unknown000000000x")) is False
    assert may_reach_rule_5b(_request(REAL, screening_id="   ")) is True
    assert may_reach_rule_5b(_request(REAL)) is True


def test_a_group_context_alone_is_not_a_claim_and_the_lookup_runs(service) -> None:
    spy = SpyLookup("ok")

    response = service.assess(
        _request(REAL, claim_context=ClaimContext(source="user_declared", guild_hash="g_unknown")),
        "q4",
        account_lookup=spy,
    )

    assert len(spy.calls) == 1
    assert response.verdict in {"green", "grey", "amber"}


def test_a_blank_claim_text_does_not_stop_the_lookup(service) -> None:
    spy = SpyLookup("ok")

    service.assess(
        _request(REAL, claim_context=ClaimContext(source="user_declared", claimed_org_raw="   ")),
        "q5",
        account_lookup=spy,
    )

    assert len(spy.calls) == 1


def test_assess_with_lookup_returns_status_and_name_while_assess_returns_the_response_alone(
    service,
) -> None:
    outcome = service.assess_with_lookup(
        _request(REAL), "q6", account_lookup=SpyLookup("ok"), lookup_client="web:x"
    )

    assert outcome.lookup_status == "ok" and outcome.holder_name == HOLDER
    assert HOLDER not in repr(outcome)
    assert service.assess(_request(REAL), "q7", account_lookup=SpyLookup("ok")).verdict == "green"
    skipped = service.assess_with_lookup(_request(REAL, mode="live"), "q8")
    assert (skipped.lookup_status, skipped.holder_name) == ("not_attempted", None)
