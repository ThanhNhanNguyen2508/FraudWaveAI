"""TransferRiskService on a real Postgres (T-19): facts in, contract response and audit row out."""

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError
from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import ClaimContext, RecipientInput, TransferRiskRequest
from fraudweave.common.hashing import recipient_key
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence

ROOT = Path(__file__).resolve().parents[2]
QR_DIR = ROOT / "contracts" / "fixtures" / "qr"
A, B, C, D = "9990000000001", "9990000000002", "9990000000003", "9990000000004"
E, H = "9990000000005", "9990000000008"
MEMO = "chuyen tien khan cap SECRET-MEMO-TEXT"


def _request(account_no: str, bank: str = "VCB", **fields) -> TransferRiskRequest:
    return TransferRiskRequest(
        recipient=RecipientInput(bank=bank, account_no=account_no),
        amount_band=fields.pop("amount_band", "1m_10m"),
        # these tests are about the seeded synthetic data, which only `mode=demo` may use (T-22a);
        # the request model itself still defaults to live
        mode=fields.pop("mode", "demo"),
        **fields,
    )


def _claim(**fields) -> ClaimContext:
    return ClaimContext(source="user_declared", **fields)


def _key(account_no: str, hmac_key: bytes, bank: str = "VCB") -> str:
    return recipient_key(resolve_bank(bank).bank_bin, account_no, hmac_key)


def _dump(engine: Engine) -> str:
    with engine.connect() as connection:
        tables = connection.execute(
            text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        ).scalars()
        return "\n".join(
            row[0] for t in tables for row in connection.execute(text(f"SELECT x::text FROM {t} x"))
        )


# --- response content ---------------------------------------------------------------------


def test_official_account_of_the_claimed_org_is_green_with_the_alternative(service) -> None:
    response = service.assess(_request(A, claim_context=_claim(claimed_org_raw="EVN-demo")), "r1")

    assert (response.verdict, response.recommended_action) == ("green", "proceed")
    assert response.reason_codes == ["matches_official_account"]
    assert response.contradictions == []
    assert response.claim_used is not None
    assert (response.claim_used.claimed_org_id, response.claim_used.source) == (
        "evn_demo",
        "user_declared",
    )
    assert response.name_inquiry is not None
    assert response.name_inquiry.holder_type == "organization"
    assert response.official_alternative is not None
    assert response.official_alternative.org_name == "EVN-demo"
    assert response.official_alternative.source_url.startswith("https://")
    assert response.policy_version == POLICY_VERSION
    assert response.latency_ms >= 0
    assert response.demo_data_used is True  # the claimed org and the holder are synthetic (D-062)
    assert response.recipient.account_masked.endswith("0001")


def test_no_claim_gives_no_claim_used_and_no_alternative(service) -> None:
    response = service.assess(_request(H), "r2")

    assert response.verdict == "grey"
    assert response.reason_codes == ["no_data"]
    assert response.claim_used is None
    assert response.official_alternative is None
    assert response.evidence_summary is not None
    assert response.evidence_summary.verified == 0


def test_an_unresolved_org_claim_is_amber_and_has_no_alternative(service) -> None:
    response = service.assess(_request(H, claim_context=_claim(claimed_org_raw="Quy ABC")), "r3")

    assert response.verdict == "amber"
    assert "org_not_in_registry" in response.reason_codes
    assert response.claim_used is not None
    assert response.claim_used.claimed_org_id is None
    assert response.official_alternative is None


def test_c5_carries_the_verified_evidence_ids(service) -> None:
    response = service.assess(_request(C), "r4")

    assert response.verdict == "red"
    assert [c.code for c in response.contradictions] == ["C5"]
    assert response.evidence and response.contradictions[0].evidence_ids == [
        r.evidence_id for r in response.evidence
    ]


def test_role_claim_without_an_org_fires_c3_for_a_personal_holder(service) -> None:
    response = service.assess(_request(D, claim_context=_claim(claimed_role="police")), "r5")

    assert response.verdict == "red"
    assert [c.code for c in response.contradictions] == ["C3"]
    assert response.claim_used is not None
    assert response.claim_used.claimed_org_id is None


def test_group_fund_mismatch_uses_the_group_wording(service) -> None:
    response = service.assess(
        _request(
            E, bank="MB", claim_context=_claim(guild_hash="g_demo_lop5a", claimed_role="teacher")
        ),
        "r6",
    )

    assert [c.code for c in response.contradictions] == ["C2"]
    assert "quỹ" in response.contradictions[0].message_vi
    assert "chính thức" not in response.contradictions[0].message_vi


def test_org_claim_mismatch_names_the_org(service) -> None:
    response = service.assess(_request(E, claim_context=_claim(claimed_org_raw="VCB-demo")), "r7")

    assert [c.code for c in response.contradictions] == ["C2"]
    assert "VCB-demo" in response.contradictions[0].message_vi


def test_declared_fund_account_of_the_group_is_green(service) -> None:
    response = service.assess(
        _request(
            B, bank="MB", claim_context=_claim(guild_hash="g_demo_lop5a", claimed_role="treasurer")
        ),
        "r8",
    )

    assert response.verdict == "green"
    assert response.reason_codes == ["matches_declared_account"]
    assert response.official_alternative is None


def test_a_declared_group_account_does_not_confirm_an_org_claim(service) -> None:
    # D-048: claiming an org and paying the group's fund account must not be green
    response = service.assess(
        _request(
            B,
            bank="MB",
            claim_context=_claim(claimed_org_raw="EVN-demo", guild_hash="g_demo_lop5a"),
        ),
        "r9",
    )

    assert response.verdict == "red"
    assert "C2" in [c.code for c in response.contradictions]


def test_amount_band_does_not_change_the_verdict(service) -> None:
    verdicts = {
        service.assess(
            _request(A, amount_band=band, claim_context=_claim(claimed_org_raw="EVN-demo")), "r"
        ).verdict
        for band in ("lt_1m", "1m_10m", "10m_50m", "gt_50m")
    }

    assert verdicts == {"green"}


# --- evidence mode ------------------------------------------------------------------------


def _add_simulation(engine: Engine, hmac_key: bytes, account_no: str) -> None:
    now = datetime.now(UTC)
    with Session(engine) as session:
        session.add(
            Evidence(
                evidence_id=uuid4(),
                indicator_type="account",
                indicator_key=_key(account_no, hmac_key),
                indicator_display="*********0040",
                scam_type="investment",
                source="simulation",
                status="simulation",
                distinct_reporters=1,
                first_seen=now,
                last_seen=now,
                expires_at=datetime(2999, 12, 31, tzinfo=UTC),
                is_synthetic=True,
            )
        )
        session.commit()


def test_simulation_evidence_only_counts_in_demo_mode(service, seeded_db, hmac_key) -> None:
    _add_simulation(seeded_db, hmac_key, "9990000000040")

    live = service.assess(_request("9990000000040", mode="live"), "r10")
    demo = service.assess(_request("9990000000040", mode="demo"), "r11")

    assert (live.verdict, live.demo_data_used) == ("grey", False)
    assert (demo.verdict, demo.demo_data_used) == ("red", True)
    assert live.evidence == [] and len(demo.evidence) == 1


# --- live/demo isolation (T-22a, D-061) ---------------------------------------------------------


def test_live_mode_does_not_trust_a_synthetic_org_but_demo_does(service) -> None:
    claim = _claim(claimed_org_raw="EVN-demo")

    live = service.assess(_request(A, mode="live", claim_context=claim), "r20")
    demo = service.assess(_request(A, mode="demo", claim_context=claim), "r21")

    assert demo.verdict == "green"
    assert live.verdict != "green"
    assert "org_not_in_registry" in live.reason_codes  # claimed, but unknown to the live registry
    assert live.claim_used is not None and live.claim_used.claimed_org_id is None
    assert live.official_alternative is None


def test_live_mode_does_not_trust_a_synthetic_group_but_demo_does(service) -> None:
    claim = _claim(guild_hash="g_demo_lop5a", claimed_role="treasurer")
    # the demo group's declared fund account (golden G2): MB 9990000000002
    live = service.assess(_request(B, bank="MB", mode="live", claim_context=claim), "r22")
    demo = service.assess(_request(B, bank="MB", mode="demo", claim_context=claim), "r23")

    assert demo.verdict == "green"
    assert live.verdict != "green"


def test_the_name_inquiry_mock_is_demo_only(service) -> None:
    demo = service.assess(_request(D, mode="demo"), "r24")
    live = service.assess(_request(D, mode="live"), "r25")

    assert demo.name_inquiry is not None and demo.name_inquiry.holder_type == "personal"
    assert live.name_inquiry is not None and live.name_inquiry.holder_type == "unknown"


def test_a_synthetic_holder_cannot_fire_c3_in_live_mode(service) -> None:
    claim = _claim(claimed_role="police")

    live = service.assess(_request(D, mode="live", claim_context=claim), "r26")
    demo = service.assess(_request(D, mode="demo", claim_context=claim), "r27")

    assert [c.code for c in demo.contradictions] == ["C3"]  # the same request fires C3 in demo
    assert "C3" not in {c.code for c in live.contradictions}
    assert live.name_inquiry is not None and live.name_inquiry.holder_type == "unknown"


def test_live_mode_ignores_synthetic_evidence(service) -> None:
    live = service.assess(_request(C, mode="live"), "r30")  # R1 account: synthetic verified row
    demo = service.assess(_request(C, mode="demo"), "r31")

    assert (live.verdict, live.demo_data_used) == ("grey", False)
    assert live.evidence == [] and (
        live.evidence_summary.verified,
        live.evidence_summary.unverified,
    ) == (0, 0)
    assert (demo.verdict, demo.demo_data_used) == ("red", True)
    assert len(demo.evidence) == 1


def test_demo_data_used_is_false_when_a_demo_check_used_only_real_data(
    service, seeded_db, hmac_key
) -> None:
    key = _key("9990000000041", hmac_key)
    now = datetime.now(UTC)
    with Session(seeded_db) as session:
        session.add(
            Evidence(
                evidence_id=uuid4(),
                indicator_type="account",
                indicator_key=key,
                indicator_display="*********0041",
                scam_type="impersonation_org",
                source="mod_confirmed",
                status="verified",
                distinct_reporters=1,
                first_seen=now,
                last_seen=now,
                expires_at=now + timedelta(days=30),
                is_synthetic=False,
            )
        )
        session.commit()

    demo = service.assess(_request("9990000000041", mode="demo"), "r32")
    live = service.assess(_request("9990000000041", mode="live"), "r33")

    assert (demo.verdict, demo.demo_data_used) == ("red", False)  # real evidence, not synthetic
    assert (live.verdict, live.demo_data_used) == ("red", False)  # real evidence counts in live


# --- screening_id (K07 stub) --------------------------------------------------------------


def test_unknown_screening_id_is_ignored_with_a_reason(service) -> None:
    request = _request(
        A, screening_id="scr_unknown", claim_context=_claim(claimed_org_raw="EVN-demo")
    )

    response = service.assess(request, "r12")

    assert response.verdict == "green"  # the claim_context still applies
    assert response.reason_codes == ["matches_official_account", "screening_expired"]


def test_screening_id_wins_over_claim_context(service, screening_cache) -> None:
    screening_cache.put(
        "scr_1",
        ClaimContext(claimed_org_raw="Quy ABC", source="discord_message"),
        datetime.now(UTC),
        mode="demo",
    )
    request = _request(A, screening_id="scr_1", claim_context=_claim(claimed_org_raw="EVN-demo"))

    response = service.assess(request, "r13")

    assert response.verdict == "amber"  # the cached claim (unknown org) was used, not EVN-demo
    assert response.claim_used is not None
    assert response.claim_used.source == "discord_message"
    assert "screening_expired" not in response.reason_codes


def test_an_expired_screening_id_is_ignored(make_service, screening_cache) -> None:
    now = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
    screening_cache.put(
        "scr_1", ClaimContext(claimed_org_raw="Quy ABC", source="discord_message"), now, mode="demo"
    )
    service = make_service(clock=lambda: now + timedelta(minutes=31))

    response = service.assess(_request(H, screening_id="scr_1"), "r14")

    assert response.reason_codes == ["no_data", "screening_expired"]


def test_a_demo_screening_id_does_not_work_in_a_live_request(service, screening_cache) -> None:
    # N2 (D-081): the same account and id are green in demo and must not be green in live.
    screening_cache.put(
        "scr_1",
        ClaimContext(claimed_org_raw="EVN-demo", source="discord_message"),
        datetime.now(UTC),
        mode="demo",
    )

    demo = service.assess(_request(A, screening_id="scr_1"), "r15")
    live = service.assess(_request(A, screening_id="scr_1", mode="live"), "r16")

    assert demo.verdict == "green"
    assert "screening_expired" not in demo.reason_codes
    assert live.verdict != "green"
    assert "screening_expired" in live.reason_codes


# --- audit log and privacy ----------------------------------------------------------------


def test_every_verdict_writes_one_audit_row_with_no_raw_identifiers(
    service, seeded_db, hmac_key
) -> None:
    request = _request(A, transfer_memo=MEMO, claim_context=_claim(claimed_org_raw="EVN-demo"))

    response = service.assess(request, "req_audit_1")

    with seeded_db.connect() as connection:
        rows = connection.execute(text("SELECT * FROM audit_log")).mappings().all()
    assert len(rows) == 1
    row = rows[0]
    assert row["request_id"] == "req_audit_1"
    assert row["recipient_key"] == _key(A, hmac_key)
    assert (row["verdict"], row["policy_version"]) == ("green", POLICY_VERSION)
    assert row["latency_ms"] == response.latency_ms
    assert "matches_official_account" in row["reason_codes"]
    dump = _dump(seeded_db)
    assert A not in dump
    assert "SECRET-MEMO-TEXT" not in dump
    assert "999000" not in dump


def test_contradiction_reason_codes_are_audited_too(service, seeded_db) -> None:
    service.assess(_request(C), "req_audit_2")

    with seeded_db.connect() as connection:
        codes = connection.execute(text("SELECT reason_codes FROM audit_log")).scalar_one()
    assert codes == ["confirmed_indicator"]


def test_the_memo_and_account_number_never_reach_the_log(service, caplog) -> None:
    with caplog.at_level(logging.DEBUG):
        service.assess(_request(A, transfer_memo=MEMO), "req_log")

    assert A not in caplog.text
    assert "SECRET-MEMO-TEXT" not in caplog.text


def test_the_response_never_contains_the_raw_account_or_memo(service) -> None:
    response = service.assess(_request(A, transfer_memo=MEMO), "r15")

    body = response.model_dump_json()
    assert A not in body
    assert "SECRET-MEMO-TEXT" not in body


# --- errors never become a verdict ---------------------------------------------------------


@pytest.mark.parametrize(
    ("bank", "account_no", "status", "code"),
    [
        ("VCB", "12AB", 422, "invalid_recipient"),
        ("VCB", "12345", 422, "invalid_recipient"),
        ("NoSuchBank", "9990000000001", 422, "unknown_bank"),
    ],
)
def test_unusable_input_is_a_422_that_does_not_echo_it(service, bank, account_no, status, code):
    with pytest.raises(ApiError) as caught:
        service.assess(_request(account_no, bank=bank), "r16")

    assert (caught.value.status_code, caught.value.code.value) == (status, code)
    assert account_no not in caught.value.message
    assert bank not in caught.value.message or bank == "VCB"


def test_a_broken_qr_payload_is_invalid_qr(service) -> None:
    request = TransferRiskRequest(
        recipient=RecipientInput(vietqr_payload="not-a-qr-payload"), amount_band="lt_1m"
    )

    with pytest.raises(ApiError) as caught:
        service.assess(request, "r17")

    assert (caught.value.status_code, caught.value.code.value) == (422, "invalid_qr")
    assert "not-a-qr-payload" not in caught.value.message


def _valid_qr_payload() -> str:
    for path in sorted(QR_DIR.glob("*.json")):
        data = json.loads(path.read_text("utf-8"))
        if data.get("id") == "Q01":
            return data["payload"]
    raise AssertionError("fixture Q01 not found")


def test_a_qr_payload_sent_with_the_manual_fields_is_refused(service) -> None:
    # D-070 (replaces "payload wins"): Q01 is account 9990000000001 (no evidence) and the manual
    # fields name account C (verified evidence). Choosing either would check one account while the
    # client may pay the other, so the request is refused before any lookup.
    request = TransferRiskRequest(
        recipient=RecipientInput(vietqr_payload=_valid_qr_payload(), bank="VCB", account_no=C),
        amount_band="lt_1m",
        mode="demo",
    )

    with pytest.raises(ApiError) as caught:
        service.assess(request, "r18")

    assert (caught.value.status_code, caught.value.code.value) == (422, "invalid_recipient")
    assert C not in caught.value.message


def test_a_valid_qr_payload_alone_is_resolved(service) -> None:
    request = TransferRiskRequest(
        recipient=RecipientInput(vietqr_payload=_valid_qr_payload()),
        amount_band="lt_1m",
        mode="demo",
    )

    response = service.assess(request, "r18b")

    assert response.recipient.source == "vietqr"
    assert response.recipient.account_masked == "*********0001"
    # Intended drift under st-policy-0.4 (D-118): Q01's account is the synthetic evn_demo official
    # account, so with no claim rule 4b answers green instead of the 0.3 grey.
    assert response.verdict == "green"
    assert response.reason_codes == ["registry_official_account"]
    assert response.registry_match is not None and response.registry_match.org_id == "evn_demo"
    assert response.demo_data_used is True


def test_a_storage_failure_is_a_503_never_a_verdict(hmac_key: bytes, caplog) -> None:
    dead = create_engine(
        "postgresql+psycopg://nobody:nothing@127.0.0.1:1/none", connect_args={"connect_timeout": 1}
    )
    service = TransferRiskService(
        make_session_factory(dead),
        hmac_key,
        NameInquiryMock({}),
        screening=None,  # type: ignore[arg-type]  # not reached: the database fails first
    )

    with caplog.at_level(logging.ERROR), pytest.raises(ApiError) as caught:
        service.assess(_request(A, claim_context=_claim(claimed_org_raw="EVN-demo")), "req_down")

    assert caught.value.status_code == 503
    assert A not in caplog.text and "nothing" not in caplog.text  # no account, no password
    dead.dispose()
