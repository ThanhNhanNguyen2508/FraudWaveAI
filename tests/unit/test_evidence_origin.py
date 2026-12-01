"""Server-decided evidence origin (T-27, D-088, K05 DRAFT-TV3).

Evidence is synthetic when the source is `simulation` or the recipient account is in the synthetic
`999000` range (manual entry or VietQR); the client cannot declare it. Tests without a database
fixture use a session factory that fails if reached, which proves nothing was written. The rest run
on the throwaway Postgres and are skipped without FW_TEST_DATABASE_URL. Real-range test accounts
use `999100...` (only in the test database); `9990000000900` is a synthetic account that no
seed file contains.
"""

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError
from fraudweave.api.main import create_app
from fraudweave.common.banks import UnknownBankError
from fraudweave.common.contracts import (
    EvidenceCreateRequest,
    EvidenceSource,
    IndicatorInput,
    RecipientInput,
)
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import InvalidRecipientError
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.common.vietqr.parse import InvalidQrError, parse_vietqr, vietqr_account_number
from fraudweave.common.vietqr.tlv import parse_tlv
from fraudweave.config import Settings
from fraudweave.evidence.ingestion import EvidenceIngestionService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence

SYN = "9990000000900"  # synthetic range, in no seed file
SYN_VIA_QR = "9990000000901"
REAL = "9991000000900"  # real range (D-088): only 999000... is synthetic
BANK_BIN = "970436"  # VCB
BOT, USER = "bot", "user"
BOT_KEY, USER_KEY = "test-only-bot-key-0123456789", "test-only-user-key-9876543210"
ALL_GRANTED: frozenset[EvidenceSource] = frozenset(
    {"mod_confirmed", "public_warning", "curated_feed", "simulation"}
)
QR_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "qr"


class _Reached(Exception):
    """The request passed every check before the database."""


def _unreachable_session():
    raise _Reached


def _no_db_service(hmac_key: bytes, grants=None) -> EvidenceIngestionService:
    grants = {BOT: ALL_GRANTED} if grants is None else grants
    return EvidenceIngestionService(_unreachable_session, hmac_key, grants)  # type: ignore[arg-type]


def _request(
    source: str, account: str = SYN, *, scam_type: str = "impersonation_role", **fields
) -> EvidenceCreateRequest:
    return EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=RecipientInput(bank="VCB", account_no=account)),
        scam_type=scam_type,  # type: ignore[arg-type]
        source=source,  # type: ignore[arg-type]
        **fields,
    )


def _qr_request(source: str, account: str) -> EvidenceCreateRequest:
    payload = encode_vietqr(BANK_BIN, account, amount=None, memo=None)
    return EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=RecipientInput(vietqr_payload=payload)),
        scam_type="impersonation_role",
        source=source,  # type: ignore[arg-type]
    )


def _rows(engine: Engine) -> list[Evidence]:
    with Session(engine) as session:
        return list(session.scalars(select(Evidence)))


# --- refusals that need no database ------------------------------------------------------------


def test_mod_confirmed_on_a_synthetic_account_needs_the_grant(
    hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    service = _no_db_service(hmac_key, {BOT: frozenset({"mod_confirmed"})})

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        service.ingest(_request("mod_confirmed"), "req_x", USER)  # USER has no grant

    assert caught.value.status_code == 403  # raised before the database factory could be called
    assert SYN not in caplog.text and SYN not in caught.value.message


def test_a_granted_mod_confirmed_on_a_synthetic_account_gets_to_the_database(
    hmac_key: bytes,
) -> None:
    with pytest.raises(_Reached):
        _no_db_service(hmac_key, {BOT: frozenset({"mod_confirmed"})}).ingest(
            _request("mod_confirmed"), "req_x", BOT
        )


@pytest.mark.parametrize(
    "source,extra",
    [("curated_feed", {}), ("public_warning", {"source_url": "https://example.invalid/warning"})],
)
@pytest.mark.parametrize("by_qr", [False, True], ids=["manual", "qr"])
def test_curated_feed_and_public_warning_on_a_synthetic_account_are_a_400(
    source: str, extra: dict, by_qr: bool, hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    request = (
        EvidenceCreateRequest(
            indicator_input=_qr_request(source, SYN).indicator_input,
            scam_type="impersonation_role",
            source=source,  # type: ignore[arg-type]
            **extra,
        )
        if by_qr
        else _request(source, **extra)
    )

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        _no_db_service(hmac_key).ingest(request, "req_x", BOT)  # a failing factory: no DB write

    assert caught.value.status_code == 400
    assert caught.value.code.value == "bad_request"
    assert SYN not in caught.value.message and SYN not in caplog.text
    assert "example.invalid" not in caught.value.message


@pytest.mark.parametrize("source", ["curated_feed", "public_warning"])
def test_curated_sources_on_a_real_account_still_reach_the_database(
    source: str, hmac_key: bytes
) -> None:
    extra = {"source_url": "https://example.invalid/warning"} if source == "public_warning" else {}

    with pytest.raises(_Reached):
        _no_db_service(hmac_key).ingest(_request(source, REAL, **extra), "req_x", BOT)


def test_simulation_on_a_real_range_account_is_still_a_400(hmac_key: bytes) -> None:
    with pytest.raises(ApiError) as caught:
        _no_db_service(hmac_key).ingest(_request("simulation", REAL), "req_x", BOT)

    assert caught.value.status_code == 400
    assert REAL not in caught.value.message


def test_a_synthetic_user_report_gets_to_the_database_without_a_grant(hmac_key: bytes) -> None:
    with pytest.raises(_Reached):
        _no_db_service(hmac_key, {}).ingest(_request("user_report"), "req_x", USER)


# --- vietqr_account_number ---------------------------------------------------------------------

QR_CASES = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(QR_DIR.glob("*.json"))]
VALID = [c for c in QR_CASES if c["expected"]["outcome"] == "ok"]
INVALID = [c for c in QR_CASES if c["expected"]["outcome"] == "error"]
ERRORS = {
    "invalid_qr": InvalidQrError,
    "unknown_bank": UnknownBankError,
    "invalid_recipient": InvalidRecipientError,
}


@pytest.mark.parametrize("case", VALID, ids=[c["id"] for c in VALID])
def test_vietqr_account_number_returns_the_normalised_account(case: dict) -> None:
    embedded = parse_tlv(parse_tlv(parse_tlv(case["payload"])["38"])["01"])["01"]

    account = vietqr_account_number(case["payload"])

    assert account == embedded
    assert account.endswith(case["expected"]["account_masked"][-4:])


@pytest.mark.parametrize("case", INVALID, ids=[c["id"] for c in INVALID])
def test_vietqr_account_number_raises_what_parse_vietqr_raises(case: dict, hmac_key: bytes) -> None:
    error_type = ERRORS[case["expected"]["error_code"]]

    with pytest.raises(error_type):
        vietqr_account_number(case["payload"])
    with pytest.raises(error_type):
        parse_vietqr(case["payload"], hmac_key)


# --- database-backed behaviour -----------------------------------------------------------------


def _service(engine: Engine, hmac_key: bytes) -> EvidenceIngestionService:
    return EvidenceIngestionService(make_session_factory(engine), hmac_key, {BOT: ALL_GRANTED})


def _add_row(engine: Engine, hmac_key: bytes, account: str, *, synthetic: bool) -> None:
    now = datetime.now(UTC)
    with Session(engine) as session, session.begin():
        session.add(
            Evidence(
                evidence_id=uuid4(),
                indicator_type="account",
                indicator_key=recipient_key(BANK_BIN, account, hmac_key),
                indicator_display="*********0900",
                scam_type="impersonation_role",
                source="mod_confirmed",
                status="verified",
                distinct_reporters=1,
                first_seen=now,
                last_seen=now,
                expires_at=datetime(2999, 1, 1, tzinfo=UTC),
                is_synthetic=synthetic,
            )
        )


def _snapshot(engine: Engine) -> list:
    return [
        (r.evidence_id, r.status, r.source, r.is_synthetic, r.distinct_reporters, r.last_seen)
        for r in _rows(engine)
    ]


def test_a_synthetic_user_report_is_stored_synthetic_and_a_real_one_is_not(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)

    synthetic = service.ingest(_request("user_report", SYN), "req_1", USER)
    real = service.ingest(_request("user_report", REAL), "req_2", USER)

    assert (synthetic.response.status, real.response.status) == ("unverified", "unverified")
    by_key = {r.indicator_key: r for r in _rows(clean_db)}
    assert by_key[recipient_key(BANK_BIN, SYN, hmac_key)].is_synthetic is True
    assert by_key[recipient_key(BANK_BIN, REAL, hmac_key)].is_synthetic is False


@pytest.mark.parametrize(
    ("account", "expected"), [(SYN_VIA_QR, True), (REAL, False)], ids=["synthetic", "real"]
)
def test_a_vietqr_report_gets_its_origin_from_the_account_inside_the_payload(
    clean_db: Engine, hmac_key: bytes, account: str, expected: bool
) -> None:
    _service(clean_db, hmac_key).ingest(_qr_request("user_report", account), "req_1", USER)

    (row,) = _rows(clean_db)
    assert row.is_synthetic is expected
    assert row.indicator_key == recipient_key(BANK_BIN, account, hmac_key)


def test_curated_feed_and_public_warning_on_a_synthetic_account_write_nothing(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    for source, extra in [
        ("curated_feed", {}),
        ("public_warning", {"source_url": "https://example.invalid/warning"}),
    ]:
        with pytest.raises(ApiError) as caught:
            service.ingest(_request(source, **extra), "req_1", BOT)
        assert caught.value.status_code == 400

    assert _rows(clean_db) == []


@pytest.mark.parametrize(
    ("account", "row_synthetic"),
    [(SYN, False), (REAL, True)],
    ids=["real_row_on_synthetic_account", "synthetic_row_on_real_account"],
)
def test_a_report_of_the_other_origin_is_refused_and_changes_nothing(
    clean_db: Engine, hmac_key: bytes, account: str, row_synthetic: bool
) -> None:
    _add_row(clean_db, hmac_key, account, synthetic=row_synthetic)
    before = _snapshot(clean_db)

    with pytest.raises(ApiError) as caught:
        _service(clean_db, hmac_key).ingest(
            _request("user_report", account, reporter_hash="r_origin001"), "req_1", USER
        )

    assert caught.value.status_code == 400
    assert _snapshot(clean_db) == before
    with Session(clean_db) as session:
        assert session.scalar(select(func.count()).select_from(Evidence)) == 1


# --- the demo lifecycle through the real HTTP stack --------------------------------------------


def _check(client: TestClient, mode: str) -> dict:
    response = client.post(
        "/v1/transfer-risk",
        json={
            "recipient": {"bank": "VCB", "account_no": SYN},
            "amount_band": "lt_1m",
            "mode": mode,
        },
    )
    assert response.status_code == 200
    return response.json()


def test_report_then_moderator_confirmation_on_one_synthetic_account_ends_red_in_demo_only(
    make_service, seeded_db: Engine, test_database_url: str, hmac_key: bytes
) -> None:
    grants = {BOT: frozenset({"mod_confirmed"})}
    settings = Settings(
        database_url=test_database_url,
        hmac_key=hmac_key,
        api_keys={BOT: BOT_KEY, USER: USER_KEY},
    )
    app = create_app(
        settings=settings,
        service=make_service(),
        evidence_service=EvidenceIngestionService(
            make_session_factory(seeded_db), hmac_key, grants
        ),
    )
    client = TestClient(app, headers={"X-API-Key": USER_KEY})
    bot = {"X-API-Key": BOT_KEY}
    body = {
        "indicator_input": {"recipient": {"bank": "VCB", "account_no": SYN}},
        "scam_type": "impersonation_role",
    }

    before = _check(client, "demo")
    assert before["verdict"] == "grey"
    assert (before["evidence_summary"]["verified"], before["evidence_summary"]["unverified"]) == (
        0,
        0,
    )

    reported = client.post("/v1/evidence", json={**body, "source": "user_report"})
    assert reported.status_code == 201 and reported.json()["status"] == "unverified"
    assert _check(client, "demo")["verdict"] == "amber"

    confirmed = client.post("/v1/evidence", json={**body, "source": "mod_confirmed"}, headers=bot)
    assert confirmed.status_code == 200
    assert confirmed.json()["evidence_id"] == reported.json()["evidence_id"]
    assert confirmed.json()["status"] == "verified" and confirmed.json()["merged"] is True

    demo = _check(client, "demo")
    assert demo["verdict"] == "red"
    assert "C5" in {c["code"] for c in demo["contradictions"]}
    assert demo["demo_data_used"] is True

    live = _check(client, "live")
    assert live["verdict"] == "grey"
    assert live["evidence"] == []
    assert (live["evidence_summary"]["verified"], live["evidence_summary"]["unverified"]) == (0, 0)
    assert live["demo_data_used"] is False

    (row,) = [
        r for r in _rows(seeded_db) if r.indicator_key == recipient_key(BANK_BIN, SYN, hmac_key)
    ]
    assert (row.is_synthetic, row.source, row.status) == (True, "mod_confirmed", "verified")
