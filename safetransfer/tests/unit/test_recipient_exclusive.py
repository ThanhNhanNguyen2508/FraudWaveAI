"""D-070: a recipient is either a VietQR payload or a bank + account, never both (no database).

The old rule let the payload win, so a check could validate the QR account while the manual
fields named another one (eval case EV-131). Sending both is now 422 invalid_recipient on every
endpoint that takes a RecipientInput, before any field is read and before any database access.
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from fraudweave.api.errors import ApiError
from fraudweave.api.main import create_app
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.contracts import (
    EvidenceCreateRequest,
    IndicatorInput,
    RecipientInput,
)
from fraudweave.config import Settings, WebSettings
from fraudweave.evidence.ingestion import EvidenceIngestionService
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.service import TransferRiskService, normalize_recipient

ROOT = Path(__file__).resolve().parents[2]
HMAC_KEY = b"unit-test-only-hmac-key-0123456789abcdef"
API_KEY = "test-only-api-key-0123456789"
ACCOUNT = "9990000000003"
WEB_HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": "http://localhost:8000"}


def _payload(fixture_id: str = "Q01") -> str:
    for path in sorted((ROOT / "contracts" / "fixtures" / "qr").glob("*.json")):
        data = json.loads(path.read_text("utf-8"))
        if data.get("id") == fixture_id:
            return data["payload"]
    raise AssertionError(f"fixture {fixture_id} not found")


PAYLOAD = _payload()
BOTH = [
    {"vietqr_payload": PAYLOAD, "bank": "VCB"},
    {"vietqr_payload": PAYLOAD, "account_no": ACCOUNT},
    {"vietqr_payload": PAYLOAD, "bank": "VCB", "account_no": ACCOUNT},
    {"vietqr_payload": PAYLOAD, "bank": "", "account_no": ""},
    {"vietqr_payload": "", "bank": "VCB", "account_no": ACCOUNT},
    {"vietqr_payload": "not-a-qr-payload", "bank": "VCB", "account_no": ACCOUNT},
]
BOTH_IDS = ["bank", "account", "both", "empty_manual", "empty_payload", "broken_payload"]


def _no_database():
    raise AssertionError("the database must not be reached")


@pytest.mark.parametrize("fields", BOTH, ids=BOTH_IDS)
def test_both_forms_are_refused_before_either_is_read(fields) -> None:
    with pytest.raises(ApiError) as caught:
        normalize_recipient(RecipientInput(**fields), HMAC_KEY)

    assert (caught.value.status_code, caught.value.code.value) == (422, "invalid_recipient")
    assert ACCOUNT not in caught.value.message and PAYLOAD not in caught.value.message


@pytest.mark.parametrize(
    "fields",
    [
        {"vietqr_payload": PAYLOAD},
        {"vietqr_payload": PAYLOAD, "bank": None, "account_no": None},  # JSON null = not sent
        {"bank": "VCB", "account_no": ACCOUNT},
        {"bank": "VCB", "account_no": ACCOUNT, "vietqr_payload": None},
    ],
    ids=["payload", "payload_nulls", "manual", "manual_null_payload"],
)
def test_one_form_alone_is_accepted(fields) -> None:
    recipient = normalize_recipient(RecipientInput(**fields), HMAC_KEY)

    assert recipient.recipient_key.startswith("rk_")


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"bank": "VCB"},
        {"account_no": ACCOUNT},
        {"vietqr_payload": ""},
        {"bank": "", "account_no": ""},
    ],
    ids=["nothing", "bank_only", "account_only", "empty_payload_only", "empty_manual_only"],
)
def test_partial_or_empty_input_is_still_a_schema_error(fields) -> None:
    with pytest.raises(ValidationError):
        RecipientInput(**fields)


def _service() -> TransferRiskService:
    mock = NameInquiryMock.from_file(ROOT / "data" / "mock" / "name_inquiry.json", HMAC_KEY)
    return TransferRiskService(_no_database, HMAC_KEY, mock, InMemoryScreeningCache())  # type: ignore[arg-type]


def _app(web_mode: str = "off"):
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=HMAC_KEY,
        api_keys={"test": API_KEY},
        web=WebSettings(mode=web_mode),  # type: ignore[arg-type]
    )
    return create_app(settings=settings, service=_service())


def test_transfer_risk_over_http_refuses_both_forms_without_a_verdict() -> None:
    client = TestClient(_app(), headers={"X-API-Key": API_KEY})
    body = {"recipient": BOTH[2], "amount_band": "1m_10m", "mode": "demo"}

    response = client.post("/v1/transfer-risk", json=body)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_recipient"
    assert "verdict" not in response.text
    assert ACCOUNT not in response.text and PAYLOAD not in response.text


def test_the_web_check_refuses_both_forms_without_a_verdict() -> None:
    client = TestClient(_app("demo"), base_url="http://localhost:8000", headers=WEB_HEADERS)
    body = {"recipient": BOTH[2], "amount_band": "1m_10m"}

    response = client.post("/web/api/check", json=body)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_recipient"
    assert "verdict" not in response.text
    assert ACCOUNT not in response.text and PAYLOAD not in response.text


def test_evidence_ingestion_refuses_both_forms_before_the_database() -> None:
    service = EvidenceIngestionService(_no_database, HMAC_KEY, {"bot": frozenset({"user_report"})})  # type: ignore[arg-type]
    request = EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=RecipientInput(**BOTH[2])),
        scam_type="other",
        source="user_report",
    )

    with pytest.raises(ApiError) as caught:
        service.ingest(request, "req_x", "bot")

    assert (caught.value.status_code, caught.value.code.value) == (422, "invalid_recipient")


def test_simulation_evidence_with_both_forms_is_the_same_422() -> None:
    service = EvidenceIngestionService(
        _no_database,  # type: ignore[arg-type]
        HMAC_KEY,
        {"bot": frozenset({"simulation"})},
    )
    request = EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=RecipientInput(**BOTH[2])),
        scam_type="other",
        source="simulation",
    )

    with pytest.raises(ApiError) as caught:
        service.ingest(request, "req_x", "bot")

    assert (caught.value.status_code, caught.value.code.value) == (422, "invalid_recipient")
