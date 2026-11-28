"""POST /v1/transfer-risk: auth, error envelope and fail-closed behaviour (T-19, K03).

Most tests use a stub service so they need no database; the ones that need the real service take
the `client` fixture (Postgres) and are skipped without FW_TEST_DATABASE_URL.
"""

import logging

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.main import create_app
from fraudweave.common.contracts import NormalizedRecipient, TransferRiskResponse
from fraudweave.config import Settings

KEY = "test-only-api-key-0123456789"
BODY = {
    "recipient": {"bank": "VCB", "account_no": "9990000000001"},
    "amount_band": "1m_10m",
}


def _canned_response() -> TransferRiskResponse:
    return TransferRiskResponse(
        verdict="grey",
        recommended_action="verify_by_call",
        recipient=NormalizedRecipient(
            bank_bin="970436",
            bank_short="VCB",
            account_masked="*********0001",
            recipient_key="rk_" + "0" * 32,
            kind="account",
            source="manual",
        ),
        reason_codes=["no_data"],
        policy_version="st-policy-0.2",
        latency_ms=1,
    )


class StubService:
    def __init__(self, outcome=None) -> None:
        self.outcome = outcome
        self.calls: list[tuple[object, str]] = []

    def assess(self, request, request_id):
        self.calls.append((request, request_id))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome or _canned_response()


def _client(service: StubService, **headers) -> TestClient:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"web": KEY, "simulator": "another-test-only-key-9876543210"},
    )
    return TestClient(create_app(settings=settings, service=service), headers=headers)  # type: ignore[arg-type]


# --- authentication -----------------------------------------------------------------------


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}, {"X-API-Key": ""}])
def test_a_missing_or_wrong_api_key_is_401(headers) -> None:
    service = StubService()
    client = _client(service)

    response = client.post("/v1/transfer-risk", json=BODY, headers=headers)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_api_key"
    assert response.json()["error"]["request_id"]
    assert service.calls == []  # the service is never reached without a key


@pytest.mark.parametrize("key", [KEY, "another-test-only-key-9876543210"])
def test_each_client_key_is_accepted(key: str) -> None:
    client = _client(StubService())

    response = client.post("/v1/transfer-risk", json=BODY, headers={"X-API-Key": key})

    assert response.status_code == 200
    assert response.json()["verdict"] == "grey"


def test_a_malformed_body_without_a_key_reveals_nothing_about_validation() -> None:
    response = _client(StubService()).post("/v1/transfer-risk", json={"junk": 1})

    assert response.status_code == 401


def test_a_body_that_is_not_json_is_rejected_before_the_key_is_checked() -> None:
    # FastAPI parses the JSON body before running dependencies, so this is a 400, not a 401.
    # It reveals nothing about the data or the key; pinned so a change is noticed.
    response = _client(StubService()).post(
        "/v1/transfer-risk", content="{not json", headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"


def test_the_openapi_error_responses_use_the_contract_envelope() -> None:
    schema = create_app().openapi()["paths"]["/v1/transfer-risk"]["post"]["responses"]

    assert set(schema) == {"200", "400", "401", "422", "429", "500", "503"}
    for code in ("400", "401", "422", "429", "500", "503"):
        ref = schema[code]["content"]["application/json"]["schema"]["$ref"]
        assert ref.endswith("/ErrorResponse"), code
    assert "Retry-After" in schema["429"]["headers"]


def test_the_api_key_never_appears_in_responses_or_logs(caplog) -> None:
    client = _client(StubService(RuntimeError("boom")))

    with caplog.at_level(logging.DEBUG):
        ok = client.post("/v1/transfer-risk", json=BODY, headers={"X-API-Key": KEY})
        bad = client.post("/v1/transfer-risk", json=BODY, headers={"X-API-Key": "secret-guess-123"})

    assert KEY not in ok.text + bad.text + caplog.text
    assert "secret-guess-123" not in bad.text + caplog.text


# --- request validation and the error envelope ---------------------------------------------


def test_unknown_request_fields_are_a_400() -> None:
    response = _client(StubService()).post(
        "/v1/transfer-risk", json={**BODY, "surprise": 1}, headers={"X-API-Key": KEY}
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"


def test_missing_recipient_parts_are_not_a_verdict() -> None:
    response = _client(StubService()).post(
        "/v1/transfer-risk",
        json={"recipient": {"bank": "VCB"}, "amount_band": "lt_1m"},
        headers={"X-API-Key": KEY},
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_recipient"
    assert "verdict" not in response.json()


def test_a_service_error_keeps_its_status_and_envelope() -> None:
    error = ApiError(503, ErrorCode.INTERNAL_ERROR, "The check is temporarily unavailable")
    response = _client(StubService(error)).post(
        "/v1/transfer-risk", json=BODY, headers={"X-API-Key": KEY}
    )

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "internal_error"
    assert "verdict" not in response.json()


def test_an_unexpected_exception_is_a_500_without_a_verdict(caplog) -> None:
    client = _client(StubService(RuntimeError("account 9990000000001 exploded")))

    with caplog.at_level(logging.DEBUG):
        response = client.post("/v1/transfer-risk", json=BODY, headers={"X-API-Key": KEY})

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "verdict" not in response.json()
    assert "9990000000001" not in response.text + caplog.text


def test_a_well_formed_request_id_is_echoed_and_a_bad_one_is_replaced() -> None:
    service = StubService()
    client = _client(service)

    ok = client.post(
        "/v1/transfer-risk", json=BODY, headers={"X-API-Key": KEY, "X-Request-Id": "abc-123"}
    )
    odd = client.post(
        "/v1/transfer-risk", json=BODY, headers={"X-API-Key": KEY, "X-Request-Id": "bad id!"}
    )

    assert ok.headers["X-Request-Id"] == "abc-123"
    assert service.calls[0][1] == "abc-123"
    assert odd.headers["X-Request-Id"].startswith("req_")


def test_the_request_body_reaches_the_service_typed() -> None:
    service = StubService()
    _client(service).post(
        "/v1/transfer-risk", json={**BODY, "mode": "demo"}, headers={"X-API-Key": KEY}
    )

    request = service.calls[0][0]
    assert request.mode == "demo"  # type: ignore[attr-defined]
    assert request.amount_band == "1m_10m"  # type: ignore[attr-defined]


# --- missing configuration fails closed ----------------------------------------------------


def test_an_app_without_configuration_answers_500_not_a_verdict(monkeypatch) -> None:
    for name in ("API_KEYS", "DATABASE_URL", "FW_HMAC_KEY"):
        monkeypatch.delenv(name, raising=False)
    client = TestClient(create_app())

    response = client.post("/v1/transfer-risk", json=BODY, headers={"X-API-Key": KEY})

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "verdict" not in response.json()
    assert client.get("/v1/health").status_code == 200  # liveness does not need configuration


# --- real service on Postgres --------------------------------------------------------------


def test_end_to_end_verdict_with_audit_and_headers(client: TestClient) -> None:
    body = {
        **BODY,
        "claim_context": {"claimed_org_raw": "EVN-demo", "source": "user_declared"},
        "mode": "demo",  # EVN-demo is a synthetic org: only demo mode may trust it (T-22a)
    }

    response = client.post("/v1/transfer-risk", json=body, headers={"X-Request-Id": "req_e2e_1"})

    assert response.status_code == 200
    assert response.headers["X-Request-Id"] == "req_e2e_1"
    data = response.json()
    assert data["verdict"] == "green"
    assert data["recipient"]["account_masked"] == "*********0001"
    assert "9990000000001" not in response.text


def test_an_invalid_account_is_a_422_envelope_from_the_real_service(client: TestClient) -> None:
    response = client.post(
        "/v1/transfer-risk", json={**BODY, "recipient": {"bank": "VCB", "account_no": "12AB"}}
    )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_recipient"
    assert "12AB" not in response.text
