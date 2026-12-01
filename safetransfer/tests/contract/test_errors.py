"""Error envelope (contract section 7): one shape for every non-2xx response."""

import logging

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from fraudweave.api.errors import ApiError, ErrorCode, register_error_handlers
from fraudweave.common.contracts import RecipientInput

SECRET_ACCOUNT = "9999888877776666"


class _Body(BaseModel):
    recipient: RecipientInput
    amount_band: str


def _client() -> TestClient:
    app = FastAPI()
    register_error_handlers(app)

    @app.post("/echo")
    def echo(body: _Body) -> dict:
        return {"ok": True}

    @app.get("/unknown-bank")
    def unknown_bank() -> None:
        raise ApiError(422, ErrorCode.UNKNOWN_BANK, "Bank is not supported")

    @app.get("/too-many")
    def too_many() -> None:
        raise HTTPException(429, "slow down", headers={"Retry-After": "30"})

    @app.get("/dict-detail")
    def dict_detail() -> None:
        raise HTTPException(400, {"account_no": SECRET_ACCOUNT})

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError(f"db password leaked {SECRET_ACCOUNT}")

    return TestClient(app, raise_server_exceptions=False)


def _assert_envelope(body: dict, code: str) -> dict:
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "request_id"}
    assert body["error"]["code"] == code
    return body["error"]


def test_api_error_uses_envelope_and_echoes_request_id() -> None:
    resp = _client().get("/unknown-bank", headers={"X-Request-Id": "req_abc"})

    assert resp.status_code == 422
    err = _assert_envelope(resp.json(), "unknown_bank")
    assert err["request_id"] == "req_abc"


def test_request_id_is_generated_when_header_missing() -> None:
    err = _assert_envelope(_client().get("/unknown-bank").json(), "unknown_bank")

    assert err["request_id"].startswith("req_")
    assert len(err["request_id"]) > len("req_")


def test_recipient_validation_error_is_422_without_echoing_input() -> None:
    resp = _client().post(
        "/echo", json={"recipient": {"account_no": SECRET_ACCOUNT}, "amount_band": "lt_1m"}
    )

    assert resp.status_code == 422
    _assert_envelope(resp.json(), "invalid_recipient")
    assert SECRET_ACCOUNT not in resp.text


def test_other_validation_error_is_400_bad_request() -> None:
    resp = _client().post("/echo", json={"recipient": {"vietqr_payload": "000201"}})

    assert resp.status_code == 400
    _assert_envelope(resp.json(), "bad_request")


def test_unhandled_exception_is_500_and_never_leaks_details() -> None:
    resp = _client().get("/boom")

    assert resp.status_code == 500
    _assert_envelope(resp.json(), "internal_error")
    assert SECRET_ACCOUNT not in resp.text
    assert "password" not in resp.text


def test_framework_http_errors_use_envelope() -> None:
    resp = _client().get("/missing")

    assert resp.status_code == 404
    _assert_envelope(resp.json(), "bad_request")


def test_error_codes_match_contract_table() -> None:
    assert {c.value for c in ErrorCode} == {
        "bad_request",
        "invalid_api_key",
        "invalid_recipient",
        "unknown_bank",
        "invalid_qr",
        "rate_limited",
        "internal_error",
        "engine_unavailable",
    }


def test_unhandled_exception_logs_type_only_and_same_request_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR):
        resp = _client().get("/boom")

    rid = resp.json()["error"]["request_id"]
    assert any(rid in r.getMessage() for r in caplog.records)
    assert SECRET_ACCOUNT not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)


def test_http_exception_headers_are_preserved() -> None:
    resp = _client().get("/too-many")

    assert resp.status_code == 429
    assert resp.headers["Retry-After"] == "30"
    _assert_envelope(resp.json(), "rate_limited")


def test_http_exception_dict_detail_is_not_echoed() -> None:
    resp = _client().get("/dict-detail")

    assert resp.status_code == 400
    assert SECRET_ACCOUNT not in resp.text


@pytest.mark.parametrize("bad", ["x" * 65, "has space", "a/b"])
def test_malformed_request_id_is_replaced(bad: str) -> None:
    resp = _client().get("/unknown-bank", headers={"X-Request-Id": bad})

    assert resp.json()["error"]["request_id"].startswith("req_")


@pytest.mark.parametrize(
    "body",
    [
        {"amount_band": "lt_1m"},  # recipient missing: caller bug
        {"recipient": {"account_no": 12345678, "bank": "VCB"}, "amount_band": "lt_1m"},
        {"recipient": {"vietqr_payload": "x", "0071001234567": 1}, "amount_band": "lt_1m"},
    ],
)
def test_caller_shape_bugs_are_400_and_do_not_echo_keys(body: dict) -> None:
    resp = _client().post("/echo", json=body)

    assert resp.status_code == 400
    assert "0071001234567" not in resp.text
