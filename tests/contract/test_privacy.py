"""A raw account number sent by a client must not surface in logs, responses or error details."""

import logging

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from fraudweave.api.errors import register_error_handlers
from fraudweave.common.contracts import NormalizedRecipient, TransferRiskRequest

RAW_ACCOUNT = "1234567890123"
RAW_MEMO = "tien dien thang 11"
RK = "rk_" + "ab12" * 8


def _client() -> TestClient:
    app = FastAPI()
    register_error_handlers(app)

    @app.post("/ok")
    def ok(req: TransferRiskRequest) -> NormalizedRecipient:
        logging.getLogger("test").info("request %r", req)  # repr must not carry raw values
        return NormalizedRecipient(
            bank_bin="970436",
            bank_short="VCB",
            account_masked="*********4567",
            recipient_key=RK,
            kind="account",
            source="manual",
        )

    @app.post("/http-error")
    def http_error(req: TransferRiskRequest) -> None:
        raise HTTPException(400, {"recipient": req.recipient.account_no})

    @app.post("/crash")
    def crash(req: TransferRiskRequest) -> None:
        raise RuntimeError(f"failed for {req.recipient.account_no} {req!r}")

    return TestClient(app, raise_server_exceptions=False)


def _body(**overrides: object) -> dict:
    base = {
        "recipient": {"bank": "VCB", "account_no": RAW_ACCOUNT},
        "amount_band": "lt_1m",
        "transfer_memo": RAW_MEMO,
    }
    return {**base, **overrides}


@pytest.mark.parametrize(
    ("path", "body", "status"),
    [
        ("/ok", _body(), 200),
        ("/ok", _body(amount_band="5m"), 400),
        ("/ok", _body(unknown=1), 400),
        ("/ok", _body(recipient={"account_no": RAW_ACCOUNT}), 422),  # no bank
        ("/ok", _body(recipient={"bank": "VCB", "account_no": RAW_ACCOUNT, RAW_ACCOUNT: 1}), 400),
        ("/ok", _body(recipient={"bank": "VCB", "account_no": int(RAW_ACCOUNT)}), 400),
        ("/http-error", _body(), 400),
        ("/crash", _body(), 500),
    ],
)
def test_raw_account_and_memo_never_appear_in_response_or_logs(
    caplog: pytest.LogCaptureFixture, path: str, body: dict, status: int
) -> None:
    with caplog.at_level(logging.DEBUG):
        resp = _client().post(path, json=body)

    assert resp.status_code == status
    for text in (resp.text, str(dict(resp.headers)), caplog.text):
        assert RAW_ACCOUNT not in text
        assert RAW_MEMO not in text


def test_error_envelope_detail_for_invalid_recipient_has_no_raw_value() -> None:
    resp = _client().post("/ok", json=_body(recipient={"account_no": RAW_ACCOUNT}))

    error = resp.json()["error"]
    assert resp.status_code == 422
    assert error["code"] == "invalid_recipient"
    assert RAW_ACCOUNT not in error["message"]
