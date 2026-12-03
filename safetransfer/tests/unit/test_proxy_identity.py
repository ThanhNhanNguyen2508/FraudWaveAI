"""T-35a: who counts as "one visitor" behind a reverse proxy. No database, no network.

The deployment runs uvicorn with `--proxy-headers` and trusts exactly one address (the Docker
network gateway nginx arrives from) or, on a Unix socket, `*` because only nginx can open it.
These tests drive the same uvicorn middleware around the real app.
"""

import pytest
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from fraudweave.api.main import create_app
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.banks import load_bank_table
from fraudweave.config import Settings, WebSettings
from fraudweave.safetransfer.account_lookup import (
    GuardedAccountLookup,
    LookupLimits,
    LookupResult,
)

GATEWAY = "172.30.57.1"
ORIGIN = "http://localhost:8000"
QR_LIMIT = 3
HEADERS = {
    WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE,
    "Origin": ORIGIN,
    "Content-Type": "multipart/form-data; boundary=b",
}


class _Unused:
    """The requests below are rejected as invalid uploads before any service is called."""


class _SentProvider:
    """Answers like a provider that really received the request (so the slot is spent)."""

    def lookup(self, bank, account_no, *, client, retry_permit=None) -> LookupResult:
        return LookupResult("ok", holder_name="NGUYEN VAN TEST", sent=True)


def _app(trusted: str):
    settings = Settings(
        database_url="postgresql://unused:unused@127.0.0.1:1/unused",
        hmac_key=b"x" * 40,
        api_keys={"web": "unit-test-api-key-0123456789"},
        web=WebSettings(mode="demo", qr_per_visitor=QR_LIMIT, qr_global=100),
    )
    app = create_app(settings=settings, service=_Unused())  # type: ignore[arg-type]
    return ProxyHeadersMiddleware(app, trusted_hosts=trusted)


def _client(app, address) -> TestClient:
    return TestClient(app, base_url=ORIGIN, client=address)


def _send(client: TestClient, forwarded_for: str | None, times: int) -> list[int]:
    headers = dict(HEADERS)
    if forwarded_for is not None:
        headers["X-Forwarded-For"] = forwarded_for
    return [
        client.post("/web/api/qr", content=b"x", headers=headers).status_code for _ in range(times)
    ]


def test_visitors_behind_the_trusted_proxy_get_their_own_limits() -> None:
    client = _client(_app(GATEWAY), (GATEWAY, 40000))

    first = _send(client, "203.0.113.10", QR_LIMIT + 1)
    second = _send(client, "203.0.113.11", QR_LIMIT)

    assert first[:QR_LIMIT] == [400] * QR_LIMIT and first[-1] == 429
    assert second == [400] * QR_LIMIT


def test_a_client_that_is_not_the_proxy_cannot_choose_its_identity() -> None:
    client = _client(_app(GATEWAY), ("198.51.100.9", 40000))

    codes = [_send(client, f"203.0.113.{index}", 1)[0] for index in range(QR_LIMIT + 2)]

    assert codes == [400] * QR_LIMIT + [429] * 2


def test_without_a_forwarded_header_the_proxy_address_is_the_visitor() -> None:
    client = _client(_app(GATEWAY), (GATEWAY, 40000))

    assert _send(client, None, QR_LIMIT + 1)[-1] == 429


def test_a_client_supplied_entry_before_the_proxy_one_is_ignored() -> None:
    """nginx overwrites the header; even an appended list resolves to the nearest untrusted hop."""
    client = _client(_app(GATEWAY), (GATEWAY, 40000))

    codes = [_send(client, f"10.9.9.{index}, 203.0.113.50", 1)[0] for index in range(QR_LIMIT + 1)]

    assert codes == [400] * QR_LIMIT + [429]


def test_unix_socket_has_no_client_address_and_needs_the_wildcard() -> None:
    trusted_only_gateway = _client(_app(GATEWAY), None)
    wildcard = _client(_app("*"), None)

    assert _send(trusted_only_gateway, "203.0.113.10", QR_LIMIT)[-1] == 400
    assert _send(trusted_only_gateway, "203.0.113.11", 1) == [429]  # one shared visitor
    assert _send(wildcard, "203.0.113.10", QR_LIMIT + 1)[-1] == 429
    assert _send(wildcard, "203.0.113.11", 1) == [400]  # separate visitors


def test_the_global_lookup_cap_does_not_depend_on_who_asks() -> None:
    bank = load_bank_table().resolve("VCB")
    account = "9991000000001"
    guard = GuardedAccountLookup(
        _SentProvider(),
        LookupLimits(per_client_per_min=5, per_client_per_day=30, global_per_day=2),
    )

    statuses = [
        guard.lookup(bank, account, client=f"web:visitor-{index}").status for index in range(3)
    ]

    assert statuses[:2] == ["ok", "ok"]
    assert statuses[2] != "ok"


@pytest.mark.parametrize("trusted", [GATEWAY, "*"])
def test_health_still_answers_through_the_middleware(trusted: str) -> None:
    assert _client(_app(trusted), (GATEWAY, 1)).get("/v1/health").status_code == 200
