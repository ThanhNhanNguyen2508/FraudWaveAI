"""Early guard and 16 KiB body limit of POST /web/api/check (T-23, D-064). No database.

The middleware is driven through the raw ASGI interface, with a `receive` that records how much of
the body was actually asked for. That is the only way to prove the claims that matter here: a
refused request is answered without reading, and an oversized or lying upload stops being read.
"""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.web_body_limit import (
    CHECK_PATH,
    MAX_CHECK_BODY_BYTES,
    MAX_SESSION_BODY_BYTES,
    SESSION_PATH,
)
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.contracts import NormalizedRecipient, TransferRiskResponse
from fraudweave.config import Settings, WebSettings
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.safetransfer.service import AssessOutcome

HMAC_KEY = b"x" * 40
KEY = "test-only-web-key-0123456789"
BASE_URL = "http://localhost:8000"
GOOD = json.dumps(
    {"recipient": {"bank": "VCB", "account_no": "9990000000001"}, "amount_band": "lt_1m"}
).encode()


def _canned() -> TransferRiskResponse:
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
        policy_version=POLICY_VERSION,
        latency_ms=1,
    )


class StubService:
    def __init__(self) -> None:
        self.requests: list = []

    def assess(self, request, request_id):  # the /v1 route
        self.requests.append(request)
        return _canned()

    def assess_with_lookup(self, request, request_id, *, account_lookup=None, lookup_client=None):
        self.requests.append(request)
        return AssessOutcome(_canned(), "not_attempted", None)


class StubRegistry:
    def search(self, query, request_id):
        raise AssertionError("not used")

    def describe(self, org_id, *, include_synthetic, request_id):
        return None


def _app(mode="demo", service=None):
    return create_app(
        settings=Settings(
            database_url="postgresql://u:p@localhost:1/none",
            hmac_key=HMAC_KEY,
            api_keys={"web": KEY},
            web=WebSettings(mode=mode),  # type: ignore[arg-type]
        ),
        service=service or StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
    )


class Exchange:
    """Runs one raw ASGI request and records what the server read and answered."""

    def __init__(
        self,
        app,
        *,
        chunks,
        headers=None,
        host="localhost:8000",
        declared="omit",
        root_path="",
        path=CHECK_PATH,
    ):
        self.reads = 0
        self.sent: list[dict] = []
        self._chunks = list(chunks)
        browser = {
            WEB_REQUEST_HEADER.lower(): WEB_REQUEST_HEADER_VALUE,
            "origin": BASE_URL,
            "content-type": "application/json",
            "host": host,
        }
        if declared != "omit":
            browser["content-length"] = str(declared)
        browser.update({k.lower(): v for k, v in (headers or {}).items()})
        self._scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": root_path + path,
            "raw_path": (root_path + path).encode(),
            "query_string": b"",
            "root_path": root_path,
            "headers": [(k.encode(), v.encode()) for k, v in browser.items() if v is not None],
            "client": ("198.51.100.7", 50000),
            "server": ("localhost", 8000),
            "app": app,
        }
        self._app = app

    async def _receive(self):
        self.reads += 1
        if not self._chunks:
            return {"type": "http.disconnect"}
        chunk = self._chunks.pop(0)
        return {"type": "http.request", "body": chunk, "more_body": bool(self._chunks)}

    async def _send(self, message):
        self.sent.append(message)

    def run(self) -> "Exchange":
        asyncio.run(self._app(self._scope, self._receive, self._send))
        return self

    @property
    def status(self) -> int:
        return next(m["status"] for m in self.sent if m["type"] == "http.response.start")

    @property
    def json(self) -> dict:
        body = b"".join(m.get("body", b"") for m in self.sent if m["type"] == "http.response.body")
        return json.loads(body)

    @property
    def headers(self) -> dict[str, str]:
        start = next(m for m in self.sent if m["type"] == "http.response.start")
        return {k.decode().lower(): v.decode() for k, v in start["headers"]}


def _chunked(total: int, size: int = 1024) -> list[bytes]:
    return [b"x" * size] * (total // size) + ([b"x" * (total % size)] if total % size else [])


# --- a normal check goes through, unchanged -----------------------------------------------------


def test_a_normal_body_reaches_the_route_intact() -> None:
    service = StubService()

    run = Exchange(_app(service=service), chunks=[GOOD], declared=len(GOOD)).run()

    assert run.status == 200 and run.json["result"]["verdict"] == "grey"
    assert service.requests[0].recipient.account_no == "9990000000001"  # the bytes were replayed


def test_a_body_that_arrives_in_pieces_is_put_back_together() -> None:
    service = StubService()
    pieces = [GOOD[:20], GOOD[20:90], GOOD[90:]]

    run = Exchange(_app(service=service), chunks=pieces).run()  # no Content-Length at all

    assert run.status == 200 and len(service.requests) == 1


# --- the size limit counts real bytes -----------------------------------------------------------


def test_the_limit_is_16_kib() -> None:
    assert MAX_CHECK_BODY_BYTES == 16 * 1024


def test_a_body_of_exactly_the_limit_is_read_and_one_byte_more_is_not() -> None:
    at_limit = Exchange(_app(), chunks=[b"x" * MAX_CHECK_BODY_BYTES]).run()
    over = Exchange(_app(), chunks=[b"x" * (MAX_CHECK_BODY_BYTES + 1)]).run()

    assert at_limit.status == 400  # within the limit: it is read, then it is not valid JSON
    assert over.status == 413


def test_a_streamed_body_without_a_length_is_cut_off_at_the_limit() -> None:
    service = StubService()
    run = Exchange(_app(service=service), chunks=_chunked(1024 * 1024)).run()  # 1 MiB, no length

    assert run.status == 413 and service.requests == []
    assert (
        run.reads <= MAX_CHECK_BODY_BYTES // 1024 + 2
    )  # it stopped asking, it did not drain 1 MiB


def test_a_lying_content_length_does_not_get_a_big_body_through() -> None:
    service = StubService()

    run = Exchange(_app(service=service), chunks=_chunked(40 * 1024), declared=50).run()

    assert run.status == 413 and service.requests == []


def test_a_declared_length_over_the_limit_is_refused_without_reading_anything() -> None:
    run = Exchange(_app(), chunks=_chunked(100), declared=10**9).run()

    assert run.status == 413 and run.reads == 0


@pytest.mark.parametrize("declared", ["abc", "-5", "1e3", "12 ", "9" * 40, "１２３"])
def test_an_invalid_content_length_is_refused_without_reading_anything(declared) -> None:
    run = Exchange(_app(), chunks=[GOOD], declared=declared).run()

    assert run.status == 400 and run.reads == 0
    assert run.json["error"]["code"] == "bad_request"


def test_an_oversized_body_gets_the_error_envelope_and_never_a_verdict() -> None:
    run = Exchange(_app(), chunks=[b"x" * (MAX_CHECK_BODY_BYTES + 1)]).run()

    assert run.status == 413
    body = run.json
    assert body["error"]["code"] == "bad_request" and body["error"]["request_id"]
    assert "result" not in body and "verdict" not in json.dumps(body)
    assert run.headers["connection"] == "close"  # the client is told to stop sending


def test_a_client_that_disconnects_mid_upload_is_a_clean_400_not_a_crash() -> None:
    app = _app()
    scope = Exchange(app, chunks=[])._scope
    messages = [
        {"type": "http.request", "body": b"{", "more_body": True},
        {"type": "http.disconnect"},
    ]

    async def receive():
        return messages.pop(0)

    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))

    # nobody reads the answer; what matters is a clean 400, not a 500 or a crash
    assert [m["status"] for m in sent if m["type"] == "http.response.start"] == [400]
    assert b"interrupted" in b"".join(m.get("body", b"") for m in sent)  # not a parsed empty body


# --- guards run before the body is read ---------------------------------------------------------


def test_the_off_switch_answers_404_without_reading_the_body() -> None:
    run = Exchange(_app("off"), chunks=_chunked(1024 * 1024), declared=1024 * 1024).run()

    assert run.status == 404 and run.reads == 0
    assert run.json["error"]["code"] == "bad_request"


@pytest.mark.parametrize(
    ("host", "headers"),
    [
        ("attacker.example:8000", {}),  # a rebound Host
        ("localhost:8000", {WEB_REQUEST_HEADER: None}),  # no marker header
        ("localhost:8000", {"Origin": "https://evil.example"}),  # a foreign Origin
        ("localhost:8000", {"Origin": None}),  # no Origin and no Sec-Fetch-Site
    ],
    ids=["rebound_host", "no_marker", "foreign_origin", "no_origin"],
)
def test_a_refused_request_is_answered_without_reading_the_body(host, headers) -> None:
    service = StubService()

    run = Exchange(
        _app(service=service), chunks=_chunked(1024 * 1024), host=host, headers=headers
    ).run()

    assert run.status == 403 and run.reads == 0 and service.requests == []


def test_the_off_switch_wins_over_a_bad_host_and_an_oversized_declared_length() -> None:
    run = Exchange(_app("off"), chunks=[GOOD], host="attacker.example", declared=10**9).run()

    assert run.status == 404 and run.reads == 0


# --- nothing else is touched --------------------------------------------------------------------


def _client(app) -> TestClient:
    return TestClient(
        app,
        base_url=BASE_URL,
        headers={WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": BASE_URL},
    )


def test_the_qr_route_keeps_its_own_limits_and_is_not_capped_at_16_kib() -> None:
    big_junk = {"image": ("a.png", b"not an image" * 10_000, "image/png")}  # ~120 KB

    response = _client(_app()).post("/web/api/qr", files=big_junk)

    assert response.status_code == 422  # the QR handler judged it (D-054), not this middleware
    assert response.json()["error"]["code"] == "invalid_qr"


def test_v1_routes_are_not_limited_by_this_middleware() -> None:
    service = StubService()
    client = TestClient(_app(service=service), headers={"X-API-Key": KEY})
    body = {
        "recipient": {"bank": "VCB", "account_no": "9990000000001"},
        "amount_band": "lt_1m",
        "transfer_memo": "x" * 20_000,  # 20 KB: over the web limit, a normal v1 call
    }

    response = client.post("/v1/transfer-risk", json=body)

    assert response.status_code == 200 and len(service.requests) == 1


def test_other_methods_and_paths_pass_straight_through() -> None:
    client = _client(_app())

    assert client.get("/web/api/check").status_code == 405  # not our POST: the route answers
    assert client.request("GET", "/web/api/check", content=b"x" * 40_000).status_code == 405
    assert client.get("/v1/health").status_code == 200
    assert client.post("/web/api/orgs", content=b"x" * 40_000).status_code == 405


def test_a_check_through_the_test_client_still_works_end_to_end() -> None:
    service = StubService()
    client = _client(_app(service=service))

    response = client.post(
        "/web/api/check",
        json={"recipient": {"bank": "VCB", "account_no": "9990000000001"}, "amount_band": "lt_1m"},
    )

    assert response.status_code == 200 and service.requests[0].mode == "demo"


# --- review round 4: deployment prefix, config errors, boundaries in pieces, replay ---------------


def test_a_root_path_prefix_does_not_switch_the_limit_off() -> None:
    service = StubService()

    run = Exchange(
        _app(service=service), chunks=_chunked(1024 * 1024), root_path="/st"
    ).run()  # uvicorn --root-path /st: scope["path"] is "/st/web/api/check"

    assert run.status == 413 and service.requests == [] and run.reads <= 18


def test_a_root_path_prefix_keeps_the_guards_early_too() -> None:
    run = Exchange(_app("off"), chunks=_chunked(1024 * 1024), root_path="/st").run()

    assert run.status == 404 and run.reads == 0


def test_a_missing_setting_is_still_a_json_500_not_plain_text(no_config_env: None) -> None:
    app = create_app()  # no settings: they would be read from the (empty) environment
    client = TestClient(
        app,
        base_url=BASE_URL,
        raise_server_exceptions=False,
        headers={WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": BASE_URL},
    )

    response = client.post("/web/api/check", content=GOOD)

    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["error"]["code"] == "internal_error"
    assert "result" not in response.json() and "verdict" not in response.text


@pytest.mark.parametrize(
    ("total", "status"), [(MAX_CHECK_BODY_BYTES, 400), (MAX_CHECK_BODY_BYTES + 1, 413)]
)
def test_the_boundary_holds_when_the_body_arrives_in_many_pieces(total, status) -> None:
    run = Exchange(_app(), chunks=_chunked(total, 1000)).run()

    assert run.status == status


def test_a_valid_body_just_under_the_limit_reaches_the_route() -> None:
    service = StubService()
    padded = GOOD + b" " * (MAX_CHECK_BODY_BYTES - len(GOOD))  # valid JSON, exactly 16 KiB

    run = Exchange(_app(service=service), chunks=[padded]).run()

    assert len(padded) == MAX_CHECK_BODY_BYTES
    assert run.status == 200 and len(service.requests) == 1


def test_after_the_replay_the_app_sees_the_real_receive() -> None:
    from fraudweave.api.web_body_limit import WebBodyLimitMiddleware

    seen: list[str] = []

    async def inner(scope, receive, send):
        seen.append((await receive())["type"])  # the replayed body
        seen.append((await receive())["type"])  # then whatever the server says
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    app = _app()
    run = Exchange(app, chunks=[GOOD])

    asyncio.run(WebBodyLimitMiddleware(inner)(run._scope, run._receive, run._send))

    assert seen == ["http.request", "http.disconnect"] and run.status == 204


# --- T-42: the test-session route has its own, much smaller cap ---------------------------

SESSION_BODY = json.dumps({"code": "correct horse battery"}).encode()


def _session_app():
    return create_app(
        settings=Settings(
            database_url="postgresql://u:p@localhost:1/none",
            hmac_key=HMAC_KEY,
            api_keys={"web": KEY},
            web=WebSettings(
                mode="live",
                test_session_secret=bytes.fromhex("ab" * 32),
                test_access_code_digests=frozenset({"0" * 64}),
            ),
        ),
        service=StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
    )


def test_the_session_cap_is_1_kib() -> None:
    assert MAX_SESSION_BODY_BYTES == 1024


def test_a_normal_session_body_still_reaches_the_route() -> None:
    run = Exchange(
        _session_app(), chunks=[SESSION_BODY], declared=len(SESSION_BODY), path=SESSION_PATH
    ).run()

    assert run.status == 403  # read and judged (the code is not in the list), not cut off


def test_a_declared_session_length_over_the_cap_is_refused_without_reading() -> None:
    run = Exchange(
        _session_app(), chunks=[b"x"], declared=MAX_SESSION_BODY_BYTES + 1, path=SESSION_PATH
    ).run()

    assert run.status == 413 and run.reads == 0
    assert run.headers["connection"] == "close"


def test_a_chunked_session_body_is_cut_off_at_the_cap() -> None:
    run = Exchange(_session_app(), chunks=_chunked(1024 * 1024, 256), path=SESSION_PATH).run()

    assert run.status == 413
    assert run.reads <= MAX_SESSION_BODY_BYTES // 256 + 2  # it stopped asking


def test_the_session_cap_is_exact_at_the_boundary() -> None:
    at_cap = Exchange(
        _session_app(), chunks=[b"x" * MAX_SESSION_BODY_BYTES], path=SESSION_PATH
    ).run()
    over = Exchange(
        _session_app(), chunks=[b"x" * (MAX_SESSION_BODY_BYTES + 1)], path=SESSION_PATH
    ).run()

    assert at_cap.status == 400 and over.status == 413  # read but not valid JSON, vs cut off


def test_the_session_route_is_guarded_before_any_byte_is_read() -> None:
    off = create_app(
        settings=Settings(
            database_url="postgresql://u:p@localhost:1/none",
            hmac_key=HMAC_KEY,
            api_keys={"web": KEY},
            web=WebSettings(mode="live"),
        ),
        service=StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
    )

    switched_off = Exchange(off, chunks=_chunked(4096), path=SESSION_PATH).run()
    bad_host = Exchange(_session_app(), chunks=[b"x"], host="evil.example", path=SESSION_PATH).run()
    no_header = Exchange(
        _session_app(), chunks=[b"x"], headers={WEB_REQUEST_HEADER: ""}, path=SESSION_PATH
    ).run()

    assert switched_off.status == 404 and switched_off.reads == 0
    assert bad_host.status == 403 and bad_host.reads == 0
    assert no_header.status == 403 and no_header.reads == 0
