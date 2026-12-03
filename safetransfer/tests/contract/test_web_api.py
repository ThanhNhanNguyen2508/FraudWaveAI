"""The SafeTransfer Check web API (T-23, D-064): switch, browser guard, mode, limits, privacy.

No database: the transfer service and the registry are stand-ins, the QR decoder runs inline.
The checks against real data (golden G2 green, R3 red) are in tests/golden/test_web_check.py.
"""

import logging
from datetime import UTC, date, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.main import create_app
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.contracts import (
    ClaimUsed,
    EvidenceRecord,
    Indicator,
    NameInquiry,
    NormalizedRecipient,
    OfficialAlternative,
    RegistryOrg,
    RegistryOrgsResponse,
    TransferRiskResponse,
)
from fraudweave.common.reasons import PUBLIC_WARNING_DISCLAIMER_VI
from fraudweave.common.vietqr.decode_image import decode_qr_image
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import Settings, WebSettings
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.safetransfer.service import AssessOutcome

HMAC_KEY = b"x" * 40
ORIGIN = "http://localhost:8000"
BASE_URL = ORIGIN  # the Host a real page is served from; TestClient defaults to "testserver"
ACCOUNT = "9990000000001"
GUILD = "g_demo_lop5a"
JSON_HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": ORIGIN}
CHECK_BODY = {
    "recipient": {"bank": "VCB", "account_no": ACCOUNT},
    "amount_band": "1m_10m",
}


def _response(verdict="grey", action="verify_by_call", **fields) -> TransferRiskResponse:
    return TransferRiskResponse(
        verdict=verdict,
        recommended_action=action,
        recipient=NormalizedRecipient(
            bank_bin="970436",
            bank_short="VCB",
            account_masked="*********0001",
            recipient_key="rk_" + "0" * 32,
            kind="account",
            source="manual",
        ),
        name_inquiry=NameInquiry(holder_name_masked="***", holder_type="unknown", source="mock"),
        reason_codes=fields.pop("reason_codes", ["no_data"]),
        policy_version=POLICY_VERSION,
        latency_ms=1,
        **fields,
    )


class StubService:
    def __init__(self, outcome=None, *, lookup_status="not_attempted", holder_name=None) -> None:
        self.outcome = outcome
        self.lookup_status = lookup_status
        self.holder_name = holder_name
        self.requests: list = []
        self.lookups: list = []

    def assess(self, request, request_id):  # the /v1 route
        return self.assess_with_lookup(request, request_id).response

    def assess_with_lookup(self, request, request_id, *, account_lookup=None, lookup_client=None):
        self.requests.append(request)
        self.lookups.append((account_lookup, lookup_client))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return AssessOutcome(self.outcome or _response(), self.lookup_status, self.holder_name)


def _org(org_id: str, name: str, synthetic: bool) -> RegistryOrg:
    return RegistryOrg(
        org_id=org_id,
        name=name,
        aliases=[],
        domains=[],
        hotlines=["19009000"],
        official_account_keys=[],
        never_asks=[],
        source_url="https://example.invalid/x",
        verified_at=date(2026, 11, 28),
        is_synthetic=synthetic,
    )


class StubRegistry:
    def __init__(self, orgs=None) -> None:
        self.orgs = (
            orgs
            if orgs is not None
            else [
                _org("evn_demo", "EVN demo", True),
                _org("evn_real", "EVN thật", False),
            ]
        )
        self.described: list[tuple[str, bool]] = []

    def search(self, query, request_id):
        return RegistryOrgsResponse(orgs=list(self.orgs))

    def describe(self, org_id, *, include_synthetic, request_id):
        self.described.append((org_id, include_synthetic))
        for org in self.orgs:
            if org.org_id == org_id and (include_synthetic or not org.is_synthetic):
                return org
        return None


class InlineQrDecoder:
    async def decode(self, data: bytes) -> str:
        return decode_qr_image(data)


def _settings(mode="demo", **web) -> Settings:
    return Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=HMAC_KEY,
        api_keys={"web": "test-only-web-key-0123456789"},
        web=WebSettings(mode=mode, **web),  # type: ignore[arg-type]
    )


def _client(mode="demo", service=None, registry=None, client=("198.51.100.7", 50000), **web):
    app = create_app(
        settings=_settings(mode, **web),
        service=service or StubService(),  # type: ignore[arg-type]
        registry_service=registry or StubRegistry(),  # type: ignore[arg-type]
        qr_decoder=InlineQrDecoder(),
    )
    return TestClient(app, base_url=BASE_URL, client=client, headers=JSON_HEADERS)


# --- the switch ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/web"),
        ("get", "/web/"),
        ("get", "/web/assets/app.js"),
        ("get", "/web/api/config"),
        ("get", "/web/api/orgs"),
        ("post", "/web/api/check"),
        ("post", "/web/api/qr"),
    ],
)
def test_the_web_page_is_off_unless_the_operator_turns_it_on(method, path) -> None:
    client = _client("off")

    response = getattr(client, method)(path)

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "bad_request"


def test_off_is_the_default_setting() -> None:
    assert WebSettings().mode == "off"
    assert Settings(database_url="x", hmac_key=HMAC_KEY, api_keys={"a": "b"}).web.mode == "off"


# --- the page and its assets ---------------------------------------------------------------------


def test_the_page_is_served_with_a_strict_content_security_policy() -> None:
    response = _client().get("/web", headers={})  # a plain page load sends no custom header

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy and "unsafe-inline" not in policy
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "SafeTransfer Check" in response.text


@pytest.mark.parametrize(
    ("name", "media_type"), [("app.js", "text/javascript"), ("style.css", "text/css")]
)
def test_the_assets_are_served_by_name_only(name, media_type) -> None:
    response = _client().get(f"/web/assets/{name}", headers={})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media_type)


@pytest.mark.parametrize("name", ["index.html", "../app.js", "..%2Fpyproject.toml", "missing.js"])
def test_nothing_else_can_be_fetched_through_the_asset_route(name) -> None:
    assert _client().get(f"/web/assets/{name}", headers={}).status_code == 404


# --- the browser guard ---------------------------------------------------------------------------


def test_the_api_needs_no_api_key() -> None:
    response = _client().get("/web/api/config")

    assert response.status_code == 200
    assert "X-API-Key" not in response.request.headers


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": ORIGIN},  # no marker header
        {WEB_REQUEST_HEADER: "other", "Origin": ORIGIN},
        {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": "https://evil.example"},
        {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": "http://localhost.evil.example"},
        {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE},  # no Origin and no Sec-Fetch-Site
        {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Sec-Fetch-Site": "same-site"},
    ],
    ids=[
        "no_marker",
        "wrong_marker",
        "foreign_origin",
        "lookalike_origin",
        "no_origin",
        "same_site",
    ],
)
def test_a_request_that_is_not_our_own_page_is_refused(headers) -> None:
    client = _client()
    client.headers.clear()

    response = client.get("/web/api/config", headers=headers)

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "bad_request"


def test_a_same_origin_fetch_without_an_origin_header_is_accepted() -> None:
    client = _client()
    client.headers.clear()
    headers = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Sec-Fetch-Site": "same-origin"}

    assert client.get("/web/api/config", headers=headers).status_code == 200


def test_the_origin_must_be_trusted_when_origins_are_configured() -> None:
    allowed = "https://check.example.org"
    client = _client(trusted_origins=frozenset({allowed}))
    client.headers.clear()
    base = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE}

    ok = client.get(
        "/web/api/config", headers={**base, "Origin": allowed, "Host": "check.example.org"}
    )
    local = client.get("/web/api/config", headers={**base, "Origin": ORIGIN})  # loopback no more

    assert (ok.status_code, local.status_code) == (200, 403)


def test_there_is_no_cors_so_no_other_site_can_read_an_answer() -> None:
    response = _client().get("/web/api/config", headers={**JSON_HEADERS, "Origin": ORIGIN})

    assert not any(name.lower().startswith("access-control-") for name in response.headers)


# --- config and mode (D-062) ---------------------------------------------------------------------


def test_demo_mode_offers_the_demo_group_and_the_two_presets() -> None:
    body = _client("demo").get("/web/api/config").json()

    assert body["environment"] == "demo"
    assert [g["guild_hash"] for g in body["demo_groups"]] == [GUILD]
    assert [p["id"] for p in body["presets"]] == ["G2", "R3"]
    assert "VCB" in {b["short_name"] for b in body["banks"]}


def test_live_mode_has_no_groups_and_no_presets() -> None:
    body = _client("live").get("/web/api/config").json()

    assert body["environment"] == "live"
    assert body["demo_groups"] == [] and body["presets"] == []


@pytest.mark.parametrize("mode", ["demo", "live"])
def test_the_server_decides_the_mode_of_every_check(mode) -> None:
    service = StubService()

    response = _client(mode, service=service).post("/web/api/check", json=CHECK_BODY)

    assert response.status_code == 200
    assert service.requests[0].mode == mode
    assert response.json()["environment"] == mode


def test_the_browser_cannot_choose_the_mode() -> None:
    service = StubService()

    response = _client("live", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "mode": "demo"}
    )

    assert response.status_code == 400
    assert service.requests == []


def test_a_group_is_refused_in_live_mode_and_unknown_groups_in_demo_mode() -> None:
    service = StubService()
    live = _client("live", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "guild_hash": GUILD}
    )
    unknown = _client("demo", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "guild_hash": "g_someone_else"}
    )
    raw_id = _client("demo", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "guild_hash": "123456789012345678"}
    )

    assert (live.status_code, unknown.status_code, raw_id.status_code) == (400, 400, 400)
    assert service.requests == []
    assert "123456789012345678" not in raw_id.text


# --- the check -----------------------------------------------------------------------------------


def test_the_form_becomes_a_user_declared_claim() -> None:
    service = StubService()
    body = {
        **CHECK_BODY,
        "claimed_org_raw": "  EVN  ",
        "claimed_role": "treasurer",
        "guild_hash": GUILD,
    }

    _client("demo", service=service).post("/web/api/check", json=body)

    claim = service.requests[0].claim_context
    assert (claim.claimed_org_raw, claim.claimed_role, claim.guild_hash) == (
        "EVN",
        "treasurer",
        GUILD,
    )
    assert claim.source == "user_declared"


def test_a_form_that_claims_nothing_sends_no_claim() -> None:
    service = StubService()

    _client("demo", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "claimed_org_raw": "   "}
    )

    assert service.requests[0].claim_context is None


def test_the_answer_carries_labels_and_reasons_from_reasons_py() -> None:
    service = StubService(_response("grey", "verify_by_call", reason_codes=["no_data"]))

    body = _client("demo", service=service).post("/web/api/check", json=CHECK_BODY).json()

    assert body["verdict_label_vi"].startswith("Xám")
    assert "Gọi kiểm tra" in body["action_label_vi"]
    assert "không có nghĩa là an toàn" in body["reason_messages_vi"]["no_data"]
    assert body["result"]["verdict"] == "grey"


def _evidence(source: str) -> EvidenceRecord:
    now = datetime(2026, 12, 1, tzinfo=UTC)
    return EvidenceRecord(
        evidence_id=uuid4(),
        indicator=Indicator(type="account", key="rk_" + "0" * 32, display="*********0001"),
        scam_type="other",
        source=source,  # type: ignore[arg-type]
        status="verified",
        source_url="https://example.invalid/notice" if source == "public_warning" else None,
        distinct_reporters=0,
        first_seen=now,
        last_seen=now,
        expires_at=now,
    )


def test_a_public_warning_record_carries_the_non_legal_note() -> None:
    service = StubService(
        _response(
            "red",
            "cancel",
            reason_codes=["confirmed_indicator"],
            evidence=[_evidence("public_warning")],
        )
    )

    body = _client("live", service=service).post("/web/api/check", json=CHECK_BODY).json()

    assert body["public_warning_note_vi"] == PUBLIC_WARNING_DISCLAIMER_VI
    assert "không phải là kết luận pháp lý" in body["public_warning_note_vi"]


def test_no_public_warning_record_means_no_note() -> None:
    service = StubService(
        _response(
            "red",
            "cancel",
            reason_codes=["confirmed_indicator"],
            evidence=[_evidence("mod_confirmed")],
        )
    )

    body = _client("live", service=service).post("/web/api/check", json=CHECK_BODY).json()

    assert body["public_warning_note_vi"] is None
    assert (
        _client("live").post("/web/api/check", json=CHECK_BODY).json()["public_warning_note_vi"]
        is None
    )


def test_green_never_says_an_toan() -> None:
    service = StubService(_response("green", "proceed", reason_codes=["matches_declared_account"]))

    body = _client("demo", service=service).post("/web/api/check", json=CHECK_BODY).json()

    text = " ".join(
        [body["verdict_label_vi"], body["action_label_vi"], *body["reason_messages_vi"].values()]
    )
    assert "an toàn" not in text.lower()


def test_each_org_is_labelled_synthetic_or_real() -> None:
    registry = StubRegistry()
    synthetic = _response(
        claim_used=ClaimUsed(claimed_org_id="evn_demo", source="user_declared"),
        official_alternative=OfficialAlternative(
            org_name="EVN demo", hotline="19009000", source_url="https://example.invalid/x"
        ),
        demo_data_used=True,
    )
    real = _response(claim_used=ClaimUsed(claimed_org_id="evn_real", source="user_declared"))

    demo_body = (
        _client("demo", StubService(synthetic), registry)
        .post("/web/api/check", json=CHECK_BODY)
        .json()
    )
    real_body = (
        _client("demo", StubService(real), registry).post("/web/api/check", json=CHECK_BODY).json()
    )

    assert demo_body["claimed_org"] == {
        "org_id": "evn_demo",
        "name": "EVN demo",
        "is_synthetic": True,
    }
    assert real_body["claimed_org"] == {
        "org_id": "evn_real",
        "name": "EVN thật",
        "is_synthetic": False,
    }
    assert demo_body["result"]["demo_data_used"] is True  # whole-result flag, as the service set it
    assert real_body["result"]["demo_data_used"] is False


def test_a_live_check_never_describes_a_synthetic_org() -> None:
    registry = StubRegistry()
    response = _response(claim_used=ClaimUsed(claimed_org_id="evn_demo", source="user_declared"))

    body = (
        _client("live", StubService(response), registry)
        .post("/web/api/check", json=CHECK_BODY)
        .json()
    )

    assert registry.described == [("evn_demo", False)]
    assert body["claimed_org"] is None


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ApiError(503, ErrorCode.INTERNAL_ERROR, "down"), 503),
        (ApiError(422, ErrorCode.INVALID_RECIPIENT, "bad"), 422),
        (RuntimeError("boom 9990000000001"), 500),
    ],
)
def test_a_failure_is_an_error_envelope_never_a_verdict(error, status, caplog) -> None:
    client = TestClient(
        create_app(
            settings=_settings("demo"),
            service=StubService(error),  # type: ignore[arg-type]
            registry_service=StubRegistry(),  # type: ignore[arg-type]
        ),
        base_url=BASE_URL,
        headers=JSON_HEADERS,
        raise_server_exceptions=False,
    )

    with caplog.at_level(logging.DEBUG):
        response = client.post("/web/api/check", json=CHECK_BODY)

    assert response.status_code == status
    assert "verdict" not in response.json() and "result" not in response.json()
    assert ACCOUNT not in response.text and ACCOUNT not in caplog.text


def test_the_form_has_no_way_to_write_evidence_or_group_trust() -> None:
    client = _client()

    for path in ("/web/api/evidence", "/web/api/groups", "/web/api/group-trust"):
        assert client.post(path, json={}).status_code in (404, 405)
        assert client.put(path, json={}).status_code in (404, 405)


def test_the_web_routes_are_not_in_the_integration_contract() -> None:
    paths = create_app(settings=_settings("demo")).openapi()["paths"]

    assert not [p for p in paths if p.startswith("/web")]


def test_answers_are_never_cached() -> None:
    client = _client()

    for response in (
        client.get("/web/api/config"),
        client.get("/web/api/orgs?q=ev"),
        client.post("/web/api/check", json=CHECK_BODY),
    ):
        assert response.headers["cache-control"] == "no-store"


# --- org suggestions -----------------------------------------------------------------------------


def test_demo_suggestions_include_demo_orgs_and_say_so() -> None:
    body = _client("demo").get("/web/api/orgs?q=evn").json()

    assert {o["org_id"]: o["is_synthetic"] for o in body["orgs"]} == {
        "evn_demo": True,
        "evn_real": False,
    }


def test_live_suggestions_never_offer_a_demo_org() -> None:
    body = _client("live").get("/web/api/orgs?q=evn").json()

    assert [o["org_id"] for o in body["orgs"]] == ["evn_real"]


def test_suggestions_are_capped_and_expose_no_account_data() -> None:
    many = [_org(f"o{n}", f"Org {n}", False) for n in range(30)]

    response = _client("live", registry=StubRegistry(many)).get("/web/api/orgs?q=org")

    assert len(response.json()["orgs"]) == 10
    assert set(response.json()["orgs"][0]) == {"org_id", "name", "is_synthetic"}


def test_an_over_long_query_is_a_400_that_does_not_echo_it() -> None:
    response = _client().get("/web/api/orgs", params={"q": "secret-" + "x" * 100})

    assert response.status_code == 400 and "secret-" not in response.text


# --- limits per visitor and for the whole page (D-064) -------------------------------------------


def test_each_visitor_has_a_budget_of_their_own() -> None:
    # the limiters live in the app, so both visitors must reach the same app
    app = create_app(
        settings=_settings("demo", checks_per_visitor=2, checks_global=50),
        service=StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
    )
    one = TestClient(app, base_url=BASE_URL, client=("203.0.113.1", 1000), headers=JSON_HEADERS)
    two = TestClient(app, base_url=BASE_URL, client=("203.0.113.2", 1000), headers=JSON_HEADERS)

    first = [one.post("/web/api/check", json=CHECK_BODY).status_code for _ in range(3)]
    other = two.post("/web/api/check", json=CHECK_BODY).status_code

    assert first == [200, 200, 429]
    assert other == 200  # a second visitor is not slowed by the first


def test_the_429_tells_the_page_when_to_retry() -> None:
    client = _client(checks_per_visitor=1)
    client.post("/web/api/check", json=CHECK_BODY)

    response = client.post("/web/api/check", json=CHECK_BODY)

    assert response.status_code == 429
    assert response.json()["error"]["code"] == "rate_limited"
    assert int(response.headers["Retry-After"]) >= 1


def test_the_whole_page_has_a_budget_too() -> None:
    app = create_app(
        settings=_settings("demo", checks_per_visitor=10, checks_global=3),
        service=StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
    )
    codes = []
    for n in range(5):  # five different visitors
        visitor = TestClient(
            app, base_url=BASE_URL, client=(f"203.0.113.{n}", 1000), headers=JSON_HEADERS
        )
        codes.append(visitor.post("/web/api/check", json=CHECK_BODY).status_code)

    assert codes == [200, 200, 200, 429, 429]


def test_a_forged_forwarded_header_does_not_buy_a_new_budget() -> None:
    client = _client(checks_per_visitor=1)
    client.post("/web/api/check", json=CHECK_BODY)

    response = client.post(
        "/web/api/check", json=CHECK_BODY, headers={**JSON_HEADERS, "X-Forwarded-For": "9.9.9.9"}
    )

    assert response.status_code == 429


def test_the_web_budget_is_separate_from_the_api_key_budget() -> None:
    client = _client(checks_per_visitor=100, checks_global=100)
    for _ in range(61):  # more than the 60/minute a /v1 client gets
        assert client.post("/web/api/check", json=CHECK_BODY).status_code == 200


# --- QR upload through the page ------------------------------------------------------------------


def test_a_qr_image_is_decoded_for_the_visitor(qr_image) -> None:
    payload = encode_vietqr("970436", ACCOUNT)

    response = _client().post(
        "/web/api/qr", files={"image": ("qr.png", qr_image(payload), "image/png")}
    )

    assert response.status_code == 200
    assert response.json()["vietqr_payload"] == payload
    assert response.headers["cache-control"] == "no-store"


def test_qr_decoding_has_its_own_per_visitor_budget(qr_image) -> None:
    client = _client(qr_per_visitor=1)
    files = {"image": ("qr.png", qr_image(encode_vietqr("970436", ACCOUNT)), "image/png")}

    first = client.post("/web/api/qr", files=files)
    second = client.post("/web/api/qr", files=files)

    assert (first.status_code, second.status_code) == (200, 429)


def test_the_qr_route_keeps_the_upload_limits_of_the_v1_route() -> None:
    client = _client()

    not_multipart = client.post("/web/api/qr", json={})
    junk = client.post("/web/api/qr", files={"image": ("a.png", b"not an image", "image/png")})

    assert not_multipart.status_code == 400
    assert junk.status_code == 422 and junk.json()["error"]["code"] == "invalid_qr"


# --- privacy -------------------------------------------------------------------------------------


def test_no_ip_address_or_account_number_is_logged_or_returned(caplog) -> None:
    ip = "203.0.113.77"
    client = _client(client=(ip, 4000))

    with caplog.at_level(logging.DEBUG):
        responses = [
            client.get("/web/api/config"),
            client.post("/web/api/check", json=CHECK_BODY),
            client.post("/web/api/check", json={"junk": ACCOUNT}),
        ]

    assert ip not in caplog.text and ACCOUNT not in caplog.text
    assert all(ip not in r.text for r in responses)
    assert all(ACCOUNT not in r.text for r in responses[2:])


def test_org_suggestions_have_their_own_visitor_budget() -> None:
    client = _client(client=("203.0.113.55", 1000))

    codes = [client.get("/web/api/orgs?q=ev").status_code for _ in range(62)]

    assert codes[:60] == [200] * 60 and set(codes[60:]) == {429}


def test_one_qr_decode_at_a_time_is_per_visitor_not_for_the_whole_page(qr_image) -> None:
    from fraudweave.api.web_guard import visitor_id

    app = create_app(
        settings=_settings("demo"),
        service=StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
        qr_decoder=InlineQrDecoder(),
    )
    busy = TestClient(app, base_url=BASE_URL, client=("203.0.113.1", 1000), headers=JSON_HEADERS)
    other = TestClient(app, base_url=BASE_URL, client=("203.0.113.2", 1000), headers=JSON_HEADERS)
    files = {"image": ("qr.png", qr_image(encode_vietqr("970436", ACCOUNT)), "image/png")}
    app.state.qr_gate.try_enter("web")  # a shared client name must not matter to a visitor
    assert app.state.qr_gate.try_enter(visitor_id("203.0.113.1", HMAC_KEY))  # this visitor is busy

    blocked = busy.post("/web/api/qr", files=files)
    free = other.post("/web/api/qr", files=files)

    assert blocked.status_code == 429 and blocked.json()["error"]["code"] == "rate_limited"
    assert free.status_code == 200


def test_the_page_may_load_images_only_from_its_own_origin() -> None:
    policy = _client().get("/web", headers={}).headers["content-security-policy"]

    assert "img-src 'self';" in policy and "blob:" not in policy and "data:" not in policy


# --- the Host header: DNS rebinding (D-064) ------------------------------------------------------

BROWSER = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Sec-Fetch-Site": "same-origin"}


@pytest.mark.parametrize(
    "host",
    ["localhost", "localhost:8000", "127.0.0.1:5173", "[::1]:9000", "LOCALHOST:8000"],
)
def test_a_local_demo_is_served_on_any_loopback_name_and_port(host) -> None:
    client = _client()
    client.headers.clear()

    page = client.get("/web", headers={"Host": host})
    api = client.get("/web/api/config", headers={**BROWSER, "Host": host})

    assert (page.status_code, api.status_code) == (200, 200)


@pytest.mark.parametrize(
    "host",
    [
        "attacker.example",
        "attacker.example:8000",
        "localhost.attacker.example",
        "127.0.0.1.attacker.example",
        "evil.example#localhost",
        "localhost@evil.example",
        "evil.example/localhost",
        "localhost/evil",
        "localhost#evil",
        "localhost?evil",
        "user@localhost",
        "localhost:notaport",
        "localhost:99999",
        "",
        " ",
    ],
)
def test_a_rebound_host_cannot_reach_the_page_or_its_api(host) -> None:
    client = _client()
    client.headers.clear()
    headers = {**BROWSER, "Host": host}

    responses = [
        client.get("/web", headers=headers),
        client.get("/web/assets/app.js", headers=headers),
        client.get("/web/api/config", headers=headers),
        client.get("/web/api/orgs?q=ev", headers=headers),
        client.post("/web/api/check", json=CHECK_BODY, headers=headers),
    ]

    assert [r.status_code for r in responses] == [403] * 5
    assert all(r.json()["error"]["code"] == "bad_request" for r in responses)


def test_a_rebound_host_is_refused_even_with_an_otherwise_perfect_request() -> None:
    service = StubService()
    client = _client(service=service)

    response = client.post(
        "/web/api/check",
        json=CHECK_BODY,
        headers={**JSON_HEADERS, **BROWSER, "Host": "attacker.example:8000"},
    )

    assert response.status_code == 403 and service.requests == []


def test_configured_origins_replace_the_loopback_hosts_for_the_host_check_too() -> None:
    client = _client(trusted_origins=frozenset({"https://check.example.org"}))
    client.headers.clear()
    ok = {**BROWSER, "Origin": "https://check.example.org"}

    served = client.get("/web/api/config", headers={**ok, "Host": "check.example.org"})
    local = client.get("/web/api/config", headers={**ok, "Host": "localhost:8000"})
    other = client.get("/web/api/config", headers={**ok, "Host": "attacker.example"})

    assert (served.status_code, local.status_code, other.status_code) == (200, 403, 403)


def test_a_configured_origin_with_a_port_needs_that_port_in_the_host() -> None:
    client = _client(trusted_origins=frozenset({"https://check.example.org:8443"}))
    client.headers.clear()
    ok = {**BROWSER, "Origin": "https://check.example.org:8443"}

    right = client.get("/web/api/config", headers={**ok, "Host": "check.example.org:8443"})
    wrong = client.get("/web/api/config", headers={**ok, "Host": "check.example.org"})

    assert (right.status_code, wrong.status_code) == (200, 403)


def test_the_off_switch_still_answers_404_before_the_host_is_looked_at() -> None:
    client = _client("off")

    assert client.get("/web", headers={"Host": "attacker.example"}).status_code == 404


def test_the_host_check_does_not_touch_the_v1_api() -> None:
    client = _client()
    client.headers.clear()
    host = {"Host": "api.example.org"}

    health = client.get("/v1/health", headers=host)
    no_key = client.post("/v1/transfer-risk", json=CHECK_BODY, headers=host)

    assert health.status_code == 200
    assert no_key.status_code == 401  # the API-key check, not the web host check


# --- the web routes reuse the /v1 route functions: nothing of T-12 / T-19 is skipped ------------


def _all_calls(dependant) -> list:
    found = [dependant.call]
    for sub in dependant.dependencies:
        found.extend(_all_calls(sub))
    return found


def _route(router, path: str, method: str):
    # The routers are inspected directly: FastAPI wraps included routers in a private type.
    return next(r for r in router.routes if r.path == path and method in r.methods)


def _app(service=None, decoder=None, **web):
    return create_app(
        settings=_settings("demo", **web),
        service=service or StubService(),  # type: ignore[arg-type]
        registry_service=StubRegistry(),  # type: ignore[arg-type]
        qr_decoder=decoder or InlineQrDecoder(),
    )


def test_every_web_api_route_is_behind_the_web_guard() -> None:
    from fraudweave.api.routers import web
    from fraudweave.api.web_guard import require_web_api

    api = [r for r in web.router.routes if r.path.startswith("/web/api/")]

    assert {r.path for r in api} == {
        "/web/api/config",
        "/web/api/orgs",
        "/web/api/check",
        "/web/api/qr",
        "/web/api/test-session",
    }
    for route in api:
        assert require_web_api in _all_calls(route.dependant), route.path


def test_the_page_and_its_assets_are_behind_the_switch_and_host_check() -> None:
    from fraudweave.api.routers import web
    from fraudweave.api.web_guard import require_web_page

    pages = [r for r in web.router.routes if not r.path.startswith("/web/api/")]

    assert pages and all(require_web_page in _all_calls(r.dependant) for r in pages)


def test_the_check_route_builds_its_service_the_same_way_as_v1() -> None:
    from fraudweave.api.deps import get_registry_service, get_service
    from fraudweave.api.routers import transfer, web

    web_calls = _all_calls(_route(web.router, "/web/api/check", "POST").dependant)
    v1_calls = _all_calls(_route(transfer.router, "/transfer-risk", "POST").dependant)

    assert get_service in web_calls and get_service in v1_calls  # one engine, one timeout
    assert get_registry_service in web_calls


def test_a_web_check_without_an_injected_service_fails_closed_not_open() -> None:
    app = create_app(settings=_settings("demo"))  # builds the real service; the database is down
    client = TestClient(app, base_url=BASE_URL, headers=JSON_HEADERS, raise_server_exceptions=False)

    response = client.post("/web/api/check", json=CHECK_BODY)

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "internal_error"
    assert "result" not in response.json() and "verdict" not in response.text


def test_the_v1_routes_still_need_an_api_key_while_the_web_page_is_on() -> None:
    client = _client()  # carries the browser headers of the page
    png = ("qr.png", b"x", "image/png")

    transfer = client.post("/v1/transfer-risk", json=CHECK_BODY)
    decode = client.post("/v1/qr/decode", files={"image": png})
    spoofed = client.post("/v1/transfer-risk", json=CHECK_BODY, headers={"X-API-Key": "web:abc"})

    assert (transfer.status_code, decode.status_code, spoofed.status_code) == (401, 401, 401)


def test_the_web_qr_route_uses_the_same_decoder_pool_as_v1(qr_image) -> None:
    class Recorder:
        def __init__(self) -> None:
            self.calls = 0

        async def decode(self, data: bytes) -> str:
            self.calls += 1
            return decode_qr_image(data)

    recorder = Recorder()
    app = _app(decoder=recorder)
    page = TestClient(app, base_url=BASE_URL, headers=JSON_HEADERS)
    files = {"image": ("qr.png", qr_image(encode_vietqr("970436", ACCOUNT)), "image/png")}

    page.post("/web/api/qr", files=files)
    page.post("/v1/qr/decode", files=files, headers={"X-API-Key": "test-only-web-key-0123456789"})

    assert recorder.calls == 2  # one admission-controlled decoder behind both routes


@pytest.mark.parametrize(
    ("error", "status", "retry_after"),
    [
        ("QrDecoderOverloaded", 503, True),
        ("QrDecodeTimeout", 503, False),
        ("QrDecoderUnavailable", 503, False),
    ],
)
def test_decoder_overload_timeout_and_failure_are_never_an_invalid_qr(
    error, status, retry_after, qr_image
) -> None:
    from fraudweave.api import qr_decoder

    class Failing:
        async def decode(self, data: bytes) -> str:
            raise getattr(qr_decoder, error)()

    client = TestClient(_app(decoder=Failing()), base_url=BASE_URL, headers=JSON_HEADERS)
    files = {"image": ("qr.png", qr_image(encode_vietqr("970436", ACCOUNT)), "image/png")}

    response = client.post("/web/api/qr", files=files)

    assert response.status_code == status
    assert response.json()["error"]["code"] == "engine_unavailable"
    assert ("Retry-After" in response.headers) is retry_after


def test_the_qr_gate_is_released_after_a_failure_so_the_visitor_is_not_stuck(qr_image) -> None:
    from fraudweave.api.web_guard import visitor_id

    app = _app()
    client = TestClient(app, base_url=BASE_URL, client=("203.0.113.8", 1000), headers=JSON_HEADERS)
    junk = {"image": ("a.png", b"not an image", "image/png")}
    good = {"image": ("qr.png", qr_image(encode_vietqr("970436", ACCOUNT)), "image/png")}

    failed = client.post("/web/api/qr", files=junk)
    ok = client.post("/web/api/qr", files=good)

    assert failed.status_code == 422 and ok.status_code == 200
    assert app.state.qr_gate.active(visitor_id("203.0.113.8", HMAC_KEY)) == 0


def test_an_oversized_or_chunked_upload_is_refused_before_it_is_read() -> None:
    from fraudweave.api.routers.qr import MAX_REQUEST_BYTES

    client = TestClient(_app(), base_url=BASE_URL, headers=JSON_HEADERS)
    huge = {"image": ("a.png", b"x" * (MAX_REQUEST_BYTES + 1), "image/png")}

    too_large = client.post("/web/api/qr", files=huge)
    chunked = client.post(
        "/web/api/qr",
        content=iter([b"--b\r\n", b"--b--\r\n"]),
        headers={"Content-Type": "multipart/form-data; boundary=b"},
    )

    assert too_large.status_code == 422 and too_large.json()["error"]["code"] == "invalid_qr"
    assert chunked.status_code == 400


def test_a_refused_budget_stops_the_expensive_work(qr_image) -> None:
    service = StubService()

    class Counting:
        calls = 0

        async def decode(self, data: bytes) -> str:
            Counting.calls += 1
            return decode_qr_image(data)

    app = _app(service=service, decoder=Counting(), checks_per_visitor=1, qr_per_visitor=1)
    client = TestClient(app, base_url=BASE_URL, headers=JSON_HEADERS)
    files = {"image": ("qr.png", qr_image(encode_vietqr("970436", ACCOUNT)), "image/png")}

    for _ in range(3):
        client.post("/web/api/check", json=CHECK_BODY)
        client.post("/web/api/qr", files=files)

    assert len(service.requests) == 1 and Counting.calls == 1


@pytest.mark.parametrize(
    ("body", "status", "code"),
    [
        (
            {**CHECK_BODY, "recipient": {}},
            422,
            "invalid_recipient",
        ),
        ({**CHECK_BODY, "amount_band": "a_lot"}, 400, "bad_request"),
        ({**CHECK_BODY, "claimed_org_raw": "x" * 101}, 400, "bad_request"),
        ({**CHECK_BODY, "claimed_role": "king"}, 400, "bad_request"),
        ({**CHECK_BODY, "extra": 1}, 400, "bad_request"),
        ({"amount_band": "lt_1m"}, 400, "bad_request"),
    ],
)
def test_the_form_is_validated_like_the_v1_request_and_nothing_is_echoed(
    body, status, code
) -> None:
    service = StubService()

    response = _client(service=service).post("/web/api/check", json=body)

    assert response.status_code == status and response.json()["error"]["code"] == code
    assert service.requests == []
    assert "king" not in response.text and "a_lot" not in response.text


# --- T-29: a Guardian screening_id in the JSON body ----------------------------------------------

SID = "scr_" + "A1b2-C3d4_E5f6G7h8I9j0"  # 4 + 22 characters, the shape TV1 produces


def test_the_sid_fixture_has_the_shape_tv1_produces() -> None:
    assert len(SID) == 4 + 22


def test_a_valid_screening_id_is_forwarded_unchanged_with_the_server_mode() -> None:
    service = StubService()

    response = _client("demo", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "screening_id": SID, "claimed_org_raw": "EVN"}
    )

    assert response.status_code == 200
    sent = service.requests[0]
    assert sent.screening_id == SID and sent.mode == "demo"
    assert sent.claim_context.claimed_org_raw == "EVN"  # kept as the fallback


def test_a_live_page_forwards_the_id_with_mode_live() -> None:
    service = StubService()

    _client("live", service=service).post(
        "/web/api/check", json={**CHECK_BODY, "screening_id": SID}
    )

    assert (service.requests[0].screening_id, service.requests[0].mode) == (SID, "live")


@pytest.mark.parametrize(
    "bad",
    [
        "xcr_" + "A" * 22,
        "scr_" + "A" * 21,
        "scr_" + "A" * 23,
        "scr_" + "A" * 21 + "+",
        "scr_" + "A" * 21 + "/",
        "scr_" + "A" * 21 + " ",
        "scr_" + "A" * 500,
        "",
    ],
    ids=["prefix", "short", "long", "plus", "slash", "space", "very_long", "empty"],
)
def test_a_malformed_screening_id_is_refused_and_never_echoed(bad, caplog) -> None:
    service = StubService()

    with caplog.at_level(logging.DEBUG):
        response = _client(service=service).post(
            "/web/api/check", json={**CHECK_BODY, "screening_id": bad}
        )

    assert response.status_code == 400 and response.json()["error"]["code"] == "bad_request"
    assert service.requests == []
    if len(bad) > 8:
        assert bad not in response.text and bad not in caplog.text


def test_a_screening_id_in_the_query_string_or_headers_is_ignored() -> None:
    service = StubService()

    _client(service=service).post(
        "/web/api/check",
        params={"screening_id": SID, "sid": SID},
        json=CHECK_BODY,
        headers={**JSON_HEADERS, "X-Screening-Id": SID},
    )

    assert service.requests[0].screening_id is None


def test_a_check_with_an_id_is_never_cached_and_the_id_is_not_logged(caplog) -> None:
    service = StubService()

    with caplog.at_level(logging.DEBUG):
        response = _client(service=service).post(
            "/web/api/check", json={**CHECK_BODY, "screening_id": SID}
        )

    assert response.headers["cache-control"] == "no-store"
    assert SID not in caplog.text and SID not in response.text


def test_the_form_without_an_id_sends_none() -> None:
    service = StubService()

    _client(service=service).post("/web/api/check", json=CHECK_BODY)

    assert service.requests[0].screening_id is None
