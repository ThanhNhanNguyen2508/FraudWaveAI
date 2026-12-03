"""Test sessions, data scope and the web answer on `/web/api` (T-42, D-114). No database.

The transfer service is a recorder, so these tests prove what the web layer hands to it: which mode
(synthetic or real data), which lookup provider, which client id. The verdicts themselves, on real
data, are in tests/golden/test_web_scope.py.
"""

import hashlib
import logging
import uuid
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from fraudweave.api import web_session
from fraudweave.api.main import create_app
from fraudweave.api.routers.web import PAGE_HEADERS, WEB_DIR
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.contracts import (
    EvidenceRecord,
    Indicator,
    NameInquiry,
    NormalizedRecipient,
    TransferRiskResponse,
)
from fraudweave.common.reasons import (
    EVIDENCE_SOURCE_LABELS_VI,
    GREEN_DISCLAIMER_VI,
    NO_KNOWN_RISK_LABEL_VI,
    VERDICT_LABELS_VI,
)
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import LookupSettings, Settings, WebSettings
from fraudweave.safetransfer.account_lookup import MockAccountLookup
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.safetransfer.service import AssessOutcome

HMAC_KEY = b"x" * 40
SECRET = bytes.fromhex("ab" * 32)
CODE = "correct horse battery"
DIGEST = hashlib.sha256(CODE.encode()).hexdigest()
ORIGIN = "http://localhost:8000"
HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": ORIGIN}
SYNTHETIC = "9990000000001"
NON_SYNTHETIC = "9991000000042"  # the 999100 range: a non-synthetic test account, always real
CHECK = "/web/api/check"
SESSION = "/web/api/test-session"
PUBLIC_WARNING_URL = "https://example.gov.vn/canh-bao"


def _response(verdict="grey", action="verify_by_call", reason_codes=None, **fields):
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
        reason_codes=reason_codes or ["no_data"],
        policy_version=POLICY_VERSION,
        latency_ms=1,
        **fields,
    )


class Recorder:
    """Stands in for TransferRiskService and remembers what the web layer passed it."""

    def __init__(self, response=None, *, lookup_status="not_attempted", holder_name=None) -> None:
        self.response = response or _response()
        self.lookup_status = lookup_status
        self.holder_name = holder_name
        self.calls: list[tuple] = []

    def assess_with_lookup(self, request, request_id, *, account_lookup=None, lookup_client=None):
        self.calls.append((request, account_lookup, lookup_client, request_id))
        return AssessOutcome(self.response, self.lookup_status, self.holder_name)


class RealProvider:
    """Marks the 'real' provider; it must never be reached by these tests (the recorder is used)."""

    def lookup(self, *args, **kwargs):
        raise AssertionError("the real provider is not called by the web layer itself")


class Registry:
    def describe(self, org_id, *, include_synthetic, request_id):
        return None


def _settings(mode="live", *, enabled=True, show_name=False, **web) -> Settings:
    session = (
        {"test_session_secret": SECRET, "test_access_code_digests": frozenset({DIGEST})}
        if enabled
        else {}
    )
    return Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=HMAC_KEY,
        api_keys={"web": "test-only-web-key-0123456789"},
        web=WebSettings(mode=mode, **session, **web),  # type: ignore[arg-type]
        lookup=LookupSettings(show_name=show_name),
    )


def _client(recorder=None, *, mode="live", enabled=True, show_name=False, **web):
    provider = RealProvider()
    app = create_app(
        settings=_settings(mode, enabled=enabled, show_name=show_name, **web),
        service=recorder or Recorder(),  # type: ignore[arg-type]
        registry_service=Registry(),  # type: ignore[arg-type]
        account_lookup=provider,  # type: ignore[arg-type]
    )
    client = TestClient(app, base_url=ORIGIN, client=("198.51.100.7", 50000), headers=HEADERS)
    client.real_provider = provider  # type: ignore[attr-defined]
    return client


def _cookie(token: str | None = None) -> dict[str, str]:
    token = token or web_session.issue_token(SECRET, web_session.now_seconds())
    return {"Cookie": f"{web_session.COOKIE_NAME}={token}"}


def _body(account: str = SYNTHETIC, **extra) -> dict:
    return {
        "recipient": {"bank": "VCB", "account_no": account},
        "amount_band": "1m_10m",
        **extra,
    }


# --- issuing and clearing a session --------


def test_the_right_code_gives_a_204_and_a_hardened_cookie() -> None:
    response = _client().post(SESSION, json={"code": CODE})

    assert response.status_code == 204 and response.content == b""
    header = response.headers["set-cookie"].lower()
    for attribute in ("httponly", "secure", "samesite=strict", "path=/web", "max-age=7200"):
        assert attribute in header, attribute
    assert header.startswith(f"{web_session.COOKIE_NAME}=v1.")
    assert response.headers["cache-control"] == "no-store"


def test_the_issued_cookie_is_a_valid_token_for_the_configured_secret() -> None:
    response = _client().post(SESSION, json={"code": CODE})
    value = response.headers["set-cookie"].split(";")[0].split("=", 1)[1]

    assert web_session.token_is_valid(SECRET, value, web_session.now_seconds())


@pytest.mark.parametrize("code", ["wrong code here", CODE.upper(), CODE + " "])
def test_a_wrong_code_is_a_generic_403_without_a_cookie(code: str) -> None:
    response = _client().post(SESSION, json={"code": code})

    assert response.status_code == 403
    assert "set-cookie" not in response.headers
    assert code not in response.text and CODE not in response.text


@pytest.mark.parametrize(
    "body", [{"code": "short"}, {"code": "x" * 129}, {}, {"code": CODE, "extra": 1}]
)
def test_a_malformed_code_body_is_refused_before_any_comparison(body) -> None:
    response = _client().post(SESSION, json=body)

    assert response.status_code == 400
    assert "set-cookie" not in response.headers and "x" * 129 not in response.text


def test_exchanging_codes_has_its_own_budget_per_visitor() -> None:
    client = _client()

    statuses = [
        client.post(SESSION, json={"code": "wrong code here"}).status_code for _ in range(6)
    ]

    assert statuses == [403] * web_session.SESSIONS_PER_VISITOR + [429]
    limited = client.post(SESSION, json={"code": CODE})
    assert limited.status_code == 429 and int(limited.headers["retry-after"]) >= 1
    # the budget is separate from the checks' budget
    assert client.post(CHECK, json=_body()).status_code == 200


def test_a_global_budget_caps_code_guessing_across_visitors() -> None:
    app = _client().app
    statuses = []
    for number in range(web_session.SESSIONS_GLOBAL + 2):
        visitor = TestClient(
            app, base_url=ORIGIN, client=(f"198.51.100.{number + 1}", 1), headers=HEADERS
        )
        statuses.append(visitor.post(SESSION, json={"code": "wrong code here"}).status_code)

    assert statuses[: web_session.SESSIONS_GLOBAL] == [403] * web_session.SESSIONS_GLOBAL
    assert statuses[web_session.SESSIONS_GLOBAL :] == [429, 429]


def test_the_routes_do_not_exist_when_the_feature_is_off() -> None:
    client = _client(enabled=False)

    assert client.post(SESSION, json={"code": CODE}).status_code == 404
    assert client.delete(SESSION).status_code == 404
    assert (
        client.post(SESSION, json={"code": "short"}).status_code == 404
    )  # off wins over validation


def test_the_session_routes_need_the_browser_headers() -> None:
    client = _client()
    plain = TestClient(client.app, base_url=ORIGIN)  # no X-Requested-With, no Origin

    assert plain.post(SESSION, json={"code": CODE}).status_code == 403
    assert plain.delete(SESSION).status_code == 403


def test_delete_clears_the_cookie() -> None:
    response = _client().delete(SESSION)

    assert response.status_code == 204
    header = response.headers["set-cookie"].lower()
    assert (
        f"{web_session.COOKIE_NAME}=" in header and "max-age=0" in header and "path=/web" in header
    )


def test_nothing_secret_is_logged_or_echoed(caplog: pytest.LogCaptureFixture) -> None:
    client = _client()
    with caplog.at_level(logging.DEBUG):
        ok = client.post(SESSION, json={"code": CODE})
        bad = client.post(SESSION, json={"code": "wrong code here"})
        client.get("/web/api/config", headers=_cookie())
    token = ok.headers["set-cookie"].split(";")[0].split("=", 1)[1]

    everything = caplog.text + ok.text + bad.text
    for secret in (CODE, "wrong code here", token, SECRET.hex(), DIGEST):
        assert secret not in everything


# --- the config the page reads --------


def test_the_config_reports_availability_and_a_valid_session_never_the_token() -> None:
    client = _client()

    plain = client.get("/web/api/config").json()
    token = web_session.issue_token(SECRET, web_session.now_seconds())
    inside = client.get("/web/api/config", headers=_cookie(token)).json()

    assert plain["test_session_available"] is True and plain["test_session"] is False
    assert inside["test_session"] is True
    assert token not in str(inside)
    assert _client(enabled=False).get("/web/api/config").json()["test_session_available"] is False


@pytest.mark.parametrize("kind", ["tampered", "expired", "other_secret", "garbage"])
def test_a_bad_cookie_is_simply_not_a_session(kind: str, monkeypatch) -> None:
    now = web_session.now_seconds()
    good = web_session.issue_token(SECRET, now)
    token = {
        "tampered": good[:-2] + ("AA" if not good.endswith("AA") else "BB"),
        "expired": good,
        "other_secret": web_session.issue_token(bytes.fromhex("cd" * 32), now),
        "garbage": "not-a-token",
    }[kind]
    if kind == "expired":
        monkeypatch.setattr(web_session, "now_seconds", lambda: now + web_session.SESSION_TTL_S + 5)

    assert _client().get("/web/api/config", headers=_cookie(token)).json()["test_session"] is False


# --- which data answers --------


def _scope_of(call) -> tuple[str, str]:
    request, provider, client, _ = call
    kind = "synthetic" if isinstance(provider, MockAccountLookup) else "real"
    return request.mode, kind


def test_live_without_a_session_is_real_even_for_a_synthetic_account() -> None:
    recorder = Recorder()
    client = _client(recorder)

    data = client.post(CHECK, json=_body(SYNTHETIC)).json()

    assert _scope_of(recorder.calls[0]) == ("live", "real")
    assert recorder.calls[0][1] is client.real_provider
    assert data["scope"] == "real" and data["environment"] == "live"


def test_a_session_makes_the_synthetic_range_synthetic() -> None:
    recorder = Recorder()
    client = _client(recorder)

    data = client.post(CHECK, json=_body(SYNTHETIC), headers=_cookie()).json()

    assert _scope_of(recorder.calls[0]) == ("demo", "synthetic")
    assert data["scope"] == "synthetic" and data["environment"] == "live"  # the page is still live


def test_a_session_does_not_make_999100_synthetic() -> None:
    recorder = Recorder()
    client = _client(recorder)

    data = client.post(CHECK, json=_body(NON_SYNTHETIC), headers=_cookie()).json()

    assert _scope_of(recorder.calls[0]) == ("live", "real")
    assert recorder.calls[0][1] is client.real_provider and data["scope"] == "real"


def test_a_session_and_a_real_looking_account_is_real() -> None:
    recorder = Recorder()

    _client(recorder).post(CHECK, json=_body("0123456789"), headers=_cookie())

    assert _scope_of(recorder.calls[0]) == ("live", "real")


@pytest.mark.parametrize("kind", ["tampered", "expired"])
def test_a_bad_or_old_session_falls_back_to_real(kind: str, monkeypatch) -> None:
    now = web_session.now_seconds()
    good = web_session.issue_token(SECRET, now)
    token = good[:-2] + ("AA" if not good.endswith("AA") else "BB") if kind == "tampered" else good
    if kind == "expired":
        monkeypatch.setattr(web_session, "now_seconds", lambda: now + web_session.SESSION_TTL_S + 1)
    recorder = Recorder()

    _client(recorder).post(CHECK, json=_body(SYNTHETIC), headers=_cookie(token))

    assert _scope_of(recorder.calls[0]) == ("live", "real")


def test_a_session_works_for_a_synthetic_account_inside_a_qr_payload() -> None:
    payload = encode_vietqr("970436", SYNTHETIC, amount=None, memo=None)
    body = {"recipient": {"vietqr_payload": payload}, "amount_band": "lt_1m"}
    recorder = Recorder()

    _client(recorder).post(CHECK, json=body, headers=_cookie())

    assert _scope_of(recorder.calls[0]) == ("demo", "synthetic")


def test_an_unreadable_account_is_real_and_left_to_the_service() -> None:
    recorder = Recorder()

    _client(recorder).post(CHECK, json=_body("12ab"), headers=_cookie())

    assert _scope_of(recorder.calls[0]) == ("live", "real")


def test_demo_mode_is_always_synthetic_with_the_mock_provider() -> None:
    recorder = Recorder()
    client = _client(recorder, mode="demo", enabled=False)

    data = client.post(CHECK, json=_body(SYNTHETIC)).json()

    assert _scope_of(recorder.calls[0]) == ("demo", "synthetic")
    assert data["scope"] == "synthetic" and data["environment"] == "demo"


def test_the_lookup_client_is_the_server_visitor_id_not_anything_the_page_sends() -> None:
    recorder = Recorder()
    client = _client(recorder)

    client.post(CHECK, json=_body(NON_SYNTHETIC), headers={**_cookie(), "X-Visitor": "web:forged"})
    client.post(CHECK, json=_body(NON_SYNTHETIC))

    first, second = recorder.calls[0][2], recorder.calls[1][2]
    assert first.startswith("web:") and first == second and "forged" not in first
    other = TestClient(client.app, base_url=ORIGIN, client=("203.0.113.9", 1), headers=HEADERS)
    other.post(CHECK, json=_body(NON_SYNTHETIC))
    assert recorder.calls[2][2] != first


def test_the_page_cannot_choose_the_scope_or_the_mode() -> None:
    client = _client()

    assert client.post(CHECK, json=_body(scope="synthetic")).status_code == 400
    assert client.post(CHECK, json=_body(mode="demo")).status_code == 400


# --- the answer the page gets --------


def _green(*codes: str):
    return _response(
        "green", "proceed", list(codes) or ["no_known_risk"], evidence=[], demo_data_used=False
    )


def test_a_no_known_risk_green_has_its_own_label_and_the_disclaimer() -> None:
    data = _client(Recorder(_green("no_known_risk"))).post(CHECK, json=_body()).json()

    assert data["verdict_label_vi"] == NO_KNOWN_RISK_LABEL_VI
    assert data["disclaimer_vi"] == GREEN_DISCLAIMER_VI


def test_every_other_green_keeps_the_standard_label_and_also_has_the_disclaimer() -> None:
    data = _client(Recorder(_green("matches_official_account"))).post(CHECK, json=_body()).json()

    assert data["verdict_label_vi"] == VERDICT_LABELS_VI["green"]
    assert data["disclaimer_vi"] == GREEN_DISCLAIMER_VI


@pytest.mark.parametrize("verdict", ["red", "amber", "grey"])
def test_only_green_carries_the_disclaimer(verdict: str) -> None:
    data = _client(Recorder(_response(verdict))).post(CHECK, json=_body()).json()

    assert data["disclaimer_vi"] is None and data["verdict_label_vi"] == VERDICT_LABELS_VI[verdict]


@pytest.mark.parametrize(
    ("show_name", "status", "expected"),
    [
        (True, "ok", "NGUYEN VAN A"),
        (False, "ok", None),
        (True, "unavailable", None),
        (True, "not_attempted", None),
    ],
)
def test_the_holder_name_needs_the_flag_and_a_successful_lookup(
    show_name, status, expected
) -> None:
    recorder = Recorder(
        _green(), lookup_status=status, holder_name="NGUYEN VAN A" if status == "ok" else None
    )

    data = _client(recorder, show_name=show_name).post(CHECK, json=_body()).json()

    assert data["holder_name"] == expected
    if expected is None:
        assert "NGUYEN" not in str(data)


def _evidence(source: str, url: str | None = None) -> EvidenceRecord:
    when = datetime(2026, 11, 20, 17, 30, tzinfo=UTC)
    return EvidenceRecord(
        evidence_id=uuid.uuid4(),
        indicator=Indicator(type="account", key="rk_" + "0" * 32, display="*********0001"),
        scam_type="impersonation_org",
        source=source,  # type: ignore[arg-type]
        status="verified",
        source_url=url,
        first_seen=when,
        last_seen=when,
        expires_at=datetime(2027, 5, 1, tzinfo=UTC),
    )


def test_the_answer_labels_each_evidence_source_present() -> None:
    records = [
        _evidence("public_warning", PUBLIC_WARNING_URL),
        _evidence("mod_confirmed"),
        _evidence("public_warning", PUBLIC_WARNING_URL),
    ]
    recorder = Recorder(_response("red", "cancel", ["confirmed_indicator"], evidence=records))

    data = _client(recorder).post(CHECK, json=_body()).json()

    assert data["evidence_source_labels_vi"] == {
        "public_warning": EVIDENCE_SOURCE_LABELS_VI["public_warning"],
        "mod_confirmed": EVIDENCE_SOURCE_LABELS_VI["mod_confirmed"],
    }
    assert data["result"]["evidence"][0]["source_url"] == PUBLIC_WARNING_URL


def test_every_evidence_source_has_a_vietnamese_label_without_an_toan() -> None:
    assert set(EVIDENCE_SOURCE_LABELS_VI) == {
        "public_warning",
        "mod_confirmed",
        "curated_feed",
        "user_report",
        "simulation",
    }
    assert all("an toàn" not in label for label in EVIDENCE_SOURCE_LABELS_VI.values())


def test_the_answer_has_a_request_id_and_is_never_cached() -> None:
    recorder = Recorder()

    response = _client(recorder).post(CHECK, json=_body())

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-request-id"].startswith("req_")
    assert response.headers["x-request-id"] == recorder.calls[0][3]


# --- the page, its assets and headers --------


def test_the_page_headers_allow_only_this_origin_to_use_the_camera() -> None:
    assert PAGE_HEADERS["Permissions-Policy"] == "camera=(self), microphone=(), geolocation=()"
    assert PAGE_HEADERS["Content-Security-Policy"] == (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


@pytest.mark.parametrize(
    ("name", "media_type"),
    [
        ("app.js", "text/javascript"),
        ("logic.js", "text/javascript"),
        ("jsQR-1.4.0.js", "text/javascript"),
        ("style.css", "text/css"),
    ],
)
def test_each_asset_is_served_with_the_page_headers(name: str, media_type: str) -> None:
    response = _client().get(f"/web/assets/{name}")

    assert response.status_code == 200 and response.headers["content-type"].startswith(media_type)
    for header, value in PAGE_HEADERS.items():
        assert response.headers[header.lower()] == value


def test_the_served_jsqr_is_the_pinned_file() -> None:
    response = _client().get("/web/assets/jsQR-1.4.0.js")

    assert (
        hashlib.sha256(response.content).hexdigest()
        == hashlib.sha256((WEB_DIR / "vendor" / "jsQR-1.4.0.js").read_bytes()).hexdigest()
    )


def test_other_files_in_the_vendor_folder_are_not_served() -> None:
    client = _client()

    for name in ("README.md", "jsQR-1.4.0.LICENSE", "vendor/jsQR-1.4.0.js", "../app.js"):
        assert client.get(f"/web/assets/{name}").status_code == 404
