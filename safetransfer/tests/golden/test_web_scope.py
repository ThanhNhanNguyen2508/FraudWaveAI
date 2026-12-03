"""Which data answers a web check, on real data (T-42, D-114): sessions, scopes, lookup, camera.

Postgres tests (skipped without FW_TEST_DATABASE_URL). A recording provider stands in for the real
lookup, so no network is ever used and every call can be counted.
"""

import hashlib
import io
from datetime import UTC, datetime

import pytest
import qrcode
from fastapi.testclient import TestClient
from PIL import Image, ImageFilter

from fraudweave.api import web_session
from fraudweave.api.main import create_app
from fraudweave.api.routers.web import DEMO_PRESETS
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.contracts import ClaimContext
from fraudweave.common.reasons import GREEN_DISCLAIMER_VI, NO_KNOWN_RISK_LABEL_VI
from fraudweave.common.vietqr.decode_image import decode_qr_image
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import LookupSettings, Settings, WebSettings
from fraudweave.registry.service import OrgRegistryService
from fraudweave.safetransfer.account_lookup import LookupResult
from fraudweave.storage.db import make_session_factory

ORIGIN = "http://localhost:8000"
HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": ORIGIN}
SECRET = bytes.fromhex("ab" * 32)
CODE = "correct horse battery"
DIGEST = hashlib.sha256(CODE.encode()).hexdigest()
SYNTHETIC_OFFICIAL = "9990000000001"  # VCB, the seeded demo EVN account
NON_SYNTHETIC = "9991000000042"  # 999100: non-synthetic test range, never in the seed
HOLDER = "NGUYEN VAN SECRETNAME"
PRESETS = {p.id: p for p in DEMO_PRESETS}


class RecordingProvider:
    """The 'real' provider of these tests: counts calls and answers ok with a name."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def lookup(self, bank, account_no, *, client, retry_permit=None) -> LookupResult:
        self.calls.append((bank.bank_bin, account_no, client))
        return LookupResult("ok", HOLDER)


class InlineQrDecoder:
    async def decode(self, data: bytes) -> str:
        return decode_qr_image(data)


def _app_client(mode, seeded_db, make_service, hmac_key, *, show_name=False, screening_cache=None):
    provider = RecordingProvider()
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=hmac_key,
        api_keys={"web": "test-only-web-key-0123456789"},
        web=WebSettings(
            mode=mode,  # type: ignore[arg-type]
            test_session_secret=SECRET,
            test_access_code_digests=frozenset({DIGEST}),
        ),
        lookup=LookupSettings(show_name=show_name),
    )
    app = create_app(
        settings=settings,
        service=make_service(),
        registry_service=OrgRegistryService(make_session_factory(seeded_db)),
        qr_decoder=InlineQrDecoder(),
        account_lookup=provider,  # type: ignore[arg-type]
        screening_cache=screening_cache,
    )
    client = TestClient(app, base_url=ORIGIN, headers=HEADERS)
    return client, provider


@pytest.fixture
def live(seeded_db, make_service, hmac_key):
    return _app_client("live", seeded_db, make_service, hmac_key)


def _session() -> dict[str, str]:
    token = web_session.issue_token(SECRET, web_session.now_seconds())
    return {"Cookie": f"{web_session.COOKIE_NAME}={token}"}


def _body(account: str, bank: str = "VCB", **extra) -> dict:
    return {"recipient": {"bank": bank, "account_no": account}, "amount_band": "1m_10m", **extra}


# --- no session: everything is real --------


def test_without_a_session_the_synthetic_range_gets_no_synthetic_data_and_no_provider(live) -> None:
    client, provider = live

    data = client.post("/web/api/check", json=_body(SYNTHETIC_OFFICIAL)).json()

    assert data["scope"] == "real" and data["environment"] == "live"
    assert data["result"]["verdict"] == "grey" and data["result"]["demo_data_used"] is False
    assert data["result"]["evidence"] == [] and provider.calls == []


def test_a_claim_to_a_synthetic_org_is_not_resolved_without_a_session(live) -> None:
    client, provider = live

    data = client.post(
        "/web/api/check", json=_body(SYNTHETIC_OFFICIAL, claimed_org_raw="EVN-demo")
    ).json()

    assert data["claimed_org"] is None and data["result"]["verdict"] != "green"
    assert provider.calls == []


@pytest.mark.parametrize("cookie", ["not-a-token", "v1.1.AAAA.AAAA"])
def test_a_forged_cookie_changes_nothing(live, cookie: str) -> None:
    client, provider = live

    data = client.post(
        "/web/api/check",
        json=_body(SYNTHETIC_OFFICIAL, claimed_org_raw="EVN-demo"),
        headers={"Cookie": f"{web_session.COOKIE_NAME}={cookie}"},
    ).json()

    assert data["scope"] == "real" and data["claimed_org"] is None and provider.calls == []


# --- with a session: the synthetic range is synthetic --------


def test_a_session_runs_the_synthetic_golden_case_on_synthetic_data(live) -> None:
    client, provider = live

    data = client.post(
        "/web/api/check",
        json=_body(SYNTHETIC_OFFICIAL, claimed_org_raw="EVN-demo"),
        headers=_session(),
    ).json()

    assert data["scope"] == "synthetic" and data["environment"] == "live"
    assert data["result"]["verdict"] == "green" and data["result"]["demo_data_used"] is True
    assert data["claimed_org"]["is_synthetic"] is True
    assert data["disclaimer_vi"] == GREEN_DISCLAIMER_VI
    assert provider.calls == []  # synthetic never reaches the real provider


def test_a_synthetic_check_without_a_claim_uses_the_mock_not_the_provider(live) -> None:
    client, provider = live

    data = client.post(
        "/web/api/check", json=_body("9990000000004"), headers=_session()
    ).json()  # a mock holder: personal

    assert data["scope"] == "synthetic" and data["result"]["demo_data_used"] is True
    assert provider.calls == []
    assert data["result"]["name_inquiry"]["holder_type"] == "personal"
    assert data["holder_name"] is None  # the flag is off


def test_the_synthetic_mock_name_is_shown_only_when_the_flag_is_on(
    seeded_db, make_service, hmac_key
) -> None:
    client, _ = _app_client("live", seeded_db, make_service, hmac_key, show_name=True)

    data = client.post("/web/api/check", json=_body("9990000000004"), headers=_session()).json()

    assert data["holder_name"] == "TRAN T*** B (demo)"


def test_a_session_does_not_make_999100_synthetic_and_it_does_reach_the_provider(live) -> None:
    client, provider = live

    data = client.post("/web/api/check", json=_body(NON_SYNTHETIC), headers=_session()).json()

    assert data["scope"] == "real" and data["result"]["demo_data_used"] is False
    assert (
        data["result"]["verdict"] == "green" and data["verdict_label_vi"] == NO_KNOWN_RISK_LABEL_VI
    )
    assert data["disclaimer_vi"] == GREEN_DISCLAIMER_VI and data["holder_name"] is None
    assert len(provider.calls) == 1
    bank_bin, account, client_id = provider.calls[0]
    assert (bank_bin, account) == ("970436", NON_SYNTHETIC) and client_id.startswith("web:")


def test_the_holder_name_of_the_real_provider_appears_only_when_the_flag_is_on(
    seeded_db, make_service, hmac_key
) -> None:
    on, _ = _app_client("live", seeded_db, make_service, hmac_key, show_name=True)
    off, _ = _app_client("live", seeded_db, make_service, hmac_key, show_name=False)

    shown = on.post("/web/api/check", json=_body(NON_SYNTHETIC)).json()
    hidden = off.post("/web/api/check", json=_body(NON_SYNTHETIC)).json()

    assert shown["holder_name"] == HOLDER
    assert hidden["holder_name"] is None and HOLDER not in str(hidden)


def test_a_claim_means_the_real_provider_is_not_asked(live) -> None:
    client, provider = live

    client.post("/web/api/check", json=_body(NON_SYNTHETIC, claimed_role="police"))
    client.post("/web/api/check", json=_body(NON_SYNTHETIC, claimed_org_raw="Some Org"))

    assert provider.calls == []


# --- the screening cache is separated by scope --------


def test_a_screening_id_cached_for_synthetic_data_is_unknown_to_real_checks(
    seeded_db, make_service, hmac_key, screening_cache
) -> None:
    client, _ = _app_client(
        "live", seeded_db, make_service, hmac_key, screening_cache=screening_cache
    )
    sid = "scr_T42scope0000000000000x"
    screening_cache.put(
        sid,
        ClaimContext(source="discord_message", claimed_org_raw="EVN-demo"),
        datetime.now(UTC),
        mode="demo",
    )
    body = _body(SYNTHETIC_OFFICIAL, screening_id=sid)

    inside = client.post("/web/api/check", json=body, headers=_session()).json()
    outside = client.post("/web/api/check", json=body).json()

    assert inside["result"]["verdict"] == "green"
    assert inside["result"]["claim_used"]["source"] == "discord_message"
    assert "screening_expired" in outside["result"]["reason_codes"]
    assert outside["result"]["verdict"] == "grey"


# --- demo mode stays what it was --------


def test_demo_mode_presets_are_unchanged(seeded_db, make_service, hmac_key) -> None:
    client, provider = _app_client("demo", seeded_db, make_service, hmac_key)

    g2 = PRESETS["G2"]
    body = {
        "recipient": {"bank": g2.bank, "account_no": g2.account_no},
        "amount_band": g2.amount_band,
        "claimed_role": g2.claimed_role,
        "guild_hash": g2.guild_hash,
    }
    data = client.post("/web/api/check", json=body).json()

    assert data["environment"] == "demo" and data["scope"] == "synthetic"
    assert data["result"]["verdict"] == "green" and provider.calls == []


def test_demo_mode_no_claim_mock_lookup_ok_is_green_no_known_risk_and_labelled_simulated(
    seeded_db, make_service, hmac_key
) -> None:
    client, provider = _app_client("demo", seeded_db, make_service, hmac_key)

    data = client.post("/web/api/check", json=_body("9990000000004")).json()

    assert data["environment"] == "demo" and data["scope"] == "synthetic"
    assert (
        data["result"]["verdict"] == "green" and "no_known_risk" in data["result"]["reason_codes"]
    )
    assert data["verdict_label_vi"] == NO_KNOWN_RISK_LABEL_VI
    assert data["result"]["demo_data_used"] is True  # the page shows its simulation label
    assert data["disclaimer_vi"] == GREEN_DISCLAIMER_VI
    assert provider.calls == []  # the mock answered, never the configured provider


def test_synthetic_scope_uses_the_mock_even_when_a_real_provider_is_configured(live) -> None:
    client, provider = live

    for account in ("9990000000004", SYNTHETIC_OFFICIAL):
        data = client.post("/web/api/check", json=_body(account), headers=_session()).json()
        assert data["scope"] == "synthetic" and data["result"]["demo_data_used"] is True
    assert provider.calls == []


# --- a camera-like frame gives the same answer as typing the account --------


def _camera_frame(payload: str) -> bytes:
    """A phone-camera-like JPEG: 1280x720, QR rotated 8 degrees, blurred, quality 70."""
    qr = qrcode.QRCode(box_size=6, border=4)
    qr.add_data(payload.encode("ascii"))
    code = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    wall = (110, 105, 100)
    frame = Image.new("RGB", (1280, 720), wall)
    frame.paste(code.rotate(8, expand=True, fillcolor=wall, resample=Image.BICUBIC), (400, 120))
    out = io.BytesIO()
    frame.filter(ImageFilter.GaussianBlur(1.2)).save(out, "JPEG", quality=70)
    return out.getvalue()


def test_a_camera_frame_decodes_and_checks_like_manual_entry(live) -> None:
    client, _ = live
    payload = encode_vietqr("970436", NON_SYNTHETIC, amount=None, memo=None)
    frame = _camera_frame(payload)

    decoded = client.post("/web/api/qr", files={"image": ("frame.jpg", frame, "image/jpeg")})
    assert decoded.status_code == 200, decoded.text
    scanned = client.post(
        "/web/api/check",
        json={
            "recipient": {"vietqr_payload": decoded.json()["vietqr_payload"]},
            "amount_band": "1m_10m",
        },
    ).json()
    typed = client.post("/web/api/check", json=_body(NON_SYNTHETIC)).json()

    for key in ("verdict", "recommended_action", "reason_codes", "demo_data_used"):
        assert scanned["result"][key] == typed["result"][key], key
    assert (
        scanned["result"]["recipient"]["recipient_key"]
        == typed["result"]["recipient"]["recipient_key"]
    )
    assert scanned["verdict_label_vi"] == typed["verdict_label_vi"]
    assert scanned["result"]["verdict"] == "green"
