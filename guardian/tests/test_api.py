"""`/v1/screen` mounted inside TV3's real app shell (auth, error envelope, rate limit, cache)."""

import json
import logging
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from fraudweave.api.main import create_app
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.config import NetworkSettings, Settings
from fraudweave.integrations import atlas
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache

from fraudweave_guardian.api import _ModeBoundScreeningWriter, install_guardian
from fraudweave_guardian.claim_frame import ModelUnavailableError
from fraudweave_guardian.engine import GuardianEngine
from fraudweave_guardian.registry import JsonDirectory
from tests.conftest import NOW, ROOT, TEST_KEY, FakePredictor

BOT_KEY = "test-bot-key-0000000000000000"
SCAM = "Công an quận 1: chuyển tiền vào tài khoản tạm giữ MB 0912345678, giữ bí mật."


def body(text: str = SCAM, **overrides):  # noqa: ANN003
    data = {
        "guild_hash": "g_demo_lop5a",
        "channel_hash": "c_general",
        "message": {"text": text, "edited": False, "qr_payloads": [], "has_attachments": False},
        "sender": {
            "sender_hash": "s_abc",
            "display_name": "Bí mật Nguyễn",
            "is_anchor": False,
            "account_age_days": 3,
            "joined_age_days": 0,
        },
    }
    data.update(overrides)
    return data


class BrokenPredictor:
    model_version = "broken"

    def predict(self, text):  # noqa: ANN001
        raise ModelUnavailableError("missing")


@pytest.fixture
def make_client(directory):
    def build(predictor=None, limit=100, live_only=False):  # noqa: ANN001
        settings = Settings(
            database_url="postgresql://unused/unused",
            hmac_key=TEST_KEY,
            api_keys={"tv2_bot": BOT_KEY},
        )
        app = create_app(settings=settings)
        cache = InMemoryScreeningCache()
        if predictor is None:
            predictor = FakePredictor()
            predictor.add(
                SCAM,
                spans=(("ORG", "Công an quận 1"),),
                actions=("transfer_money",),
                pressures=("secrecy",),
                lure="authority_impersonation",
                p_scam=0.99,
            )
        # The live server: synthetic registry rows hidden. Demo requests get their own engine.
        live_directory = JsonDirectory.from_files(
            ROOT / "data/registry/guardian-demo-orgs.json",
            TEST_KEY,
            include_synthetic=False,
            groups_file=ROOT / "data/registry/guardian-demo-groups.json",
        )
        engine = GuardianEngine(
            predictor,
            live_directory if live_only else directory,
            TEST_KEY,
            _ModeBoundScreeningWriter(cache, "live"),
            clock=lambda: NOW,
        )
        demo = GuardianEngine(
            predictor,
            directory,
            TEST_KEY,
            _ModeBoundScreeningWriter(cache, "demo"),
            clock=lambda: NOW,
        )
        install_guardian(
            app,
            engine=engine,
            mode_engines={"demo": demo},
            screening_cache=cache,
            rate_limiter=RateLimiter(limit=limit),
        )
        return TestClient(app), cache

    return build


def test_requires_an_api_key(make_client):
    client, _ = make_client()
    response = client.post("/v1/screen", json=body())
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_api_key"


def test_screens_and_writes_the_shared_cache(make_client):
    client, cache = make_client()
    response = client.post("/v1/screen", json=body(), headers={"X-API-Key": BOT_KEY})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["tier"] == 3
    assert data["screening_id"].startswith("scr_") and len(data["screening_id"]) == 26
    assert data["claim_context"]["source"] == "discord_message"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Request-Id"]
    # SafeTransfer reads the same object with the same API (ScreeningLookup.get)
    cached = cache.get(data["screening_id"], NOW, mode="live")
    assert cached is not None and cached.claimed_org_id == "gd_cong_an"


def test_alerts_are_mirrored_to_atlas_without_raw_values(make_client, monkeypatch):
    sent = []
    monkeypatch.setattr(atlas, "send", lambda network, event: sent.append(event))
    client, _ = make_client()
    headers = {"X-API-Key": BOT_KEY}
    assert client.post("/v1/screen", json=body(), headers=headers).status_code == 200
    assert sent == []  # Atlas is off unless FW_ATLAS_URL is set

    state = client.app.state
    state.settings = replace(state.settings, network=NetworkSettings(url="http://127.0.0.1:9"))
    sandbox = {**headers, "X-FraudWave-Sandbox": "case-1"}
    assert client.post("/v1/screen", json=body(), headers=sandbox).status_code == 200
    assert sent == []  # a Case Lab what-if never reaches the shared graph

    assert client.post("/v1/screen", json=body(), headers=headers).status_code == 200
    (event,) = sent
    assert event["kind"] == "screening" and event["group"] == "g_demo_lop5a"
    assert "0912345678" not in json.dumps(event) and "tạm giữ" not in json.dumps(event)


def test_matches_the_request_tv2_already_sends(make_client):
    client, _ = make_client()
    response = client.post("/v1/screen", json=body(), headers={"X-API-Key": BOT_KEY})
    keys = set(response.json())
    # fields TV2's ScreeningResponse reads (discord-foundation e8dcd86)
    assert {
        "screening_id",
        "tier",
        "risk_score",
        "contradictions",
        "claim_context",
        "evidence_candidate",
        "model_version",
        "latency_ms",
    } <= keys


@pytest.mark.parametrize(
    "bad",
    [
        {"guild_hash": "123456789012345678"},  # raw Discord ID
        {"channel_hash": "general"},
        {"sender": {"sender_hash": "123456789012345678"}},
        {"message": {"text": "x" * 4001}},
        {"message": {"text": "hi", "extra": 1}},
    ],
)
def test_rejects_raw_ids_and_bad_bodies(make_client, bad):
    client, _ = make_client()
    response = client.post("/v1/screen", json=body(**bad), headers={"X-API-Key": BOT_KEY})
    assert response.status_code in (400, 422)
    assert "error" in response.json()


def test_missing_model_is_503_engine_unavailable(make_client):
    client, _ = make_client(predictor=BrokenPredictor())
    response = client.post("/v1/screen", json=body(), headers={"X-API-Key": BOT_KEY})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "engine_unavailable"


def test_screening_has_its_own_rate_limit_bucket(make_client):
    client, _ = make_client(limit=1)
    headers = {"X-API-Key": BOT_KEY}
    assert client.post("/v1/screen", json=body(), headers=headers).status_code == 200
    limited = client.post("/v1/screen", json=body(), headers=headers)
    assert limited.status_code == 429 and limited.headers["Retry-After"]
    # the transfer-risk bucket is untouched: health and other routes still answer
    assert client.get("/v1/health").status_code == 200


def test_never_logs_message_text_or_names(make_client, caplog):
    client, _ = make_client()
    with caplog.at_level(logging.DEBUG):
        client.post("/v1/screen", json=body(), headers={"X-API-Key": BOT_KEY})
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "Công an" not in logged and "0912345678" not in logged and "Bí mật Nguyễn" not in logged


def test_openapi_lists_the_screen_route(make_client):
    client, _ = make_client()
    assert "/v1/screen" in client.get("/openapi.json").json()["paths"]


def test_demo_mode_sees_synthetic_rows_and_stays_in_its_own_cache_scope(make_client):
    client, cache = make_client(live_only=True)
    headers = {"X-API-Key": BOT_KEY}
    live = client.post("/v1/screen", json=body(), headers=headers).json()
    demo = client.post("/v1/screen", json=body(mode="demo"), headers=headers).json()
    # the synthetic org exists only for the demo request
    assert live["claim_context"]["claimed_org_id"] is None
    assert demo["claim_context"]["claimed_org_id"] == "gd_cong_an"
    # a demo screening_id is unknown to a live check, and the other way round
    assert cache.get(demo["screening_id"], NOW, mode="live") is None
    assert cache.get(demo["screening_id"], NOW, mode="demo") is not None
    assert cache.get(live["screening_id"], NOW, mode="demo") is None


def test_explicit_server_mode_is_the_default_engine(make_client):
    client, cache = make_client(live_only=True)
    data = client.post("/v1/screen", json=body(mode="live"), headers={"X-API-Key": BOT_KEY}).json()
    assert data["claim_context"]["claimed_org_id"] is None
    assert cache.get(data["screening_id"], NOW, mode="live") is not None


def test_unknown_mode_is_rejected(make_client):
    client, _ = make_client()
    response = client.post("/v1/screen", json=body(mode="staging"), headers={"X-API-Key": BOT_KEY})
    assert response.status_code in (400, 422)
