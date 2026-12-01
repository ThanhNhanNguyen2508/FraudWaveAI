"""The app's shared screening cache feeds transfer-risk (T-31, D-095 Q2), on a real Postgres.

Stands in for Guardian's writer: the test puts a ClaimContext into `app.state.screening_cache`
and sends only the `screening_id`. Same account and claim as golden G1 (green in demo).
"""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.common.contracts import ClaimContext
from fraudweave.config import Settings
from fraudweave.safetransfer.claim_providers import SCREENING_TTL, InMemoryScreeningCache

API_KEY = "test-only-api-key-0123456789"
G1_RECIPIENT = {"bank": "VCB", "account_no": "9990000000001"}
CONTEXT = ClaimContext(claimed_org_raw="EVN-demo", source="discord_message")


def _settings(test_database_url: str, hmac_key: bytes) -> Settings:
    # No service is injected: the app builds it lazily through `deps.get_service` (the X3 wiring).
    # The default name inquiry file is the one the shared `make_service` fixture uses.
    return Settings(database_url=test_database_url, hmac_key=hmac_key, api_keys={"test": API_KEY})


@pytest.fixture
def hooked(seeded_db, test_database_url: str, hmac_key: bytes):
    """The app's own cache and a client on the lazily built service (engine disposed on exit)."""
    app = create_app(settings=_settings(test_database_url, hmac_key))
    with TestClient(app, headers={"X-API-Key": API_KEY}) as client:  # lifespan disposes the engine
        yield app.state.screening_cache, client


def _check(client: TestClient, screening_id: str, mode: str = "demo") -> dict:
    body = {
        "recipient": G1_RECIPIENT,
        "amount_band": "1m_10m",
        "screening_id": screening_id,
        "mode": mode,
    }
    response = client.post("/v1/transfer-risk", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _now() -> datetime:
    return datetime.now(UTC)


def test_a_cached_context_gives_the_golden_g1_verdict(hooked) -> None:
    cache, client = hooked
    cache.put("scr_t31", CONTEXT, _now(), mode="demo")

    data = _check(client, "scr_t31")

    assert data["verdict"] == "green"
    assert data["recommended_action"] == "proceed"
    assert "matches_official_account" in data["reason_codes"]
    assert "screening_expired" not in data["reason_codes"]
    assert data["claim_used"]["source"] == "discord_message"


def test_the_same_id_in_the_other_mode_is_unknown(hooked) -> None:
    cache, client = hooked
    cache.put("scr_t31", CONTEXT, _now(), mode="demo")

    data = _check(client, "scr_t31", mode="live")

    assert data["verdict"] != "green"
    assert "screening_expired" in data["reason_codes"]


def test_an_unknown_id_is_not_green(hooked) -> None:
    _, client = hooked

    data = _check(client, "scr_never_written")

    assert data["verdict"] != "green"
    assert "screening_expired" in data["reason_codes"]


def test_an_expired_id_is_not_green(hooked) -> None:
    cache, client = hooked
    cache.put("scr_old", CONTEXT, _now() - SCREENING_TTL - timedelta(seconds=5), mode="demo")

    data = _check(client, "scr_old")

    assert data["verdict"] != "green"
    assert "screening_expired" in data["reason_codes"]


def test_an_injected_cache_expires_ids_through_the_lazy_service(
    seeded_db, test_database_url: str, hmac_key: bytes
) -> None:
    cache = InMemoryScreeningCache(ttl=timedelta(seconds=1))
    app = create_app(settings=_settings(test_database_url, hmac_key), screening_cache=cache)
    with TestClient(app, headers={"X-API-Key": API_KEY}) as client:
        cache.put("scr_short", CONTEXT, _now() - timedelta(seconds=5), mode="demo")

        data = _check(client, "scr_short")

    assert data["verdict"] != "green"
    assert "screening_expired" in data["reason_codes"]
