"""The web page's check API on real data (T-23): golden G2 green and R3 red, live isolation.

Postgres tests (skipped without FW_TEST_DATABASE_URL). They go through `/web/api/check`, exactly
what the page's form calls, so they also prove the server-decided mode (D-062) end to end.
"""

from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.routers.web import DEMO_PRESETS
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.config import Settings, WebSettings
from fraudweave.registry.service import OrgRegistryService
from fraudweave.storage.db import make_session_factory

HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": "http://localhost:8000"}
PRESETS = {p.id: p for p in DEMO_PRESETS}
EVN_CLAIM = {
    "recipient": {"bank": "VCB", "account_no": "9990000000001"},
    "amount_band": "1m_10m",
    "claimed_org_raw": "EVN-demo",
}


def _web_client(mode, seeded_db, make_service, hmac_key) -> TestClient:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=hmac_key,
        api_keys={"web": "test-only-web-key-0123456789"},
        web=WebSettings(mode=mode),  # type: ignore[arg-type]
    )
    app = create_app(
        settings=settings,
        service=make_service(),
        registry_service=OrgRegistryService(make_session_factory(seeded_db)),
    )
    return TestClient(app, base_url="http://localhost:8000", headers=HEADERS)


def _body(preset) -> dict:
    return {
        "recipient": {"bank": preset.bank, "account_no": preset.account_no},
        "amount_band": preset.amount_band,
        "claimed_role": preset.claimed_role,
        "guild_hash": preset.guild_hash,
    }


def test_demo_preset_g2_is_green_through_the_form(seeded_db, make_service, hmac_key) -> None:
    client = _web_client("demo", seeded_db, make_service, hmac_key)

    data = client.post("/web/api/check", json=_body(PRESETS["G2"])).json()

    assert data["environment"] == "demo"
    assert data["result"]["verdict"] == "green"
    assert data["verdict_label_vi"].startswith("Xanh")
    assert data["result"]["demo_data_used"] is True  # the group and the holder are synthetic
    assert data["reason_messages_vi"]["matches_declared_account"]


def test_demo_preset_r3_is_red_through_the_form(seeded_db, make_service, hmac_key) -> None:
    client = _web_client("demo", seeded_db, make_service, hmac_key)

    data = client.post("/web/api/check", json=_body(PRESETS["R3"])).json()

    assert data["result"]["verdict"] == "red"
    assert data["result"]["recommended_action"] == "cancel"
    assert any(c["code"] == "C2" for c in data["result"]["contradictions"])
    assert data["verdict_label_vi"].startswith("Đỏ")


def test_a_demo_org_claim_is_labelled_synthetic(seeded_db, make_service, hmac_key) -> None:
    client = _web_client("demo", seeded_db, make_service, hmac_key)

    data = client.post("/web/api/check", json=EVN_CLAIM).json()

    assert data["result"]["verdict"] == "green"
    assert data["claimed_org"]["org_id"] == "evn_demo"
    assert data["claimed_org"]["is_synthetic"] is True
    assert data["result"]["demo_data_used"] is True


def test_the_same_demo_claims_are_not_trusted_on_a_live_page(
    seeded_db, make_service, hmac_key
) -> None:
    client = _web_client("live", seeded_db, make_service, hmac_key)

    org = client.post("/web/api/check", json=EVN_CLAIM).json()
    group = client.post("/web/api/check", json=_body(PRESETS["G2"]))

    assert org["environment"] == "live"
    assert org["result"]["verdict"] != "green" and org["claimed_org"] is None
    assert org["result"]["demo_data_used"] is False
    assert group.status_code == 400  # a live page cannot even name a demo group


def test_live_suggestions_hide_the_seeded_demo_orgs(seeded_db, make_service, hmac_key) -> None:
    live = _web_client("live", seeded_db, make_service, hmac_key).get("/web/api/orgs?q=evn")
    demo = _web_client("demo", seeded_db, make_service, hmac_key).get("/web/api/orgs?q=evn")

    assert live.json() == {"orgs": []}
    assert [o["org_id"] for o in demo.json()["orgs"]] == ["evn_demo"]
