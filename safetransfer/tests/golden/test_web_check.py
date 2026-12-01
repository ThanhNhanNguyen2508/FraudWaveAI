"""The web page's check API on real data (T-23): golden G2 green and R3 red, live isolation.

Postgres tests (skipped without FW_TEST_DATABASE_URL). They go through `/web/api/check`, exactly
what the page's form calls, so they also prove the server-decided mode (D-062) end to end.
"""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.routers.web import DEMO_PRESETS
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.contracts import ClaimContext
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


# --- T-29: a Guardian screening_id through the page's own API ------------------------------------

SID = "scr_" + "Zy9x-W8v7_U6t5S4r3Q2p1"  # 4 + 22 characters
EVN_CONTEXT = ClaimContext(source="discord_message", claimed_org_raw="EVN-demo")
G1_ACCOUNT = {"bank": "VCB", "account_no": "9990000000001"}  # EVN-demo's official account
OTHER_ACCOUNT = {"bank": "MB", "account_no": "9990000000005"}  # not an EVN-demo account


def _sid_app(mode, seeded_db, test_database_url, hmac_key):
    """The app builds its own service on the app's shared screening cache (T-31): no injection."""
    settings = Settings(
        database_url=test_database_url,
        hmac_key=hmac_key,
        api_keys={"web": "test-only-web-key-0123456789"},
        web=WebSettings(mode=mode),  # type: ignore[arg-type]
    )
    app = create_app(
        settings=settings, registry_service=OrgRegistryService(make_session_factory(seeded_db))
    )
    return app, TestClient(app, base_url="http://localhost:8000", headers=HEADERS)


def _check(client, account, **extra) -> dict:
    body = {"recipient": account, "amount_band": "1m_10m", **extra}
    response = client.post("/web/api/check", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _put(app, *, mode="demo", age=timedelta(0)) -> None:
    app.state.screening_cache.put(SID, EVN_CONTEXT, datetime.now(UTC) - age, mode=mode)


def test_a_cached_discord_claim_with_the_official_account_is_green(
    seeded_db, test_database_url, hmac_key
) -> None:
    app, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)
    _put(app)

    data = _check(client, G1_ACCOUNT, screening_id=SID)

    assert data["result"]["verdict"] == "green"
    assert data["result"]["claim_used"]["source"] == "discord_message"
    assert data["claimed_org"]["org_id"] == "evn_demo"
    assert "screening_expired" not in data["result"]["reason_codes"]


def test_the_claim_comes_from_the_id_but_the_account_is_the_one_the_user_typed(
    seeded_db, test_database_url, hmac_key
) -> None:
    app, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)
    _put(app)

    data = _check(client, OTHER_ACCOUNT, screening_id=SID)

    # EVN-demo resolves and 9990000000005 is not one of its official accounts: C2, so rule 1 of the
    # decision table gives red whatever else is known about the account.
    assert data["result"]["verdict"] == "red"
    assert data["result"]["recommended_action"] == "cancel"
    assert "C2" in [c["code"] for c in data["result"]["contradictions"]]
    assert data["result"]["recipient"]["account_masked"].endswith("0005")
    assert data["result"]["claim_used"]["source"] == "discord_message"


def test_an_unknown_id_is_screening_expired_and_never_green(
    seeded_db, test_database_url, hmac_key
) -> None:
    _, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)

    data = _check(client, G1_ACCOUNT, screening_id=SID)

    assert "screening_expired" in data["result"]["reason_codes"]
    assert data["result"]["verdict"] != "green"
    assert data["reason_messages_vi"]["screening_expired"]


def test_an_expired_id_is_screening_expired_and_never_green(
    seeded_db, test_database_url, hmac_key
) -> None:
    app, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)
    _put(app, age=timedelta(minutes=31))  # the cache keeps an id for 30 minutes

    data = _check(client, G1_ACCOUNT, screening_id=SID)

    assert "screening_expired" in data["result"]["reason_codes"]
    assert data["result"]["verdict"] != "green"


def test_an_id_cached_for_the_other_mode_is_not_used(
    seeded_db, test_database_url, hmac_key
) -> None:
    app, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)
    _put(app, mode="live")  # the page is demo

    data = _check(client, G1_ACCOUNT, screening_id=SID)

    assert "screening_expired" in data["result"]["reason_codes"]
    assert data["result"]["verdict"] != "green"


def test_the_same_id_twice_within_its_lifetime_gives_the_same_answer(
    seeded_db, test_database_url, hmac_key
) -> None:
    app, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)
    _put(app)

    first = _check(client, G1_ACCOUNT, screening_id=SID)["result"]
    second = _check(client, G1_ACCOUNT, screening_id=SID)["result"]

    assert (first["verdict"], first["reason_codes"]) == (second["verdict"], second["reason_codes"])
    assert first["verdict"] == "green"


def test_an_unknown_id_falls_back_to_the_claim_the_user_typed(
    seeded_db, test_database_url, hmac_key
) -> None:
    _, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)

    data = _check(client, G1_ACCOUNT, screening_id=SID, claimed_org_raw="EVN-demo")

    assert "screening_expired" in data["result"]["reason_codes"]
    assert data["result"]["claim_used"]["source"] == "user_declared"
    assert data["claimed_org"]["org_id"] == "evn_demo"


def test_a_valid_id_wins_over_a_claim_sent_in_the_same_request(
    seeded_db, test_database_url, hmac_key
) -> None:
    # The page switches its claim fields off while an id is in use, but a client that is not the
    # page can still send both: the contract says screening_id wins, so the cached claim is used.
    app, client = _sid_app("demo", seeded_db, test_database_url, hmac_key)
    _put(app)

    data = _check(
        client, G1_ACCOUNT, screening_id=SID, claimed_org_raw="Cong an demo", claimed_role="police"
    )

    assert data["result"]["claim_used"]["source"] == "discord_message"
    assert data["claimed_org"]["org_id"] == "evn_demo"
    assert data["result"]["verdict"] == "green"
