import hashlib
import json
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from fraudwave_atlas.analytics import ASSOCIATION_CAP, REPORT_CAP, Engine, WaveDetector
from fraudwave_atlas.app import create_app
from fraudwave_atlas.contracts import AtlasEvent, Indicator
from fraudwave_atlas.graph import GraphStore

_n = 0


def rk(name: str) -> str:
    return "rk_" + hashlib.md5(name.encode()).hexdigest()


def ACC(name: str, last: str = "1234") -> Indicator:
    return Indicator(type="account", key=rk(name), display=f"******{last}")


def DOM(d: str) -> Indicator:
    return Indicator(type="domain", key=d, display=d)


def URL(u: str) -> Indicator:
    return Indicator(type="url", key=u, display=u)


def node(name: str) -> str:
    return f"account:{rk(name)}"


def ev(kind, inds, **kw):
    global _n
    _n += 1
    src = {
        "screening": "guardians",
        "transfer_check": "safetransfer",
        "user_report": "discord_mod",
        "mod_confirm": "discord_mod",
        "public_warning": "authority",
        "official_account": "registry",
    }[kind]
    kw.setdefault("event_id", f"t{_n}")
    return AtlasEvent(kind=kind, source=src, indicators=inds, **kw)


def build(*events):
    store = GraphStore()
    for e in events:
        store.ingest(e)
    engine = Engine(store)
    engine.recompute()
    return store, engine


LOCAL = "http://localhost"


def app_client(**kw) -> TestClient:
    kw.setdefault("sim", False)
    return TestClient(create_app(**kw), base_url=LOCAL)


# -- privacy contract --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "kwargs",
    [
        {"type": "account", "key": rk("x"), "display": "0123456789"},
        {"type": "account", "key": "0123456789", "display": "******6789"},
        {"type": "account", "key": "rk_9990000000001", "display": "******0001"},
        {"type": "phone", "key": "0912345678", "display": "0912345678"},
        {"type": "url", "key": "zalo.me/0912345678", "display": "x"},
        {"type": "domain", "key": "evil.demo/path", "display": "x"},
    ],
)
def test_raw_values_are_rejected(kwargs):
    with pytest.raises(ValidationError):
        Indicator(**kwargs)


@pytest.mark.parametrize("field", ["claimed_org", "lure", "authority", "group", "claimed_role"])
def test_free_text_cannot_smuggle_a_number(field):
    with pytest.raises(ValidationError):
        ev("screening", [DOM("a.demo")], **{field: "STK 999 000 777 01"})


def test_guild_hash_with_digit_runs_is_still_accepted():
    assert ev("screening", [DOM("a.demo")], group="g_1234567890abcdef").group


def test_source_url_must_be_a_web_link():
    with pytest.raises(ValidationError):
        ev("public_warning", [ACC("a")], authority="CA tỉnh A", source_url="javascript:alert(1)")
    with pytest.raises(ValidationError):
        ev("public_warning", [ACC("a")], authority="CA tỉnh A")


def test_validation_error_does_not_echo_raw_input():
    raw = "0123456789"
    r = app_client(history=False).post(
        "/api/ingest",
        json={
            "event_id": "x",
            "kind": "user_report",
            "source": "discord_mod",
            "indicators": [{"type": "account", "key": rk("a"), "display": raw}],
        },
    )
    assert r.status_code == 422 and raw not in r.text


def test_recipient_key_matches_safetransfer():
    from fraudwave_atlas.keys import recipient_key

    # computed with safetransfer/src/fraudweave/common/hashing.py and the same inputs
    key = b"unit-test-only-hmac-key-0123456789abcdef"
    assert recipient_key("970436", "9990000000001", key) == "rk_2e5d693e85f65fdc23c7f341a420c597"


# -- graph semantics ---------------------------------------------------------------------------
def test_replay_is_idempotent():
    store = GraphStore()
    e = ev("screening", [DOM("a.demo")], tier=1)
    assert store.ingest(e) is not None
    assert store.ingest(e) is None
    assert store.g.nodes["domain:a.demo"]["hits"] == 1


def test_verified_seed_propagates_with_decay_and_cap():
    store, engine = build(
        ev("mod_confirm", [ACC("seed")]),
        ev("screening", [ACC("seed"), DOM("evil.demo")], tier=1),
        ev("screening", [DOM("evil.demo"), ACC("fresh", "9999")], tier=1),
    )
    an = engine.analysis
    assert an.risk[node("seed")] == 1.0
    assert an.risk["domain:evil.demo"] == pytest.approx(ASSOCIATION_CAP)
    # never-reported account two hops away: flagged early, but association alone stays < CRITICAL
    assert 0.3 <= an.risk[node("fresh")] < 0.8
    assert an.stats["pre_emptive"] >= 1 and engine.network_lead(node("fresh"))


def test_unverified_reports_are_capped_and_give_no_lead():
    events = [ev("user_report", [ACC("victim")], group=f"g{i}") for i in range(10)]
    events.append(ev("screening", [ACC("victim"), ACC("other")], tier=1))
    store, engine = build(*events)
    assert engine.analysis.risk[node("victim")] <= REPORT_CAP
    assert not engine.network_lead(node("other"))


def test_red_verdicts_alone_give_no_lead():
    # anyone can obtain a red verdict by declaring a false claim: it must not spread a warning
    _, engine = build(
        ev("transfer_check", [ACC("innocent"), DOM("x.demo")], verdict="red", claimed_org="EVN-demo"),
        ev("screening", [DOM("x.demo"), ACC("next")], tier=3),
    )
    assert not engine.network_lead(node("next")) and not engine.network_lead(node("innocent"))


def test_a_verdict_caused_by_the_graph_is_not_new_evidence():
    store, engine = build(
        ev("transfer_check", [ACC("a")], verdict="amber", reason_codes=["network_association"]),
    )
    assert engine.analysis.risk[node("a")] == 0.0


def test_two_telegram_channels_are_not_one_hub():
    store, _ = build(
        ev("screening", [URL("t.me/a_channel"), ACC("a")], tier=1),
        ev("screening", [URL("t.me/b_channel"), ACC("b")], tier=1),
    )
    import networkx as nx

    assert not nx.has_path(store.g, node("a"), node("b"))


def test_bare_platform_domain_is_dropped():
    assert [i.key for i in ev("screening", [DOM("t.me"), DOM("a.demo")]).indicators] == ["a.demo"]
    with pytest.raises(ValidationError):
        ev("screening", [DOM("t.me")])


def test_url_normalisation_drops_query_and_scheme():
    assert URL("hxxps://www.T[.]me/Kenh_A?start=1").key == "t.me/kenh_a"


def test_official_channel_is_never_a_conduit():
    c = app_client()
    atlas = c.app.state.atlas
    official = next(
        n for n, o in atlas.registry.entries.items() if o.indicator.type == "domain" and o.org == "EVN-demo"
    )
    node_view = c.get(f"/api/node/{official}").json()
    # scammers pasted it: still official, zero risk, and marked as abused
    assert node_view["status"] == "official" and node_view["risk"] == 0 and node_view["abused"]
    assert official not in atlas.engine.analysis.ring_of


def test_rings_detected_and_ids_stable():
    store = GraphStore()
    for ring in ("a", "b"):
        for i in range(6):
            store.ingest(ev("screening", [DOM(f"{ring}.demo"), ACC(f"{ring}{i}")], tier=2))
    engine = Engine(store)
    an1 = engine.recompute()
    assert len(an1.rings) == 2
    store.ingest(ev("screening", [DOM("a.demo"), ACC("a_new")], tier=1))
    an2 = engine.recompute()
    assert an2.ring_of["domain:a.demo"] == an1.ring_of["domain:a.demo"]
    assert an2.ring_of[node("a_new")] == an1.ring_of["domain:a.demo"]


def test_mules_match_the_generator_ground_truth():
    from fraudwave_atlas.evaluate import one_seed

    runs = [one_seed(s) for s in range(1, 6)]
    assert min(r["mule_precision"] for r in runs) == 1.0
    assert sum(r["mule_recall"] for r in runs) / len(runs) >= 0.8


def test_default_path_never_steps_through_an_organisation_or_group():
    store, engine = build(
        ev("screening", [ACC("a")], claimed_org="EVN-demo", group="g1", tier=1),
        ev("screening", [ACC("b")], claimed_org="EVN-demo", group="g1", tier=1),
    )
    from fraudwave_atlas import views

    assert views.shortest_path(engine, node("a"), node("b"))["path"] == []
    assert views.shortest_path(engine, node("a"), node("b"), via_context=True)["path"]


# -- waves -------------------------------------------------------------------------------------
def test_wave_detects_share_shift_on_event_time():
    w = WaveDetector()
    old = 1_000_000.0
    for i in range(400):  # long-run share: 7 orgs evenly, spread out in time
        w.observe(f"org{i % 7}", old + i * 100, None, [])
    now = old + 50_000  # far from the wall clock: only event time matters
    for i in range(21):
        assert w.observe(f"org{i % 7}", now, "g", ["x"]) is None
    hit = None
    for i in range(12):
        hit = w.observe("org3", now + 1, f"g{i}", [f"d{i}"]) or hit
    assert hit and hit["org"] == "org3" and hit["kind"] == "wave" and hit["ratio"] >= 3
    assert w.snapshot(now + 600) == []


def test_an_org_with_no_history_is_a_new_campaign_not_a_wave():
    w = WaveDetector()
    hit = None
    for i in range(10):
        hit = w.observe("Thuế-demo", 5000.0 + i, "g", ["x"]) or hit
    assert hit["kind"] == "new" and hit["ratio"] is None


# -- ingest, log, join, watch ------------------------------------------------------------------
def payload(e: AtlasEvent, **extra) -> dict:
    return {**e.model_dump(mode="json"), **extra}


def test_event_log_survives_a_restart_without_the_join_key(tmp_path):
    from fraudwave_atlas.app import Config

    def make():
        return TestClient(create_app(config=Config(data_dir=tmp_path, sim=False, history=False)), base_url=LOCAL)

    c = make()
    alert = ev("screening", [DOM("join.demo")], tier=2, claimed_org="evn_demo", event_id="ext-1")
    check = ev("transfer_check", [ACC("payee")], verdict="grey", event_id="ext-2")
    assert c.post("/api/ingest", json=payload(alert, join_key="scr_secret1")).json()["accepted"]
    assert c.post("/api/ingest", json=payload(check, join_key="scr_secret1")).json()["accepted"]
    assert c.post("/api/ingest", json=payload(check)).json()["accepted"] is False

    text = (tmp_path / "events.jsonl").read_text(encoding="utf-8")
    assert len(text.splitlines()) == 2 and "scr_secret1" not in text

    store = make().app.state.atlas.store
    assert store.g.has_edge(node("payee"), "domain:join.demo")  # the alert -> transfer chain
    assert store.g.has_edge(node("payee"), "org:EVN-demo")  # one label per organisation


def test_reserved_ids_are_refused():
    r = app_client(history=False).post("/api/ingest", json=payload(ev("screening", [DOM("a.demo")], event_id="sim_1")))
    assert r.status_code == 422


def test_writes_need_the_key_or_a_direct_local_client():
    from fraudwave_atlas.app import Config

    body = payload(ev("screening", [DOM("a.demo")], event_id="auth-1"))
    local = app_client(history=False)
    assert local.post("/api/ingest", json=body, headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 401
    keyed = TestClient(create_app(config=Config(sim=False, history=False, api_key="k-atlas-test")), base_url=LOCAL)
    assert keyed.post("/api/ingest", json=body).status_code == 401
    assert keyed.get(f"/api/watch/{rk('a')}").status_code == 401
    assert keyed.post("/api/ingest", json=body, headers={"X-API-Key": "k-atlas-test"}).status_code == 200
    # the console's own buttons work locally, but that shortcut never covers ingest
    page = {"Sec-Fetch-Site": "same-origin"}
    assert keyed.post("/api/sim", json={"action": "stop"}, headers=page).status_code == 200
    assert keyed.post("/api/ingest", json=body, headers=page).status_code == 401
    # behind a proxy the Host is the public name, whatever the socket says
    public = TestClient(create_app(config=Config(sim=False, history=False)), base_url="http://atlas.example.org")
    assert public.post("/api/ingest", json=body).status_code == 401
    # a cross-site "simple request" cannot set the JSON content type
    plain = {"Content-Type": "text/plain"}
    assert local.post("/api/ingest", content=json.dumps(body), headers=plain).status_code in (415, 422)


def test_live_watch_never_rests_on_synthetic_data():
    c = app_client(history=False)
    for e in (
        ev("mod_confirm", [ACC("seed"), DOM("s.demo")], event_id="w1"),
        ev("screening", [DOM("s.demo"), ACC("near")], event_id="w2", tier=1),
    ):
        c.post("/api/ingest", json=payload(e))
    assert c.get(f"/api/watch/{rk('near')}?mode=demo").json()["lead"] is True
    assert c.get(f"/api/watch/{rk('near')}?mode=live").json()["lead"] is False
    real = (
        ev("public_warning", [ACC("real")], authority="CA A", source_url="https://example.org/a", event_id="w3",
           is_synthetic=False),
    )  # fmt: skip
    for e in real:
        c.post("/api/ingest", json=payload(e))
    answer = c.get(f"/api/watch/{rk('real')}?mode=live").json()
    assert answer["lead"] is True and answer["max_effect"] == "amber"


# -- real data ---------------------------------------------------------------------------------
def test_public_warnings_load_hashed_and_only_with_a_key(tmp_path):
    from fraudwave_atlas.realdata import load_public_warnings

    path = tmp_path / "w.json"
    path.write_text(
        '[{"group":"g1","import_target":"evidence","account_valid":true,"published_on":"2026-10-01",'
        '"bank_bin":"970436","bank_label":"VCB","account_number":"9991000000123","authority":"CA A",'
        '"source_urls":["https://example.org/n"],"scam_category_candidate":"investment_fraud"}]',
        encoding="utf-8",
    )
    assert load_public_warnings(None, path) == []
    (notice,) = load_public_warnings(b"k" * 40, path)
    assert notice.is_synthetic is False and "9991000000123" not in notice.model_dump_json()


# -- api and case lab --------------------------------------------------------------------------
def test_api_end_to_end():
    c = app_client()
    g = c.get("/api/graph").json()
    assert g["stats"]["rings"] >= 5 and g["stats"]["pre_emptive"] > 0 and g["stats"]["median_lead_hours"]
    acc = next(n for n in g["nodes"] if n["type"] == "account" and n["tier"] == "critical")
    assert c.get(f"/api/node/{acc['id']}").json()["why"]
    dossier = c.get(f"/api/dossier/{acc['id']}").json()
    assert "không phải kết luận pháp lý" in dossier["disclaimer"] and dossier["synthetic"] is True
    stix = c.get(f"/api/stix/{acc['ring']}")
    again = c.get(f"/api/stix/{acc['ring']}")
    assert stix.json()["type"] == "bundle"
    assert stix.headers["x-bundle-sha256"] == again.headers["x-bundle-sha256"]
    assert c.post("/api/search", json={"q": "evn"}).json()
    new = ev("screening", [DOM("new.demo")], tier=1, event_id="e2e-1", ts=datetime.now(UTC).isoformat())
    assert c.post("/api/ingest", json=payload(new)).json()["accepted"] is True
    assert all(n["label"].startswith("*") for n in c.get("/api/graph").json()["nodes"] if n["type"] == "account")


def test_case_lab_walkthrough_leaves_the_shared_graph_untouched():
    c = app_client()
    atlas = c.app.state.atlas
    before = (atlas.store.g.number_of_nodes(), atlas.store.g.number_of_edges(), len(atlas.store.events))
    expect = {"evn": True, "telegram": True, "charity": False, "official": False, "fresh": False}
    for s in c.get("/api/lab/samples").json():
        a = c.post("/api/lab/analyze", json={"text": s["text"]})
        case = a.json()["case_id"]
        k = c.post("/api/lab/check", json={"text": s["text"], "case_id": case}).json()
        h = c.post("/api/lab/handoff", json={"case_id": case})
        assert k["graph"]["lead"] is expect[s["id"]], s["id"]
        # not connected to SafeTransfer: no verdict is invented
        assert k["available"] is False and "without" not in k and "with" not in k
        for response in (a, h):
            assert "999000770" not in response.text and "1900000001" not in response.text
    after = (atlas.store.g.number_of_nodes(), atlas.store.g.number_of_edges(), len(atlas.store.events))
    assert before == after


def test_case_lab_ignores_accounts_outside_the_demo_range():
    text = "chuyển vào MB 0123456789 nhé, xem evn-hoantien.demo"
    r = app_client().post("/api/lab/analyze", json={"text": text})
    assert r.json()["skipped"] == ["MB ******6789"] and "0123456789" not in r.text


def test_case_lab_check_calls_safetransfer_twice(monkeypatch):
    from fraudwave_atlas import app as app_module
    from fraudwave_atlas.app import Config
    from fraudwave_atlas.clients import Service

    calls = []

    def fake(st, bank, number, claim, case_id, network):
        calls.append((bank, claim, network))
        verdict = "amber" if network else "grey"
        return {"verdict": verdict, "reason_codes": ["network_association"] if network else ["no_data"]}

    monkeypatch.setattr(app_module, "transfer_check", fake)
    c = TestClient(create_app(config=Config(sim=False, safetransfer=Service("http://127.0.0.1:1"))), base_url=LOCAL)
    text = c.get("/api/lab/samples").json()[0]["text"]
    case = c.post("/api/lab/analyze", json={"text": text}).json()["case_id"]
    out = c.post("/api/lab/check", json={"text": text, "case_id": case}).json()
    assert [out["without"]["verdict"], out["with"]["verdict"]] == ["grey", "amber"]
    assert calls == [("MB", None, False), ("MB", None, True)] and out["unwired"] is False


def test_lookup_never_says_safe():
    c = app_client()
    for q, status in [
        ("MB 9990007701001", "linked"),
        ("evn-chinhthuc.demo", "official"),
        ("MB 9990001112223", "unknown"),
        ("không đọc được", "unreadable"),
    ]:
        r = c.post("/api/lookup", json={"q": q}).json()
        assert r["status"] == status, q
        assert "an toàn" not in r["message"].replace("không có nghĩa là an toàn", "")
