import time
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from fraudwave_atlas.analytics import ASSOCIATION_CAP, REPORT_CAP, Engine, WaveDetector
from fraudwave_atlas.app import create_app
from fraudwave_atlas.contracts import AtlasEvent, Indicator
from fraudwave_atlas.graph import GraphStore

ACC = lambda k, last="1234": Indicator(type="account", key=f"rk_{k}", display=f"******{last}")  # noqa: E731
DOM = lambda d: Indicator(type="domain", key=d, display=d)  # noqa: E731
_n = 0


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
    return AtlasEvent(event_id=f"t{_n}", kind=kind, source=src, indicators=inds, **kw)


def build(*events):
    store = GraphStore()
    for e in events:
        store.ingest(e)
    engine = Engine(store)
    return store, engine.recompute()


# -- privacy contract --------------------------------------------------------------------------
def test_raw_account_number_is_rejected():
    with pytest.raises(ValidationError):
        Indicator(type="account", key="rk_x", display="0123456789")
    with pytest.raises(ValidationError):
        Indicator(type="account", key="0123456789", display="******6789")
    with pytest.raises(ValidationError):
        Indicator(type="phone", key="0912345678", display="0912345678")


def test_public_warning_needs_authority_and_source():
    with pytest.raises(ValidationError):
        ev("public_warning", [ACC("a")], authority="CA tỉnh A")


def test_validation_error_does_not_echo_raw_input():
    client = TestClient(create_app(history=False, sim=False))
    raw = "0123456789"
    r = client.post(
        "/api/ingest",
        json={
            "event_id": "x",
            "kind": "user_report",
            "source": "discord_mod",
            "indicators": [{"type": "account", "key": "rk_a", "display": raw}],
        },
    )
    assert r.status_code == 422
    assert raw not in r.text


# -- graph semantics ---------------------------------------------------------------------------
def test_replay_is_idempotent():
    store = GraphStore()
    e = ev("screening", [DOM("a.demo")], tier=1)
    assert store.ingest(e) is not None
    assert store.ingest(e) is None
    assert store.g.nodes["domain:a.demo"]["hits"] == 1


def test_verified_seed_propagates_with_decay_and_cap():
    store, an = build(
        ev("mod_confirm", [ACC("seed")]),
        ev("screening", [ACC("seed"), DOM("evil.demo")], tier=1),
        ev("screening", [DOM("evil.demo"), ACC("fresh", "9999")], tier=1),
    )
    assert an.risk["account:rk_seed"] == 1.0
    assert an.risk["domain:evil.demo"] == pytest.approx(ASSOCIATION_CAP)
    # never-reported account two hops away: flagged early, but association alone stays < CRITICAL
    assert 0.3 <= an.risk["account:rk_fresh"] < 0.8
    assert an.stats["pre_emptive"] >= 1


def test_official_account_never_inherits_risk_through_the_org():
    store, an = build(
        ev("official_account", [ACC("official", "1111")], claimed_org="EVN-demo"),
        ev("mod_confirm", [ACC("scam")], claimed_org="EVN-demo"),
        ev("transfer_check", [ACC("scam")], claimed_org="EVN-demo", verdict="red"),
    )
    assert store.status("account:rk_official") == "official"
    assert an.risk["account:rk_official"] == 0.0
    assert an.risk["account:rk_scam"] == 1.0


def test_unverified_reports_are_capped():
    store, an = build(*[ev("user_report", [ACC("victim")], group=f"g{i}") for i in range(10)])
    assert an.risk["account:rk_victim"] <= REPORT_CAP


def test_rings_detected_and_ids_stable():
    events = []
    for ring in ("a", "b"):
        for i in range(6):
            events.append(ev("screening", [DOM(f"{ring}.demo"), ACC(f"{ring}{i}")], tier=2))
    store = GraphStore()
    for e in events:
        store.ingest(e)
    engine = Engine(store)
    an1 = engine.recompute()
    assert len(an1.rings) == 2
    store.ingest(ev("screening", [DOM("a.demo"), ACC("a_new")], tier=1))
    an2 = engine.recompute()
    assert an2.ring_of["domain:a.demo"] == an1.ring_of["domain:a.demo"]
    assert an2.ring_of["account:rk_a_new"] == an1.ring_of["domain:a.demo"]


# -- waves -------------------------------------------------------------------------------------
def test_wave_detects_share_shift_not_steady_traffic():
    w = WaveDetector()
    old = time.time() - 3600
    for i in range(400):  # long-run share: 7 orgs evenly
        w.observe(f"org{i % 7}", old, None, [])
    now = time.time()
    for i in range(21):  # steady live traffic: no wave
        assert w.observe(f"org{i % 7}", now, "g", ["x"]) is None
    hit = None
    for i in range(12):  # burst on one org
        hit = w.observe("org3", now, f"g{i}", [f"d{i}"]) or hit
    assert hit and hit["org"] == "org3" and hit["ratio"] >= 3


# -- api ---------------------------------------------------------------------------------------
def test_api_end_to_end():
    client = TestClient(create_app(history=True, sim=False))
    g = client.get("/api/graph").json()
    assert g["stats"]["rings"] >= 5 and g["nodes"] and g["links"]
    acc = next(n for n in g["nodes"] if n["type"] == "account" and n["tier"] == "critical")
    d = client.get(f"/api/node/{acc['id']}").json()
    assert d["why"] and d["timeline"]
    dossier = client.get(f"/api/dossier/{acc['id']}").json()
    assert "không phải kết luận pháp lý" in dossier["disclaimer"]
    other = next(n for n in g["nodes"] if n["type"] == "org")
    assert client.get("/api/path", params={"src": acc["id"], "dst": other["id"]}).json()["path"]
    new = ev("screening", [DOM("new.demo")], tier=1, ts=datetime.now(UTC).isoformat())
    r = client.post("/api/ingest", json=new.model_dump(mode="json"))
    assert r.json()["accepted"] is True
    # every account label in the whole graph is masked
    assert all(n["label"].startswith("*") for n in client.get("/api/graph").json()["nodes"] if n["type"] == "account")
