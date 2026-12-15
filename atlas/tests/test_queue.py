import hashlib

from fastapi.testclient import TestClient

from fraudwave_atlas.app import Config, create_app

LOCAL = "http://localhost"
DECIDE = "/api/queue/decide"


def rk(name):
    return "rk_" + hashlib.md5(name.encode()).hexdigest()


def account(name):
    return {"type": "account", "key": rk(name), "display": "******1234"}


def domain(name):
    return {"type": "domain", "key": name, "display": name}


def post(c, event_id, kind, indicators, **kw):
    source = {"mod_confirm": "discord_mod", "screening": "guardians"}[kind]
    body = {"event_id": event_id, "kind": kind, "source": source, "indicators": indicators, **kw}
    assert c.post("/api/ingest", json=body).status_code == 200


def client(**kw):
    c = TestClient(create_app(config=Config(sim=False, history=False, **kw)), base_url=LOCAL)
    post(c, "q1", "mod_confirm", [account("seed")])
    post(c, "q2", "screening", [account("seed"), domain("ring.demo")], tier=1)
    post(c, "q3", "screening", [domain("ring.demo"), account("shadow")], tier=1)
    post(c, "q4", "screening", [account("shadow"), domain("second.demo")], tier=1)
    return c


def lead(c, subject):
    return next(x for x in c.get("/api/queue").json()["leads"] if x["subject"] == subject)


def decide(c, lead_id, decision, **kw):
    return c.post(DECIDE, json={"lead_id": lead_id, "decision": decision, "analyst": "an01", **kw})


def test_rejecting_a_lead_blocks_it_and_lowers_what_depended_on_it():
    c = client()
    item = lead(c, f"account:{rk('shadow')}")
    assert len(item["why"]) == 4
    r = decide(c, item["id"], "reject", reason="chủ tài khoản đã xác minh vô can").json()
    after = {x["id"]: x["after"] for x in r["changed"]}
    assert after[f"account:{rk('shadow')}"] == 0 and after["domain:second.demo"] == 0
    assert all(x["subject"] != f"account:{rk('shadow')}" for x in r["queue"]["leads"])
    assert r["queue"]["record"]["shadow_account"] == {"confirmed": 0, "decided": 1}


def test_confirming_in_demo_data_never_reaches_live_watch():
    c = client()
    item = lead(c, f"account:{rk('shadow')}")
    assert decide(c, item["id"], "confirm").status_code == 200
    assert c.get(f"/api/watch/{rk('shadow')}?mode=demo").json()["lead"] is True
    assert c.get(f"/api/watch/{rk('shadow')}?mode=live").json()["lead"] is False
    (entry,) = c.get("/api/audit").json()
    assert entry["analyst"] == "an01" and entry["decision"] == "confirm" and entry["synthetic"] is True


def test_decisions_are_logged_validated_and_cannot_be_ingested(tmp_path):
    c = client(data_dir=tmp_path)
    item = lead(c, f"account:{rk('shadow')}")
    assert decide(c, item["id"], "needs_more").status_code == 200
    assert lead(c, f"account:{rk('shadow')}")["waiting"] is True
    assert "analyst_needs_more" in (tmp_path / "events.jsonl").read_text(encoding="utf-8")
    refused = decide(c, item["id"], "reject", reason="STK 9990001112223 sai")
    assert refused.status_code == 422 and "9990001112223" not in refused.text
    assert c.post(DECIDE, json={"lead_id": "x|y", "decision": "confirm", "analyst": "an01"}).status_code == 404
    forged = {"event_id": "f1", "kind": "analyst_confirm", "source": "analyst", "analyst": "an01",
              "lead_id": item["id"], "lead_type": "shadow_account", "indicators": [account("x")]}  # fmt: skip
    assert c.post("/api/ingest", json=forged).status_code == 422
