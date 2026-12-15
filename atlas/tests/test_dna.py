import json

from fastapi.testclient import TestClient

from fraudwave_atlas import dna, keys
from fraudwave_atlas.app import create_app
from fraudwave_atlas.contracts import AtlasEvent, Indicator
from fraudwave_atlas.dna_eval import rotation_scores
from fraudwave_atlas.graph import GraphStore
from fraudwave_atlas.registry import Registry
from fraudwave_atlas.world import World

KEY = b"unit-test-only-hmac-key-0123456789abcdef"
SCRIPT = (
    "Em là nhân viên điện lực, anh chị được hoàn 1.200.000đ tiền điện, truy cập abc.demo rồi chuyển phí "
    "xác minh vào MB 9990007701001 giúp em gấp trong hôm nay ạ"
)


def domain(name):
    return Indicator(type="domain", key=name, display=name)


def screening(n, inds, sig):
    return AtlasEvent(event_id=f"dna-{n}", kind="screening", source="guardians", indicators=inds, script_sig=sig)


def test_rotating_parts_and_diacritics_do_not_change_the_fingerprint():
    other = SCRIPT.replace("abc.demo", "xyz-moi.top").replace("MB 9990007701001", "VCB 1234567890123")
    folded = dna.scam_dna.fold(other)
    assert dna.similarity(dna.decode(dna.signature(SCRIPT, KEY)), dna.decode(dna.signature(folded, KEY))) == 1.0
    assert dna.signature(SCRIPT, KEY) != dna.signature(SCRIPT, b"a-different-key" * 3)
    assert dna.signature("chào cả nhà nhé", KEY) is None
    normalized = dna.normalize(SCRIPT)[0]
    assert "<acct>" in normalized and "<money>" in normalized and "9990007701001" not in normalized


def test_an_official_notice_copied_by_a_scammer_links_nobody():
    registry = Registry()
    registry.add("EVN-demo", domain("evn-chinhthuc.demo"))
    store = GraphStore(registry)
    sig = dna.signature(SCRIPT, KEY)
    store.ingest(screening(1, [domain("evn-chinhthuc.demo")], sig))
    store.ingest(screening(2, [domain("copy-a.demo")], sig))
    store.ingest(screening(3, [domain("copy-b.demo")], sig))
    assert not any(a["type"] == "script" for _, a in store.g.nodes(data=True))


def test_merging_clusters_keeps_one_node_and_reports_the_removed_one():
    words = [x + y + "a" for x in "bcdfghk" for y in "aeiouy"]
    a, c = " ".join(words[:24]), " ".join(words[12:36])
    b = " ".join(words[6:30])  # overlaps both
    store = GraphStore()
    store.scripts.tau = 0.4
    store.ingest(screening(1, [domain("a.demo")], dna.signature(a, KEY)))
    store.ingest(screening(2, [domain("c.demo")], dna.signature(c, KEY)))
    delta = store.ingest(screening(3, [domain("b.demo")], dna.signature(b, KEY)))
    scripts = [n for n, d in store.g.nodes(data=True) if d["type"] == "script"]
    assert len(scripts) == 1 and len(delta.removed) == 1 and len(store.g[scripts[0]]) == 3


def test_dna_reconnects_rotated_accounts_without_creating_risk():
    world = World(7, key=keys.DEMO_KEY)
    events = world.history()
    scores = rotation_scores(world, events, dna.TAU)
    assert scores["recall_without_dna"] < 0.2 and scores["recall_with_dna"] >= 0.6
    assert scores["false_link_rate"] <= 0.25


def test_case_lab_fresh_account_matches_the_script_but_stays_without_a_lead():
    c = TestClient(create_app(sim=False), base_url="http://localhost")
    sample = next(s for s in c.get("/api/lab/samples").json() if s["id"] == "fresh")
    a = c.post("/api/lab/analyze", json={"text": sample["text"]}).json()
    k = c.post("/api/lab/check", json={"text": sample["text"], "case_id": a["case_id"]}).json()
    assert a["dna"] and a["dna"]["ring"] == a["ring"]["id"] and a["dna"]["messages"] > 0
    assert k["graph"]["lead"] is False  # a script alone never reaches SafeTransfer
    nodes = c.get("/api/graph").json()["nodes"]
    candidate = next(n for n in nodes if n["label"].endswith("5005"))
    assert candidate["dna"] and candidate["risk"] == 0 and not candidate["lead"]


def test_the_event_log_keeps_a_fingerprint_never_the_text(tmp_path):
    from fraudwave_atlas.app import Config

    c = TestClient(create_app(config=Config(data_dir=tmp_path, sim=False, history=False)), base_url="http://localhost")
    ev = screening(9, [domain("x.demo")], dna.signature(SCRIPT, KEY))
    assert c.post("/api/ingest", json=ev.model_dump(mode="json")).json()["accepted"]
    line = (tmp_path / "events.jsonl").read_text(encoding="utf-8")
    assert json.loads(line)["script_sig"] and "nhân viên" not in line
