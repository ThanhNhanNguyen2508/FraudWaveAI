"""Scam DNA measurements: does the fingerprint reconnect rotated infrastructure, and at what cost?"""

import json
from collections import Counter
from pathlib import Path

from fraudwave_atlas import dna, keys
from fraudwave_atlas.analytics import ESTABLISHED_RING, Engine
from fraudwave_atlas.graph import GraphStore
from fraudwave_atlas.world import World

REAL_MESSAGES = Path(__file__).resolve().parents[3] / "data/Data_staging/scam_messages_real.jsonl"
SHARED_KIT = {"BHXH", "CHARITY"}
TAUS = (0.2, 0.3, 0.35, 0.45, 0.6)


def rotation_scores(world: World, events, tau: float) -> dict:
    """Of the fully rotated accounts, how many are tied back to their own gang (and how many wrongly)."""
    store = GraphStore(world.registry)
    store.scripts.tau = tau
    for ev in events:
        store.ingest(ev)
    engine = Engine(store)
    an = engine.recompute()
    gang = {
        r["id"]: Counter(c for n, x in an.ring_of.items() if x == r["id"] for c in world.truth.get(n, ())).most_common(
            1
        )
        for r in an.rings
        if r["size"] >= ESTABLISHED_RING or r["verified"]
    }
    total = len(world.rotations)
    right = wrong = infra_right = kit_right = kit_wrong = 0
    for account, code, _ in world.rotations:
        own_ring = gang.get(an.ring_of.get(account))
        infra_right += bool(own_ring) and own_ring[0][0] == code
        hit = an.dna.get(account)
        if not hit:
            continue
        ok = gang[hit["ring"]][0][0] == code
        right += ok
        wrong += not ok
        if code in SHARED_KIT:
            kit_right += ok
            kit_wrong += not ok
    return {
        "recall_without_dna": infra_right / total if total else None,
        "recall_with_dna": (infra_right + right) / total if total else None,
        "false_link_rate": wrong / (right + wrong) if right + wrong else None,
        "shared_kit_false_rate": kit_wrong / (kit_right + kit_wrong) if kit_right + kit_wrong else None,
    }


def _ari(pairs: list[tuple[str, str]]) -> float:
    """Adjusted Rand index of (predicted, true) labels."""
    choose2 = lambda n: n * (n - 1) / 2  # noqa: E731
    cells = sum(choose2(v) for v in Counter(pairs).values())
    pred = sum(choose2(v) for v in Counter(p for p, _ in pairs).values())
    true = sum(choose2(v) for v in Counter(t for _, t in pairs).values())
    expected = pred * true / choose2(len(pairs))
    best = (pred + true) / 2
    return 1.0 if best == expected else (cells - expected) / (best - expected)


def real_messages(path: Path = REAL_MESSAGES) -> dict | None:
    """Cluster quality on the team's masked real messages; None while the file does not exist."""
    if not path.exists():
        return None
    index, rows = dna.ScriptIndex(), []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        sig = dna.signature(row["text_masked"], keys.DEMO_KEY)
        if sig and row.get("template_label"):
            index.add(sig)
            rows.append((sig, row["template_label"]))
    if len(rows) < 2:
        return None
    pairs = [(index.add(sig)[0], label) for sig, label in rows]
    majority = sum(max(Counter(t for p, t in pairs if p == c).values()) for c in {p for p, _ in pairs})
    return {"n": len(pairs), "purity": round(majority / len(pairs), 3), "ari": round(_ari(pairs), 3)}
