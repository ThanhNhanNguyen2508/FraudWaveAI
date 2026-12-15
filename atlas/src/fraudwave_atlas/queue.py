"""The investigator queue: which lead to look at first, why, and what a decision changes.

priority = harm x spread x recency x confidence, every factor shown. Confidence is the lead
type's track record (a Beta estimate updated by confirmations and rejections) times the lead's own
score. Nothing is trained: it is counting, and the counts are rebuilt from the event log.
"""

import math
from collections import Counter

from fraudwave_atlas.analytics import Engine
from fraudwave_atlas.graph import INDICATOR_TYPES

LEAD_TYPES = {
    "shadow_account": "Tài khoản bóng",
    "dna_candidate": "Trùng kịch bản",
    "mule": "Hạ tầng dùng chung",
    "new_ring": "Đường dây mới",
    "wave": "Đợt sóng",
}
NODE_LEADS = ("shadow_account", "dna_candidate")  # a decision on these changes the node itself
HARM = {None: 1.5, "lt_1m": 1.0, "1m_10m": 2.0, "10m_50m": 4.0, "gt_50m": 8.0}
HALF_LIFE_H = 48
NEW_RING_H = 72
TARGET_PRECISION = 0.5  # a lead type below this needs a higher score to enter the queue
RAISED_MIN_SCORE = 0.6


def track_record(events) -> dict[str, tuple[int, int]]:
    """lead type -> (confirmed, decided), from the analyst events in the log."""
    hits: Counter = Counter()
    total: Counter = Counter()
    for ev in events:
        if ev.kind in ("analyst_confirm", "analyst_reject") and ev.lead_type:
            total[ev.lead_type] += 1
            hits[ev.lead_type] += ev.kind == "analyst_confirm"
    return {t: (hits[t], total[t]) for t in LEAD_TYPES}


def _precision(record: tuple[int, int]) -> float:
    return (record[0] + 1) / (record[1] + 2)  # Beta(1, 1) prior


def build(engine: Engine, waves: list[dict]) -> dict:
    store, an = engine.store, engine.analysis
    g = store.g
    record = track_record(store.events)
    latest: dict[str, str] = {}  # lead id -> last decision
    for ev in store.events:
        if ev.kind.startswith("analyst_"):
            latest[ev.lead_id] = ev.kind
    clock = max((a["last_seen"] for _, a in g.nodes(data=True)), default=0)
    leads: list[dict] = []

    def add(kind: str, subject: str, label: str, score: float, nodes: list[str], reason: str, ring=None) -> None:
        lead_id = f"{kind}|{subject}"
        if latest.get(lead_id) in ("analyst_confirm", "analyst_reject") or not nodes:
            return
        seen, decided = record[kind]
        if decided >= 5 and _precision((seen, decided)) < TARGET_PRECISION and score < RAISED_MIN_SCORE:
            return
        data = [g.nodes[n] for n in nodes]
        band = max((a["band"] for a in data if a["band"]), key=HARM.__getitem__, default=None)
        groups = len(set().union(*(a["groups"] for a in data)))
        hits = sum(a["hits"] for a in data)
        age_h = (clock - max(a["last_seen"] for a in data)) / 3_600_000
        factors = {
            "harm": HARM[band],
            "spread": round(1 + math.log2(1 + groups) + 0.5 * math.log2(1 + hits / len(data)), 2),
            "recency": round(0.5 ** (age_h / HALF_LIFE_H), 3),
            "confidence": round(_precision((seen, decided)) * score, 3),
        }
        priority = math.prod(factors.values())
        waiting = latest.get(lead_id) == "analyst_needs_more"
        leads.append(
            {
                "id": lead_id,
                "type": kind,
                "type_vi": LEAD_TYPES[kind],
                "subject": subject,
                "label": label,
                "ring": ring,
                "reason": reason,
                "priority": round(priority * (0.5 if waiting else 1), 3),
                "factors": factors,
                "why": [
                    f"Mức hại ×{factors['harm']}: {'dải tiền ' + band if band else 'chưa rõ số tiền'}",
                    f"Độ lan ×{factors['spread']}: {groups} nhóm, {hits} lượt",
                    f"Độ mới ×{factors['recency']}: {round(age_h)} giờ trước (giờ của dữ liệu)",
                    f"Độ tin ×{factors['confidence']}: loại này {seen}/{decided} đúng, điểm riêng {score:.2f}",
                ],
                "waiting": waiting,
                "synthetic": all(a["synthetic"] for a in data),
            }
        )

    for nid, a in g.nodes(data=True):
        if a["type"] not in INDICATOR_TYPES or store.status(nid) in ("official", "verified", "rejected"):
            continue
        if nid in an.dna:
            hit = an.dna[nid]
            text = f"Khớp {round(hit['similarity'] * 100)}% kịch bản của {hit['ring']}, không chung hạ tầng"
            add("dna_candidate", nid, a["label"], hit["similarity"], [nid], text, hit["ring"])
        elif a["type"] == "account" and engine.pre_emptive(an, nid):
            text = f"Chưa ai báo cáo, liên đới {round(an.risk[nid] * 100)}% qua hạ tầng"
            add("shadow_account", nid, a["label"], an.risk[nid], [nid], text, an.ring_of.get(nid))
    for nid in an.bridges:
        orgs = sorted(g.nodes[nid]["claims"])
        text = f"Dùng dưới {len(orgs)} danh nghĩa: {', '.join(orgs)}"
        add("mule", nid, g.nodes[nid]["label"], min(1.0, len(orgs) / 3), [nid], text, an.ring_of.get(nid))
    for ring in an.rings:
        if clock - ring["first_seen"] <= NEW_RING_H * 3_600_000:
            members = [n for n, r in an.ring_of.items() if r == ring["id"] and g.nodes[n]["type"] in INDICATOR_TYPES]
            add("new_ring", ring["id"], ring["name"], ring["risk_max"], members, "Mới xuất hiện", ring["id"])
    for wave in waves:
        oid = f"org:{wave['org']}"
        members = [n for n in g[oid] if g.nodes[n]["type"] in INDICATOR_TYPES] if oid in g else []
        score = min(1.0, (wave["ratio"] or 5) / 5)
        add("wave", wave["org"], wave["org"], score, members, f"{wave['count']} tin trong 60 giây")

    leads.sort(key=lambda x: (-x["priority"], x["id"]))
    return {
        "leads": leads[:40],
        "record": {t: {"confirmed": c, "decided": d} for t, (c, d) in record.items()},
        "target_precision": TARGET_PRECISION,
    }
