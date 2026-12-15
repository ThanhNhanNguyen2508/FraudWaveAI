"""Read-only views of a graph and its analysis, shared by the live graph and Case Lab sandboxes."""

from datetime import UTC, datetime

import networkx as nx

from fraudwave_atlas.analytics import SCAM_TYPE_VI, Engine, risk_tier
from fraudwave_atlas.graph import INDICATOR_TYPES, GraphStore

DISCLAIMER = (
    "Tài liệu hỗ trợ điều tra, không phải kết luận pháp lý. Điểm liên đới là manh mối, "
    "chỉ bằng chứng đã xác minh mới được coi là bằng chứng. Dữ liệu Zero-PII: STK chỉ ở "
    "dạng che + recipient_key (HMAC); tra cứu STK đầy đủ cần quy trình của cơ quan chức năng."
)


def node_json(engine: Engine, nid: str) -> dict:
    store: GraphStore = engine.store
    a = store.g.nodes[nid]
    an = engine.analysis
    r = an.risk.get(nid, 0.0)
    indicator = a["type"] in INDICATOR_TYPES
    status = store.status(nid)
    return {
        "id": nid,
        "type": a["type"],
        "label": a["label"],
        "bank": a["bank"],
        "status": status,
        "risk": round(r, 3),
        "tier": risk_tier(r) if indicator else None,
        # risk that comes only from what it is connected to: "needs checking", never red
        "assoc": bool(indicator and r > 0 and not an.base.get(nid, 0)),
        "lead": engine.network_lead(nid),
        "ring": an.ring_of.get(nid),
        "bridge": nid in an.bridges,
        "hits": a["hits"],
        "first_seen": a["first_seen"],
        "last_seen": a["last_seen"],
        "official_of": a["official_of"],
        "abused": indicator and store.is_abused_official(nid),
        "synthetic": a["synthetic"],
        "degree": store.g.degree(nid),
        "dna": an.dna.get(nid),
    }


def link_json(engine: Engine, u: str, v: str) -> dict:
    e = engine.store.g.edges[u, v]
    return {
        "source": u,
        "target": v,
        "rel": e["rel"],
        "weight": e["weight"],
        "first_seen": e["first_seen"],
        "last_seen": e["last_seen"],
    }


def reasons(engine: Engine, nid: str) -> list[str]:
    """Plain-language answers to "why is this flagged?"."""
    store, an = engine.store, engine.analysis
    a = store.g.nodes[nid]
    why: list[str] = []
    status = store.status(nid)
    if status == "official":
        why.append(f"Kênh chính thức của {a['official_of']}: không nhận và không truyền rủi ro")
        if store.is_abused_official(nid):
            why.append("Chính chủ, đang bị lợi dụng: kẻ gian chèn kênh này vào tin nhắn để tạo lòng tin")
        return why
    if status == "conflict":
        why.append("XUNG ĐỘT: vừa là kênh chính thức vừa có bằng chứng lừa đảo → cần người duyệt")
    if a["kinds"]["public_warning"]:
        why.append("Có trong cảnh báo công khai của cơ quan chức năng (đã xác minh)")
    if a["kinds"]["mod_confirm"]:
        why.append("Moderator đã /confirm (bằng chứng đã xác minh)")
    if a["verdicts"]["red"]:
        why.append(f"SafeTransfer trả ĐỎ {a['verdicts']['red']} lần (claim–payee mismatch)")
    if a["max_tier"] >= 2:
        why.append(f"Guardians cảnh báo cấp {a['max_tier']}")
    if a["kinds"]["user_report"]:
        why.append(f"{a['kinds']['user_report']} báo cáo chưa xác minh (trần 30%, chống đầu độc)")
    path = engine.explain(nid)
    if len(path) > 1 and an.risk.get(nid, 0) > an.base.get(nid, 0):
        why.append(f"Liên đới hạ tầng: cách nguồn bằng chứng {len(path) - 1} bước (×0.7/bước, trần 70%)")
    if engine.network_lead(nid) and not an.base.get(nid, 0) >= 1:
        why.append("Gần bằng chứng đã xác minh: SafeTransfer được phép nâng lên VÀNG (không bao giờ ĐỎ)")
    if nid in an.dna:
        hit = an.dna[nid]
        why.append(
            f"Khớp {round(hit['similarity'] * 100)}% kịch bản với đường dây {hit['ring']}: chỉ là manh mối, "
            "vì kịch bản có thể bị sao chép (không đổi verdict)"
        )
    if nid in an.bridges:
        why.append(f"Cầu nối: được dùng dưới nhiều danh nghĩa giả ({', '.join(sorted(a['claims']))})")
    return why


def node_detail(engine: Engine, nid: str) -> dict:
    store = engine.store
    g = store.g
    if nid not in g:
        raise KeyError(nid)
    a = g.nodes[nid]
    an = engine.analysis
    neighbours = sorted(
        ({**node_json(engine, m), "rel": g.edges[nid, m]["rel"], "w": g.edges[nid, m]["weight"]} for m in g[nid]),
        key=lambda x: (-x["risk"], -x["w"], x["id"]),
    )
    return {
        **node_json(engine, nid),
        "base_risk": round(an.base.get(nid, 0), 3),
        "centrality": round(an.centrality.get(nid, 0), 4),
        "bridge_score": an.bridges.get(nid),
        "scam_types": {SCAM_TYPE_VI.get(k, k): v for k, v in a["scam_types"].most_common()},
        "verdicts": dict(a["verdicts"]),
        "kinds": dict(a["kinds"]),
        "max_tier": a["max_tier"],
        "groups": sorted(a["groups"]),
        "authorities": sorted(x for x in a["authorities"] if x),
        "source_urls": sorted(x for x in a["source_urls"] if x),
        "timeline": list(a["timeline"]),
        "explain_path": [node_json(engine, p) for p in engine.explain(nid)],
        "why": reasons(engine, nid),
        "neighbours": neighbours[:40],
    }


def ring_members(engine: Engine, ring_id: str) -> list[dict]:
    members = [node_json(engine, n) for n, rid in engine.analysis.ring_of.items() if rid == ring_id]
    return sorted((m for m in members if m["type"] in INDICATOR_TYPES), key=lambda x: (-x["risk"], x["id"]))


def find_ring(engine: Engine, ring_id: str | None) -> dict | None:
    return next((r for r in engine.analysis.rings if r["id"] == ring_id), None)


def dossier(engine: Engine, nid: str) -> dict:
    d = node_detail(engine, nid)
    ring = find_ring(engine, d["ring"])
    members = ring_members(engine, ring["id"]) if ring else []
    flags = [d["synthetic"], *(m["synthetic"] for m in members)]
    return {
        "title": f"Hồ sơ truy vết · {d['label']}",
        "generated_at": datetime.now(UTC).isoformat(),
        "subject": {k: d[k] for k in ("id", "type", "label", "bank", "status", "risk", "tier", "assoc")},
        "why": d["why"],
        "explain_path": [p["label"] for p in d["explain_path"]],
        "ring": ring,
        "ring_members": members,
        "timeline": d["timeline"],
        "provenance": {"authorities": d["authorities"], "source_urls": d["source_urls"]},
        "groups_affected": d["groups"],
        "disclaimer": DISCLAIMER,
        # read from the events behind the graph, never assumed
        "synthetic": all(flags),
        "data_origin": "synthetic" if all(flags) else "mixed" if any(flags) else "public_warning",
    }


def shortest_path(engine: Engine, src: str, dst: str, via_context: bool = False) -> dict:
    """Shortest link between two entities through shared infrastructure.

    By default organisations, groups and official channels are not stepping stones: two gangs
    impersonating the same organisation are not thereby connected.
    """
    store = engine.store
    g = store.g
    if src not in g or dst not in g:
        raise KeyError("node")
    view = g
    if not via_context:
        keep = [
            n
            for n, a in g.nodes(data=True)
            if n in (src, dst)
            or a["type"] == "case"
            or (a["type"] in INDICATOR_TYPES and store.status(n) != "official")
        ]
        view = g.subgraph(keep)
    try:
        path = nx.shortest_path(view, src, dst)
    except nx.NetworkXNoPath:
        return {"path": [], "links": []}
    return {
        "path": [node_json(engine, n) for n in path],
        "links": [
            {"source": u, "target": v, "rel": g.edges[u, v]["rel"]} for u, v in zip(path, path[1:], strict=False)
        ],
    }
