"""Graph intelligence on top of the projection.

1. Base risk        : from evidence only (verified > red verdict > tier > amber > reports).
2. Evidence-Decay Propagation: risk flows to neighbours over the *infrastructure* subgraph
   (accounts, phones, domains, authority cases), x0.6 per hop, capped at 0.7. Association is a
   lead, never a verdict: an entity only reaches CRITICAL with its own verified evidence.
   Org and group nodes are NOT conduits: otherwise EVN's official account would turn red just
   because scammers impersonate EVN (the claim-payee mismatch idea, applied to the graph).
3. Scam rings       : Louvain communities on the infrastructure subgraph, ids kept stable across
   recomputes by Jaccard matching so a ring keeps its name and colour while it grows.
4. Bridges / mules  : entities whose neighbours span two or more rings (money-layering hubs),
   ranked by betweenness centrality.
5. Waves            : burst detection per impersonated org (last 60 s vs 15 min baseline).
"""

import heapq
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

import networkx as nx

from fraudwave_atlas.graph import INDICATOR_TYPES, WARNED_BY, GraphStore, ms

HOP_DECAY = 0.7
ASSOCIATION_CAP = 0.7
REPORT_CAP = 0.3  # anti-poisoning: unverified reports alone stay LOW/MEDIUM
RING_MIN_SIZE = 3
ACTIVE_WINDOW_MS = 10 * 60 * 1000

SCAM_TYPE_VI = {
    "impersonation_org": "Giả danh tổ chức",
    "impersonation_role": "Giả danh vai trò",
    "fake_fundraising": "Quyên góp giả",
    "investment": "Đầu tư lừa đảo",
    "job_task": "Việc nhẹ lương cao",
    "phishing_link": "Link giả mạo",
    "loan": "Vay tiền",
    "other": "Khác",
}


def risk_tier(r: float) -> str:
    if r >= 0.8:
        return "critical"
    if r >= 0.55:
        return "high"
    if r >= 0.3:
        return "medium"
    return "low"


def base_risk(store: GraphStore, nid: str) -> float:
    a = store.g.nodes[nid]
    st = store.status(nid)
    if st == "official":
        return 0.0
    if st in ("verified", "conflict"):
        return 1.0
    v, k = a["verdicts"], a["kinds"]
    if v["red"]:
        return 0.75
    if a["max_tier"] >= 3:
        return 0.7
    if a["max_tier"] == 2:
        return 0.55
    if v["amber"]:
        return 0.35
    if k["user_report"]:
        return min(0.12 * k["user_report"], REPORT_CAP)
    return 0.0


def infra_subgraph(store: GraphStore) -> nx.Graph:
    """Accounts, phones, domains and authority cases; officials excluded (never conduits)."""
    keep = [
        n
        for n, a in store.g.nodes(data=True)
        if (a["type"] in INDICATOR_TYPES and store.status(n) != "official") or a["type"] == "case"
    ]
    return store.g.subgraph(keep)


@dataclass
class Analysis:
    risk: dict[str, float] = field(default_factory=dict)
    base: dict[str, float] = field(default_factory=dict)
    via: dict[str, str | None] = field(default_factory=dict)  # predecessor toward the seed
    ring_of: dict[str, str] = field(default_factory=dict)
    rings: list[dict] = field(default_factory=list)
    bridges: dict[str, float] = field(default_factory=dict)
    centrality: dict[str, float] = field(default_factory=dict)
    stats: dict = field(default_factory=dict)


class Engine:
    def __init__(self, store: GraphStore) -> None:
        self.store = store
        self.analysis = Analysis()
        self._ring_members: dict[str, set[str]] = {}
        self._next_ring = 1

    def recompute(self) -> Analysis:
        store, g = self.store, self.store.g
        h = infra_subgraph(store)
        an = Analysis()

        # 1+2. base risk, then decay propagation (max-product shortest path from any seed).
        for n in g.nodes:
            an.base[n] = base_risk(store, n) if g.nodes[n]["type"] in INDICATOR_TYPES else 0.0
        best = dict(an.base)
        via: dict[str, str | None] = {n: None for n in g.nodes}
        heap = [(-r, n) for n, r in best.items() if r > 0 and n in h]
        heapq.heapify(heap)
        while heap:
            negr, u = heapq.heappop(heap)
            r = -negr
            if r < best[u] - 1e-9:
                continue
            for v in h.neighbors(u):
                cand = min(r * HOP_DECAY, ASSOCIATION_CAP)
                if g.nodes[v]["type"] == "case":
                    cand = r  # a case node just ties its accounts together; no decay through it
                if cand > best[v] + 1e-9:
                    best[v] = cand
                    via[v] = u
                    heapq.heappush(heap, (-cand, v))
        for n, a in g.nodes(data=True):
            if a["type"] == "case":
                best[n] = max((best[m] for m in h.neighbors(n)), default=0.0) if n in h else 0.0
        an.risk, an.via = best, via

        # 3. rings (Louvain on infrastructure, weighted by co-occurrence count).
        comms = []
        if h.number_of_edges():
            comms = [
                set(c) for c in nx.community.louvain_communities(h, weight="weight", seed=42) if len(c) >= RING_MIN_SIZE
            ]
        an.ring_of = self._stable_ring_ids(comms)

        # 4. centrality + bridges.
        if h.number_of_nodes() > 2:
            an.centrality = pagerank(h)
            btw = nx.betweenness_centrality(h, k=min(150, h.number_of_nodes()), seed=7)
            for n in h.nodes:
                rings_seen = {an.ring_of.get(m) for m in h.neighbors(n)} | {an.ring_of.get(n)}
                rings_seen.discard(None)
                if len(rings_seen) >= 2 and g.nodes[n]["type"] in INDICATOR_TYPES:
                    an.bridges[n] = round(btw.get(n, 0.0), 4)

        an.rings = self._ring_summaries(an)
        an.stats = self._stats(an)
        self.analysis = an
        return an

    def _stable_ring_ids(self, comms: list[set[str]]) -> dict[str, str]:
        prev = self._ring_members
        used: set[str] = set()
        out: dict[str, set[str]] = {}
        for c in sorted(comms, key=len, reverse=True):
            match, score = None, 0.3
            for rid, members in prev.items():
                if rid in used:
                    continue
                j = len(c & members) / len(c | members)
                if j > score:
                    match, score = rid, j
            if match is None:
                match = f"R-{self._next_ring:02d}"
                self._next_ring += 1
            used.add(match)
            out[match] = c
        self._ring_members = out
        return {n: rid for rid, members in out.items() for n in members}

    def _ring_summaries(self, an: Analysis) -> list[dict]:
        g = self.store.g
        now = int(time.time() * 1000)
        by_ring: dict[str, list[str]] = defaultdict(list)
        for n, rid in an.ring_of.items():
            by_ring[rid].append(n)
        rings = []
        for rid, members in by_ring.items():
            orgs, groups, scam, authorities = Counter(), set(), Counter(), set()
            types = Counter()
            first, last, hits, verified = None, 0, 0, 0
            for n in members:
                a = g.nodes[n]
                types[a["type"]] += 1
                scam.update(a["scam_types"])
                groups |= a["groups"]
                authorities |= {x for x in a["authorities"] if x}
                first = a["first_seen"] if first is None else min(first, a["first_seen"])
                last = max(last, a["last_seen"])
                hits += a["hits"]
                verified += self.store.status(n) == "verified"
                for m in g.neighbors(n):
                    if g.nodes[m]["type"] == "org":
                        orgs[g.nodes[m]["label"]] += g.edges[n, m]["weight"]
            top_scam = scam.most_common(1)[0][0] if scam else "other"
            top_org = orgs.most_common(1)[0][0] if orgs else None
            name = SCAM_TYPE_VI.get(top_scam, top_scam) + (f" · {top_org}" if top_org else "")
            risks = [an.risk[n] for n in members]
            rings.append(
                {
                    "id": rid,
                    "name": name,
                    "size": len(members),
                    "types": dict(types),
                    "scam_type": top_scam,
                    "orgs": [o for o, _ in orgs.most_common(3)],
                    "groups": len(groups),
                    "authorities": sorted(authorities)[:4],
                    "verified": verified,
                    "hits": hits,
                    "risk_max": round(max(risks), 3),
                    "risk_avg": round(sum(risks) / len(risks), 3),
                    "first_seen": first,
                    "last_seen": last,
                    "active": now - last < ACTIVE_WINDOW_MS,
                    "bridges": sum(1 for n in members if n in an.bridges),
                }
            )
        rings.sort(key=lambda r: (r["active"], r["risk_max"], r["size"]), reverse=True)
        return rings

    def _stats(self, an: Analysis) -> dict:
        g = self.store.g
        types = Counter(a["type"] for _, a in g.nodes(data=True))
        ind = [n for n, a in g.nodes(data=True) if a["type"] in INDICATOR_TYPES]
        tiers = Counter(risk_tier(an.risk[n]) for n in ind)
        statuses = Counter(self.store.status(n) for n in ind)
        # "caught before reported": MEDIUM+ only through association, no own evidence or report.
        pre = sum(1 for n in ind if an.risk[n] >= 0.3 and an.base[n] == 0 and not g.nodes[n]["kinds"]["user_report"])
        return {
            "nodes": g.number_of_nodes(),
            "links": g.number_of_edges(),
            "events": len(self.store.events),
            "entities": len(ind),
            "types": dict(types),
            "tiers": dict(tiers),
            "statuses": dict(statuses),
            "rings": len(an.rings),
            "active_rings": sum(r["active"] for r in an.rings),
            "bridges": len(an.bridges),
            "pre_emptive": pre,
            "cases": types.get("case", 0),
        }

    # -- explanations ----------------------------------------------------------------------
    def explain(self, nid: str) -> list[str]:
        """Path from the evidence seed to this node (seed first)."""
        path, cur, guard = [], nid, 0
        while cur is not None and guard < 50:
            path.append(cur)
            cur = self.analysis.via.get(cur)
            guard += 1
        return list(reversed(path))

    def case_members(self, nid: str) -> list[str]:
        g = self.store.g
        return [m for m in g.neighbors(nid) if g.edges[nid, m]["rel"] == WARNED_BY]


class WaveDetector:
    """Share-shift burst detection per impersonated org.

    An org is "in a wave" when its share of the last 60 s of live traffic is >= 3x its
    long-run share (everything older than the window) and it has at least 9 hits in that window. Comparing
    shares, not raw counts, keeps the detector quiet when overall traffic simply grows.
    """

    WINDOW_S, MIN_COUNT, RATIO = 60, 9, 3.0

    def __init__(self) -> None:
        self.total: Counter = Counter()
        self.n = 0
        self.live: deque = deque()
        self.active: dict[str, dict] = {}

    def observe(self, key: str | None, ts_s: float, group: str | None, indicators: list[str]):
        if not key:
            return None
        if ts_s < time.time() - self.WINDOW_S:
            self.total[key] += 1  # history replay only feeds the long-run share
            self.n += 1
            return None
        self.live.append((ts_s, key, group, tuple(indicators)))
        return self.evaluate(key)

    def evaluate(self, key: str):
        now = time.time()
        while self.live and self.live[0][0] < now - self.WINDOW_S:
            _, k, _, _ = self.live.popleft()  # leaves the window -> joins the baseline
            self.total[k] += 1
            self.n += 1
        recent = [x for x in self.live if x[1] == key]
        share_now = len(recent) / max(len(self.live), 1)
        share_hist = self.total[key] / max(self.n, 1)
        ratio = share_now / max(share_hist, 0.02)
        if len(recent) >= self.MIN_COUNT and ratio >= self.RATIO:
            w = self.active.get(key) or {"org": key, "started": ms_now(), "peak": 0}
            w.update(
                count=len(recent),
                ratio=round(ratio, 1),
                share_now=round(share_now, 3),
                share_hist=round(share_hist, 3),
                peak=max(w["peak"], len(recent)),
                groups=len({x[2] for x in recent if x[2]}),
                indicators=len({i for x in recent for i in x[3]}),
                updated=ms_now(),
            )
            self.active[key] = w
            return w
        if key in self.active and len(recent) < 4:
            self.active.pop(key)
        return None

    def snapshot(self) -> list[dict]:
        for k in list(self.active):
            self.evaluate(k)
        return sorted(self.active.values(), key=lambda w: w["ratio"], reverse=True)


def pagerank(h: nx.Graph, d: float = 0.85, iters: int = 30) -> dict[str, float]:
    """Weighted PageRank, pure Python (no numpy/scipy needed for a few hundred nodes)."""
    nodes = list(h.nodes)
    if not nodes:
        return {}
    n = len(nodes)
    pr = dict.fromkeys(nodes, 1 / n)
    wsum = {u: sum(e.get("weight", 1) for _, _, e in h.edges(u, data=True)) for u in nodes}
    for _ in range(iters):
        dangling = sum(pr[u] for u in nodes if wsum[u] == 0)
        nxt = dict.fromkeys(nodes, (1 - d) / n + d * dangling / n)
        for u in nodes:
            if wsum[u]:
                for _, v, e in h.edges(u, data=True):
                    nxt[v] += d * pr[u] * e.get("weight", 1) / wsum[u]
        pr = nxt
    return pr


def ms_now() -> int:
    return int(time.time() * 1000)


__all__ = ["Engine", "WaveDetector", "Analysis", "risk_tier", "SCAM_TYPE_VI", "ms"]
