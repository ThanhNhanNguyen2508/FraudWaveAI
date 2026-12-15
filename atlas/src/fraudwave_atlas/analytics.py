"""Graph intelligence on top of the projection.

1. Base risk        : from evidence only (verified > red verdict > tier > amber > reports).
2. Evidence-Decay Propagation: risk flows to neighbours over the *infrastructure* subgraph
   (accounts, phones, domains, urls, authority cases), x0.7 per hop, capped at 0.7. Association
   is a lead, never a verdict: an entity only reaches CRITICAL with its own verified evidence.
   Org and group nodes are NOT conduits: otherwise EVN's official account would turn red just
   because scammers impersonate EVN (the claim-payee mismatch idea, applied to the graph).
3. Network lead     : the same propagation seeded by *verified* evidence only. It is the single
   thing SafeTransfer may act on (to AMBER at most), so unverified reports cannot poison it.
4. Scam rings       : Louvain communities on the infrastructure subgraph, ids kept stable across
   recomputes by Jaccard matching so a ring keeps its name and colour while it grows.
5. Mules / bridges  : an indicator used under two or more different impersonation stories.
   (Spanning two Louvain rings was tried first: Louvain splits large rings, and precision
   against the generator's ground truth was about 0.3.)
6. Waves            : burst detection per impersonated org, on event time.
"""

import heapq
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from statistics import median

import networkx as nx

from fraudwave_atlas.dna import decode, similarity
from fraudwave_atlas.graph import INDICATOR_TYPES, GraphStore

HOP_DECAY = 0.7
ASSOCIATION_CAP = 0.7
REPORT_CAP = 0.3  # anti-poisoning: unverified reports alone stay LOW/MEDIUM
LEAD_THRESHOLD = 0.45  # verified evidence at most two hops away (0.7, 0.49; three hops is 0.34)
SHOWN_THRESHOLD = 0.3
DNA_DOMINANCE = 0.6  # share of a script cluster's ring members that must be in one ring
ESTABLISHED_RING = 5  # a ring this large (or with verified evidence) is not a "new, isolated" group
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
    "online_prize_fraud": "Trúng thưởng giả",
    "online_shopping_fraud": "Mua hàng online",
    "purchase_deposit_fraud": "Đặt cọc mua hàng",
    "service_payment_fraud": "Thanh toán dịch vụ",
    "other": "Khác",
}


def risk_tier(r: float) -> str:
    if r >= 0.8:
        return "critical"
    if r >= 0.55:
        return "high"
    if r >= SHOWN_THRESHOLD:
        return "medium"
    return "low"


def base_risk(store: GraphStore, nid: str) -> float:
    a = store.g.nodes[nid]
    st = store.status(nid)
    if st in ("official", "rejected"):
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
    """Accounts, phones, links and authority cases; official channels excluded (never conduits)."""
    keep = [
        n
        for n, a in store.g.nodes(data=True)
        if (a["type"] in INDICATOR_TYPES and store.status(n) not in ("official", "rejected")) or a["type"] == "case"
    ]
    return store.g.subgraph(keep)


def propagate(store: GraphStore, h: nx.Graph, seeds: dict[str, float]) -> tuple[dict, dict]:
    """Max-product spread from the seeds over `h`; returns (score, predecessor toward the seed)."""
    best = dict(seeds)
    via: dict[str, str | None] = dict.fromkeys(seeds)
    heap = [(-r, n) for n, r in best.items() if r > 0 and n in h]
    heapq.heapify(heap)
    while heap:
        negr, u = heapq.heappop(heap)
        r = -negr
        if r < best[u] - 1e-9:
            continue
        for v in h.neighbors(u):
            cand = min(r * HOP_DECAY, ASSOCIATION_CAP)
            if store.g.nodes[v]["type"] == "case":
                cand = r  # a case node just ties its accounts together; no decay through it
            if cand > best[v] + 1e-9:
                best[v] = cand
                via[v] = u
                heapq.heappush(heap, (-cand, v))
    return best, via


@dataclass
class Analysis:
    risk: dict[str, float] = field(default_factory=dict)
    base: dict[str, float] = field(default_factory=dict)
    via: dict[str, str | None] = field(default_factory=dict)
    verified_risk: dict[str, float] = field(default_factory=dict)
    verified_via: dict[str, str | None] = field(default_factory=dict)
    ring_of: dict[str, str] = field(default_factory=dict)
    rings: list[dict] = field(default_factory=list)
    bridges: dict[str, float] = field(default_factory=dict)
    centrality: dict[str, float] = field(default_factory=dict)
    dna: dict[str, dict] = field(default_factory=dict)  # node -> {"ring", "similarity", "script"}
    stats: dict = field(default_factory=dict)


class Engine:
    def __init__(self, store: GraphStore) -> None:
        self.store = store
        self.analysis = Analysis()
        self._ring_members: dict[str, set[str]] = {}
        self._next_ring = 1

    def fork(self, store: GraphStore) -> "Engine":
        """An engine for a forked store that keeps naming rings the same way."""
        twin = Engine(store)
        twin._ring_members = {rid: set(m) for rid, m in self._ring_members.items()}
        twin._next_ring = self._next_ring
        return twin

    def recompute(self) -> Analysis:
        store, g = self.store, self.store.g
        h = infra_subgraph(store)
        an = Analysis()

        for n in g.nodes:
            an.base[n] = base_risk(store, n) if g.nodes[n]["type"] in INDICATOR_TYPES else 0.0
        an.risk, an.via = propagate(store, h, an.base)
        verified = {n: (r if r >= 1.0 else 0.0) for n, r in an.base.items()}
        an.verified_risk, an.verified_via = propagate(store, h, verified)
        for n, a in g.nodes(data=True):
            if a["type"] == "case":
                an.risk[n] = max((an.risk[m] for m in h.neighbors(n)), default=0.0) if n in h else 0.0

        comms = []
        if h.number_of_edges():
            found = nx.community.louvain_communities(h, weight="weight", seed=42)
            comms = [set(c) for c in found if len(c) >= RING_MIN_SIZE]
        an.ring_of = self._stable_ring_ids(comms)

        if h.number_of_nodes() > 2:
            an.centrality = pagerank(h)
        mules = [n for n in h.nodes if g.nodes[n]["type"] in INDICATOR_TYPES and len(g.nodes[n]["claims"]) >= 2]
        if mules:
            btw = nx.betweenness_centrality(h, k=min(150, h.number_of_nodes()), seed=7)
            an.bridges = {n: round(btw.get(n, 0.0), 4) for n in mules}

        an.rings = self._ring_summaries(an)
        an.dna = self._dna_candidates(an)
        an.stats = self._stats(an)
        self.analysis = an
        return an

    def _stable_ring_ids(self, comms: list[set[str]]) -> dict[str, str]:
        prev = self._ring_members
        used: set[str] = set()
        out: dict[str, set[str]] = {}
        for c in sorted(comms, key=lambda c: (-len(c), min(c))):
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
            orgs, groups, scam, authorities, types = Counter(), set(), Counter(), set(), Counter()
            first, last, hits, verified, first_fw, first_warned = None, 0, 0, 0, None, None
            synthetic = True
            for n in members:
                a = g.nodes[n]
                types[a["type"]] += 1
                scam.update(a["scam_types"])
                orgs.update(a["claims"])
                groups |= a["groups"]
                authorities |= {x for x in a["authorities"] if x}
                first = a["first_seen"] if first is None else min(first, a["first_seen"])
                last = max(last, a["last_seen"])
                hits += a["hits"]
                verified += self.store.status(n) == "verified"
                synthetic = synthetic and a["synthetic"]
                if a["first_fw"] is not None:
                    first_fw = a["first_fw"] if first_fw is None else min(first_fw, a["first_fw"])
                if a["first_warned"] is not None:
                    first_warned = a["first_warned"] if first_warned is None else min(first_warned, a["first_warned"])
            top_scam = scam.most_common(1)[0][0] if scam else "other"
            top_org = orgs.most_common(1)[0][0] if orgs else None
            name = SCAM_TYPE_VI.get(top_scam, top_scam) + (f" · {top_org}" if top_org else "")
            risks = [an.risk[n] for n in members]
            # how long FraudWave saw this ring before anyone published or confirmed a warning
            lead = None
            if first_fw is not None and first_warned is not None and first_warned > first_fw:
                lead = round((first_warned - first_fw) / 3_600_000, 1)
            rings.append(
                {
                    "id": rid,
                    "name": name,
                    "size": sum(types[t] for t in INDICATOR_TYPES),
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
                    "lead_hours": lead,
                    "synthetic": synthetic,
                    "active": now - last < ACTIVE_WINDOW_MS,
                    "bridges": sum(1 for n in members if n in an.bridges),
                }
            )
        rings.sort(key=lambda r: (r["active"], r["risk_max"], r["size"], r["id"]), reverse=True)
        return rings

    def _dna_candidates(self, an: Analysis) -> dict[str, dict]:
        """Indicators outside any established ring whose message follows that ring's script.

        This is a lead for a person, nothing else: it adds no risk and never reaches /watch.
        """
        store, g = self.store, self.store.g
        established = {r["id"] for r in an.rings if r["size"] >= ESTABLISHED_RING or r["verified"]}
        out: dict[str, dict] = {}
        for node, a in g.nodes(data=True):
            if a["type"] != "script":
                continue
            users = [n for n in g[node] if g.nodes[n]["type"] in INDICATOR_TYPES and store.status(n) != "official"]
            placed = Counter(an.ring_of[n] for n in users if an.ring_of.get(n) in established)
            if not placed:
                continue
            ring, count = placed.most_common(1)[0]
            if count < 2 or count / sum(placed.values()) < DNA_DOMINANCE:
                continue
            known = [decode(s) for n in users if an.ring_of.get(n) == ring for s in g.nodes[n]["sigs"]]
            for n in users:
                if an.ring_of.get(n) in established or an.base.get(n, 0) >= 1:
                    continue
                score = max((similarity(decode(s), k) for s in g.nodes[n]["sigs"] for k in known), default=0.0)
                if score >= store.scripts.tau and score > out.get(n, {}).get("similarity", 0):
                    out[n] = {"ring": ring, "similarity": round(score, 2), "script": node}
        return out

    def _stats(self, an: Analysis) -> dict:
        g = self.store.g
        types = Counter(a["type"] for _, a in g.nodes(data=True))
        ind = [n for n, a in g.nodes(data=True) if a["type"] in INDICATOR_TYPES]
        tiers = Counter(risk_tier(an.risk[n]) for n in ind)
        statuses = Counter(self.store.status(n) for n in ind)
        leads = [r["lead_hours"] for r in an.rings if r["lead_hours"] is not None]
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
            "pre_emptive": sum(1 for n in ind if self.pre_emptive(an, n)),
            "median_lead_hours": round(median(leads), 1) if leads else None,
            "real_entities": sum(not g.nodes[n]["synthetic"] for n in ind),
            "cases": types.get("case", 0),
            "scripts": types.get("script", 0),
            "dna_candidates": len(an.dna),
        }

    def pre_emptive(self, an: Analysis, nid: str) -> bool:
        """Flagged only through association: no evidence of its own and nobody reported it."""
        reported = self.store.g.nodes[nid]["kinds"]["user_report"]
        return an.risk[nid] >= SHOWN_THRESHOLD and an.base[nid] == 0 and not reported

    # -- explanations ----------------------------------------------------------------------
    def explain(self, nid: str, verified_only: bool = False) -> list[str]:
        """Path from the evidence seed to this node (seed first)."""
        via = self.analysis.verified_via if verified_only else self.analysis.via
        path, cur = [], nid
        while cur is not None and cur not in path and len(path) < 50:
            path.append(cur)
            cur = via.get(cur)
        return list(reversed(path))

    def network_lead(self, nid: str) -> bool:
        """True when verified evidence is close enough to warn before money moves (AMBER only)."""
        if nid not in self.store.g or self.store.status(nid) == "official":
            return False
        return self.analysis.verified_risk.get(nid, 0.0) >= LEAD_THRESHOLD


class WaveDetector:
    """Share-shift burst detection per impersonated org, on *event* time.

    An org is "in a wave" when its share of the last 60 s is >= 3x its long-run share and it has
    at least 9 hits in that window. Comparing shares, not raw counts, keeps the detector quiet
    when overall traffic simply grows. An org with no history is a new campaign, not a wave.
    The clock is the newest event time seen, so a replay detects the same things as live traffic.
    """

    WINDOW_S, MIN_COUNT, RATIO, MIN_HISTORY = 60, 9, 3.0, 3

    def __init__(self) -> None:
        self.total: Counter = Counter()
        self.n = 0
        self.live: deque = deque()
        self.active: dict[str, dict] = {}
        self.clock = 0.0
        self._seen_at = time.monotonic()

    def observe(self, key: str | None, ts_s: float, group: str | None, indicators: list[str]):
        if not key:
            return None
        if ts_s >= self.clock:
            self.clock, self._seen_at = ts_s, time.monotonic()
        if ts_s < self.clock - self.WINDOW_S:
            self.total[key] += 1  # late or historical: only feeds the long-run share
            self.n += 1
            return None
        self.live.append((ts_s, key, group, tuple(indicators)))
        return self.evaluate(key, self.clock)

    def evaluate(self, key: str, now: float):
        expired = [x for x in self.live if x[0] < now - self.WINDOW_S]
        if expired:
            self.live = deque(x for x in self.live if x[0] >= now - self.WINDOW_S)
            for x in expired:  # leaves the window -> joins the baseline
                self.total[x[1]] += 1
                self.n += 1
        recent = [x for x in self.live if x[1] == key]
        share_now = len(recent) / max(len(self.live), 1)
        share_hist = self.total[key] / max(self.n, 1)
        ratio = share_now / max(share_hist, 0.02)
        new = self.total[key] < self.MIN_HISTORY
        if len(recent) >= self.MIN_COUNT and (new or ratio >= self.RATIO):
            w = self.active.get(key)
            if w is None:
                w = {"org": key, "started": int(now * 1000), "peak": 0, "kind": "new" if new else "wave"}
            w.update(
                count=len(recent),
                ratio=None if w["kind"] == "new" else round(ratio, 1),
                share_now=round(share_now, 3),
                share_hist=round(share_hist, 3),
                peak=max(w["peak"], len(recent)),
                groups=len({x[2] for x in recent if x[2]}),
                indicators=len({i for x in recent for i in x[3]}),
                updated=int(now * 1000),
            )
            self.active[key] = w
            return w
        if key in self.active and len(recent) < 4:
            self.active.pop(key)
        return None

    def snapshot(self, now: float | None = None) -> list[dict]:
        # event time keeps flowing between events, so an old wave fades when traffic stops
        now = self.clock + (time.monotonic() - self._seen_at) if now is None else now
        for k in list(self.active):
            self.evaluate(k, now)
        return sorted(self.active.values(), key=lambda w: (w["ratio"] or 999, w["count"]), reverse=True)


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
