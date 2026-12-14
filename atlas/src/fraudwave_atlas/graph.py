"""Event-sourced graph store: the append-only event log is the truth, the graph is a projection.

Every event folds into entity nodes (account / phone / domain) and context nodes (org, group,
case). Entity resolution is free: two events that share a recipient_key, a phone key or a domain
land on the same node, so separate reports from separate groups join into one picture.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime

import networkx as nx

from fraudwave_atlas.contracts import AtlasEvent

INDICATOR_TYPES = ("account", "phone", "domain")
CONTEXT_TYPES = ("org", "group", "case")

# Relation names (edge "rel").
CO_OCCURS = "co_occurs"  # two indicators in the same message / check
CLAIMS = "claims"  # indicator was used while claiming to be this org
OFFICIAL = "official_account"  # registry: indicator IS this org's official account
SEEN_IN = "seen_in"  # indicator appeared in this group
WARNED_BY = "warned_by"  # indicator listed in this authority case / notice


def ms(ts: datetime) -> int:
    return int(ts.timestamp() * 1000)


@dataclass
class Delta:
    nodes: set[str] = field(default_factory=set)
    links: set[tuple[str, str]] = field(default_factory=set)


def event_summary(ev: AtlasEvent) -> dict:
    return {
        "id": ev.event_id,
        "ts": ms(ev.ts),
        "kind": ev.kind,
        "source": ev.source,
        "org": ev.claimed_org,
        "role": ev.claimed_role,
        "group": ev.group,
        "verdict": ev.verdict,
        "tier": ev.tier,
        "scam_type": ev.scam_type,
        "lure": ev.lure,
        "reasons": ev.reason_codes,
        "authority": ev.authority,
        "indicators": [i.display for i in ev.indicators],
        "synthetic": ev.is_synthetic,
    }


class GraphStore:
    def __init__(self) -> None:
        self.g = nx.Graph()
        self.events: list[AtlasEvent] = []
        self._seen_ids: set[str] = set()

    # -- writes -----------------------------------------------------------------------------
    def ingest(self, ev: AtlasEvent) -> Delta | None:
        """Fold one event into the graph. Replaying the same event_id is a no-op."""
        if ev.event_id in self._seen_ids:
            return None
        self._seen_ids.add(ev.event_id)
        self.events.append(ev)
        delta = Delta()
        t = ms(ev.ts)
        summary = event_summary(ev)

        ind_ids: list[str] = []
        for ind in ev.indicators:
            nid = f"{ind.type}:{ind.key}"
            self._touch(nid, ind.type, ind.display, t, delta, bank=ind.bank)
            a = self.g.nodes[nid]
            a["kinds"][ev.kind] += 1
            if ev.scam_type and ev.kind != "official_account":
                a["scam_types"][ev.scam_type] += 1
            if ev.verdict:
                a["verdicts"][ev.verdict] += 1
            if ev.tier is not None:
                a["max_tier"] = max(a["max_tier"], ev.tier)
            if ev.kind == "official_account":
                a["official_of"] = ev.claimed_org
            if ev.kind == "public_warning":
                a["authorities"].add(ev.authority)
                a["source_urls"].add(ev.source_url)
            if ev.kind == "mod_confirm":
                a["authorities"].add("Moderator /confirm")
            if ev.group:
                a["groups"].add(ev.group)
            a["timeline"].appendleft(summary)
            ind_ids.append(nid)

        # Indicators named together in one message are linked. A public notice that lists 30
        # accounts links them through its case node instead (no 30-clique).
        if ev.kind not in ("public_warning", "official_account"):
            for i, u in enumerate(ind_ids):
                for v in ind_ids[i + 1 :]:
                    self._link(u, v, CO_OCCURS, t, delta)

        if ev.claimed_org:
            oid = f"org:{ev.claimed_org}"
            self._touch(oid, "org", ev.claimed_org, t, delta)
            rel = OFFICIAL if ev.kind == "official_account" else CLAIMS
            for u in ind_ids:
                self._link(u, oid, rel, t, delta)
        if ev.group:
            gid = f"group:{ev.group}"
            self._touch(gid, "group", ev.group, t, delta)
            for u in ind_ids:
                self._link(u, gid, SEEN_IN, t, delta)
        if ev.kind == "public_warning":
            cid = f"case:{ev.source_url}"
            self._touch(cid, "case", ev.authority or "Cơ quan chức năng", t, delta)
            self.g.nodes[cid]["source_urls"].add(ev.source_url)
            for u in ind_ids:
                self._link(u, cid, WARNED_BY, t, delta)
        return delta

    def _touch(self, nid: str, ntype: str, label: str, t: int, delta: Delta, bank=None) -> None:
        if nid not in self.g:
            self.g.add_node(
                nid,
                type=ntype,
                label=label,
                bank=bank,
                first_seen=t,
                last_seen=t,
                hits=0,
                kinds=Counter(),
                scam_types=Counter(),
                verdicts=Counter(),
                max_tier=-1,
                official_of=None,
                authorities=set(),
                source_urls=set(),
                groups=set(),
                timeline=deque(maxlen=30),
            )
        a = self.g.nodes[nid]
        a["hits"] += 1
        a["first_seen"] = min(a["first_seen"], t)
        a["last_seen"] = max(a["last_seen"], t)
        delta.nodes.add(nid)

    def _link(self, u: str, v: str, rel: str, t: int, delta: Delta) -> None:
        if self.g.has_edge(u, v):
            e = self.g.edges[u, v]
            e["weight"] += 1
            e["first_seen"] = min(e["first_seen"], t)
            e["last_seen"] = max(e["last_seen"], t)
        else:
            self.g.add_edge(u, v, rel=rel, weight=1, first_seen=t, last_seen=t)
        delta.links.add((u, v))

    # -- reads ------------------------------------------------------------------------------
    def status(self, nid: str) -> str:
        a = self.g.nodes[nid]
        if a["type"] not in INDICATOR_TYPES:
            return a["type"]
        k = a["kinds"]
        if a["official_of"] and not (k["mod_confirm"] or k["public_warning"]):
            return "official"
        if a["official_of"]:
            return "conflict"  # official account AND verified fraud evidence: needs a human
        if k["mod_confirm"] or k["public_warning"]:
            return "verified"
        if a["verdicts"]["red"] or a["max_tier"] >= 2:
            return "flagged"
        if k["user_report"]:
            return "reported"
        return "observed"
