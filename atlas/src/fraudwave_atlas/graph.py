"""Event-sourced graph store: the append-only event log is the truth, the graph is a projection.

Every event folds into entity nodes (account / phone / domain / url) and context nodes (org,
group, case). Entity resolution is free: two events that share a recipient_key, a phone key, a
domain or a channel path land on the same node, so separate reports from separate groups join
into one picture.

There are deliberately no person nodes: Discord policy forbids building graphs of users, and an
investigator needs the infrastructure of a campaign, not its victims.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime

import networkx as nx

from fraudwave_atlas.contracts import NETWORK_REASON, AtlasEvent, Indicator
from fraudwave_atlas.dna import ScriptIndex
from fraudwave_atlas.registry import Registry

INDICATOR_TYPES = ("account", "phone", "domain", "url")
CONTEXT_TYPES = ("org", "group", "case", "script")
# Signals FraudWave itself saw, as opposed to what an authority or the registry published.
FW_KINDS = ("screening", "transfer_check", "user_report")

# Relation names (edge "rel").
CO_OCCURS = "co_occurs"  # two indicators in the same message / check / alert->transfer chain
CLAIMS = "claims"  # indicator was used while claiming to be this org
OFFICIAL = "official_account"  # registry: indicator IS this org's official channel
SEEN_IN = "seen_in"  # indicator appeared in this group
WARNED_BY = "warned_by"  # indicator listed in this authority case / notice
USES_SCRIPT = "uses_script"  # indicator came in a message written from this template


AMOUNT_ORDER = [None, "lt_1m", "1m_10m", "10m_50m", "gt_50m"]


def ms(ts: datetime) -> int:
    return int(ts.timestamp() * 1000)


@dataclass
class Delta:
    nodes: set[str] = field(default_factory=set)
    links: set[tuple[str, str]] = field(default_factory=set)
    removed: set[str] = field(default_factory=set)  # nodes merged away (script clusters)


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
        "nodes": [i.node_id for i in ev.indicators],
        "synthetic": ev.is_synthetic,
    }


class GraphStore:
    def __init__(self, registry: Registry | None = None) -> None:
        self.g = nx.Graph()
        self.events: list[AtlasEvent] = []
        self.registry = registry or Registry()
        self.scripts = ScriptIndex()
        self._seen_ids: set[str] = set()

    def has_event(self, event_id: str) -> bool:
        return event_id in self._seen_ids

    def fork(self) -> "GraphStore":
        """An independent copy for what-if analysis: writing to it leaves this store untouched."""
        twin = GraphStore(self.registry)
        twin.events = list(self.events)
        twin.scripts = self.scripts.copy()
        twin._seen_ids = set(self._seen_ids)
        twin.g = self.g.copy()
        for _, a in twin.g.nodes(data=True):
            for name in ("kinds", "scam_types", "verdicts", "claims"):
                a[name] = Counter(a[name])
            for name in ("authorities", "source_urls", "groups"):
                a[name] = set(a[name])
            a["sigs"] = deque(a["sigs"], maxlen=8)
            a["timeline"] = deque(a["timeline"], maxlen=30)
        return twin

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
        # A verdict SafeTransfer reached *because of* this graph is not new evidence: counting it
        # would let the graph confirm its own guess.
        verdict = None if NETWORK_REASON in ev.reason_codes else ev.verdict

        ind_ids: list[str] = []
        for ind in ev.indicators:
            nid = self._indicator(ind, ev, t, delta)
            a = self.g.nodes[nid]
            a["kinds"][ev.kind] += 1
            if ev.scam_type and ev.kind != "official_account" and verdict != "green":
                a["scam_types"][ev.scam_type] += 1
            if verdict:
                a["verdicts"][verdict] += 1
            if ev.tier is not None:
                a["max_tier"] = max(a["max_tier"], ev.tier)
            if ev.kind == "official_account":
                a["official_of"] = ev.claimed_org
            if ev.kind == "public_warning":
                a["authorities"].add(ev.authority)
                a["source_urls"].add(ev.source_url)
            if ev.kind == "mod_confirm":
                a["authorities"].add("Moderator /confirm")
            if ev.kind.startswith("analyst_") and ev.lead_type in ("shadow_account", "dna_candidate"):
                if ev.kind != "analyst_needs_more":
                    a["decision"] = ev.kind
                if ev.kind == "analyst_confirm":
                    a["authorities"].add("Điều tra viên xác nhận")
            if ev.amount_band and AMOUNT_ORDER.index(ev.amount_band) > AMOUNT_ORDER.index(a["band"]):
                a["band"] = ev.amount_band
            if ev.kind in ("public_warning", "mod_confirm"):
                a["first_warned"] = t if a["first_warned"] is None else min(a["first_warned"], t)
            if ev.kind in FW_KINDS:
                a["first_fw"] = t if a["first_fw"] is None else min(a["first_fw"], t)
            # who it was used to impersonate (a green check is the legitimate use, not a claim)
            if ev.claimed_org and ev.kind != "official_account" and verdict != "green":
                a["claims"][ev.claimed_org] += 1
            if ev.group:
                a["groups"].add(ev.group)
            a["timeline"].appendleft(summary)
            ind_ids.append(nid)

        linked_ids = [self._indicator(ind, ev, t, delta) for ind in ev.linked]

        # Indicators named together in one message are linked. A public notice that lists 30
        # accounts links them through its case node instead (no 30-clique).
        if ev.kind not in ("public_warning", "official_account") and not ev.kind.startswith("analyst_"):
            for i, u in enumerate(ind_ids):
                for v in ind_ids[i + 1 :]:
                    self._link(u, v, CO_OCCURS, t, delta)
                for v in linked_ids:
                    self._link(u, v, CO_OCCURS, t, delta)

        if ev.claimed_org and verdict != "green":
            oid = f"org:{ev.claimed_org}"
            self._touch(oid, "org", ev.claimed_org, t, delta, synthetic=ev.is_synthetic)
            rel = OFFICIAL if ev.kind == "official_account" else CLAIMS
            for u in ind_ids:
                self._link(u, oid, rel, t, delta)
        if ev.group:
            gid = f"group:{ev.group}"
            self._touch(gid, "group", ev.group, t, delta, synthetic=ev.is_synthetic)
            for u in ind_ids:
                self._link(u, gid, SEEN_IN, t, delta)
        if ev.script_sig:
            self._script(ev, ind_ids, t, delta)
        if ev.kind == "public_warning":
            cid = f"case:{ev.source_url}"
            self._touch(cid, "case", ev.authority or "Cơ quan chức năng", t, delta, synthetic=ev.is_synthetic)
            self.g.nodes[cid]["source_urls"].add(ev.source_url)
            for u in ind_ids:
                self._link(u, cid, WARNED_BY, t, delta)
        return delta

    def _script(self, ev: AtlasEvent, ind_ids: list[str], t: int, delta: Delta) -> None:
        """Link the message's indicators to its script cluster.

        A notice sent by the organisation itself is remembered as official text and never
        clustered: scammers copy such notices word for word, which would otherwise tie their
        accounts to whoever else quoted the real thing.
        """
        official = all(nid in self.registry or self.g.nodes[nid]["official_of"] for nid in ind_ids)
        if official:
            self.scripts.official.add(ev.script_sig)
            return
        if self.scripts.is_official_text(ev.script_sig):
            return
        cluster, absorbed = self.scripts.add(ev.script_sig)
        node = f"script:{cluster}"
        self._touch(node, "script", f"Kịch bản {cluster}", t, delta, synthetic=ev.is_synthetic)
        for old in (f"script:{c}" for c in absorbed):
            if old in self.g:
                for other in list(self.g[old]):
                    self._link(other, node, USES_SCRIPT, self.g.edges[old, other]["first_seen"], delta)
                self.g.remove_node(old)
                delta.removed.add(old)
                delta.nodes.discard(old)
                delta.links = {(u, v) for u, v in delta.links if old not in (u, v)}
        for nid in ind_ids:
            a = self.g.nodes[nid]
            if a["official_of"]:
                continue
            if ev.script_sig not in a["sigs"]:
                a["sigs"].append(ev.script_sig)
            self._link(nid, node, USES_SCRIPT, t, delta)

    def _indicator(self, ind: Indicator, ev: AtlasEvent, t: int, delta: Delta) -> str:
        nid = ind.node_id
        self._touch(nid, ind.type, ind.display, t, delta, bank=ind.bank, synthetic=ev.is_synthetic)
        owner = self.registry.org_of(nid)
        if owner and not self.g.nodes[nid]["official_of"]:
            # shown under its owner, and drawn next to it even when only a scammer mentioned it
            self.g.nodes[nid]["official_of"] = owner
            oid = f"org:{owner}"
            self._touch(oid, "org", owner, t, delta, synthetic=ev.is_synthetic)
            self._link(nid, oid, OFFICIAL, t, delta)
        return nid

    def _touch(self, nid: str, ntype: str, label: str, t: int, delta: Delta, bank=None, synthetic=True) -> None:
        if nid not in self.g:
            self.g.add_node(
                nid,
                type=ntype,
                label=label,
                bank=bank,
                first_seen=t,
                last_seen=t,
                first_fw=None,
                first_warned=None,
                hits=0,
                synthetic=synthetic,
                kinds=Counter(),
                scam_types=Counter(),
                verdicts=Counter(),
                claims=Counter(),
                max_tier=-1,
                official_of=None,
                authorities=set(),
                source_urls=set(),
                groups=set(),
                sigs=deque(maxlen=8),
                decision=None,
                band=None,
                timeline=deque(maxlen=30),
            )
        a = self.g.nodes[nid]
        a["hits"] += 1
        a["first_seen"] = min(a["first_seen"], t)
        a["last_seen"] = max(a["last_seen"], t)
        a["synthetic"] = a["synthetic"] and synthetic
        a["bank"] = a["bank"] or bank
        delta.nodes.add(nid)

    def _link(self, u: str, v: str, rel: str, t: int, delta: Delta) -> None:
        if u == v:
            return
        if self.g.has_edge(u, v):
            e = self.g.edges[u, v]
            e["weight"] += 1
            e["first_seen"] = min(e["first_seen"], t)
            e["last_seen"] = max(e["last_seen"], t)
            if rel == OFFICIAL:
                e["rel"] = rel  # the registry relation wins over a claim on the same pair
        else:
            self.g.add_edge(u, v, rel=rel, weight=1, first_seen=t, last_seen=t)
        delta.links.add((u, v))

    # -- reads ------------------------------------------------------------------------------
    def status(self, nid: str) -> str:
        a = self.g.nodes[nid]
        if a["type"] not in INDICATOR_TYPES:
            return a["type"]
        k = a["kinds"]
        warned = k["mod_confirm"] or k["public_warning"]
        if a["decision"] == "analyst_confirm":
            warned = True
        elif a["decision"] == "analyst_reject" and not warned:
            return "rejected"  # an investigator cleared it: no risk, and nothing passes through
        if a["official_of"]:
            # official channel AND verified fraud evidence: needs a human
            return "conflict" if warned else "official"
        if warned:
            return "verified"
        if a["verdicts"]["red"] or a["max_tier"] >= 2:
            return "flagged"
        if k["user_report"]:
            return "reported"
        return "observed"

    def is_abused_official(self, nid: str) -> bool:
        """An official channel that showed up inside a scam: still official, worth a warning."""
        a = self.g.nodes[nid]
        if not a["official_of"]:
            return False
        claimed_other = any(org != a["official_of"] for org in a["claims"])
        return (
            claimed_other
            or a["max_tier"] >= 1
            or any(self.g.edges[nid, m]["rel"] == CO_OCCURS for m in self.g.neighbors(nid))
        )
