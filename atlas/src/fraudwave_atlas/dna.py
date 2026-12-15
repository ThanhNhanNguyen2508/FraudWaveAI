"""Script clusters: which messages were written from the same template.

The fingerprint itself lives in `safetransfer/src/fraudweave/common/scam_dna.py` (one file shared
with Guardians' mirror). Atlas runs in its own environment, so it loads that file directly rather
than pulling the whole SafeTransfer package and its dependencies.

Clusters are connected components of "estimated similarity >= tau", built incrementally with LSH
so an event costs a few comparisons. A script cluster is context, never a conduit: scam kits are
sold and copied between gangs, so sharing a script proves nothing on its own.
"""

import hashlib
import importlib.util
from collections import defaultdict
from pathlib import Path

_PATH = Path(__file__).resolve().parents[3] / "safetransfer/src/fraudweave/common/scam_dna.py"
_spec = importlib.util.spec_from_file_location("fw_scam_dna", _PATH)
scam_dna = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scam_dna)

signature = scam_dna.signature
similarity = scam_dna.similarity
decode = scam_dna.decode
normalize = scam_dna.normalize

TAU = 0.35  # see the Measure tab's tau curve


class ScriptIndex:
    def __init__(self, tau: float = TAU) -> None:
        self.tau = tau
        self.sigs: dict[str, tuple[int, ...]] = {}  # signature text -> values
        self.parent: dict[str, str] = {}  # union-find over signatures
        self.cluster_id: dict[str, str] = {}  # root -> stable id
        self.order: dict[str, int] = {}  # root -> age, the older id survives a merge
        self.buckets: dict[tuple, set[str]] = defaultdict(set)
        self.official: set[str] = set()  # signatures of notices sent by official channels

    def copy(self) -> "ScriptIndex":
        twin = ScriptIndex(self.tau)
        twin.sigs = dict(self.sigs)
        twin.parent = dict(self.parent)
        twin.cluster_id = dict(self.cluster_id)
        twin.order = dict(self.order)
        twin.buckets = defaultdict(set, {k: set(v) for k, v in self.buckets.items()})
        twin.official = set(self.official)
        return twin

    def _root(self, sig: str) -> str:
        while self.parent[sig] != sig:
            self.parent[sig] = sig = self.parent[self.parent[sig]]
        return sig

    def matches(self, values: tuple[int, ...], among=None) -> list[tuple[float, str]]:
        candidates = set()
        for band in scam_dna.bands(values):
            candidates |= self.buckets.get(band, set())
        if among is not None:
            candidates &= among
        scored = ((similarity(values, self.sigs[s]), s) for s in candidates)
        return sorted((x for x in scored if x[0] >= self.tau), reverse=True)

    def is_official_text(self, sig: str) -> bool:
        """True when this is (nearly) the wording an organisation itself sends."""
        values = decode(sig)
        return any(similarity(values, decode(o)) >= self.tau for o in self.official)

    def add(self, sig: str) -> tuple[str, list[str]]:
        """Index one signature; returns (cluster id, cluster ids absorbed into it)."""
        if sig in self.sigs:
            return self.cluster_id[self._root(sig)], []
        values = decode(sig)
        roots = {self._root(other) for _, other in self.matches(values)}
        self.sigs[sig] = values
        self.parent[sig] = sig
        for band in scam_dna.bands(values):
            self.buckets[band].add(sig)
        if not roots:
            cid = "S-" + hashlib.sha1(sig.encode()).hexdigest()[:6].upper()
            self.cluster_id[sig], self.order[sig] = cid, len(self.sigs)
            return cid, []
        keep = min(roots, key=self.order.__getitem__)
        self.parent[sig] = keep
        absorbed = []
        for root in roots - {keep}:
            self.parent[root] = keep
            absorbed.append(self.cluster_id.pop(root))
        return self.cluster_id[keep], absorbed
