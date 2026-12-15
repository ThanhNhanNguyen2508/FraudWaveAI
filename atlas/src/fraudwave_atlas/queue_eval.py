"""A simulated investigator: answers each lead with the generator's ground truth, round by round."""

from collections import Counter
from datetime import timedelta

from fraudwave_atlas import queue
from fraudwave_atlas.analytics import Engine
from fraudwave_atlas.contracts import AtlasEvent, Indicator
from fraudwave_atlas.graph import GraphStore
from fraudwave_atlas.world import World

ROUNDS, TOP_K = 6, 5


def _correct(lead: dict, engine: Engine, world: World) -> bool:
    truth, an = world.truth, engine.analysis
    if lead["type"] == "mule":
        return len(truth.get(lead["subject"], ())) > 1
    if lead["type"] == "dna_candidate":
        codes = Counter(c for n, r in an.ring_of.items() if r == lead["ring"] for c in truth.get(n, ()))
        return bool(codes) and codes.most_common(1)[0][0] in truth.get(lead["subject"], ())
    if lead["type"] == "shadow_account":
        return lead["subject"] in truth
    return True  # ring and wave leads describe the generator's own gangs


def rounds(world: World, events) -> list[float | None]:
    """precision@K of the queue's top items in each successive round of feedback."""
    store = GraphStore(world.registry)
    for ev in events:
        store.ingest(ev)
    engine = Engine(store)
    engine.recompute()
    out, clock = [], max(e.ts for e in events)
    for i in range(ROUNDS):
        top = queue.build(engine, [])["leads"][:TOP_K]
        if not top:
            out.append(None)
            continue
        answers = [_correct(lead, engine, world) for lead in top]
        out.append(sum(answers) / len(top))
        for j, (lead, ok) in enumerate(zip(top, answers, strict=True)):
            indicators = []
            if lead["type"] in queue.NODE_LEADS:
                a = store.g.nodes[lead["subject"]]
                key = lead["subject"].split(":", 1)[1]
                indicators = [Indicator(type=a["type"], key=key, display=a["label"], bank=a["bank"])]
            store.ingest(
                AtlasEvent(
                    event_id=f"an.sim{i}-{j}",
                    ts=clock + timedelta(seconds=i * TOP_K + j),
                    kind="analyst_confirm" if ok else "analyst_reject",
                    source="analyst",
                    indicators=indicators,
                    analyst="mo-phong",
                    lead_id=lead["id"],
                    lead_type=lead["type"],
                )
            )
        engine.recompute()
    return out
