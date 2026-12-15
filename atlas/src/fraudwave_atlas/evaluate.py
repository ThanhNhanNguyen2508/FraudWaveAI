"""Measure the graph's inferences against the generator's ground truth.

These are numbers about a synthetic world whose behaviour we wrote ourselves. They show that the
algorithms do what they claim on that world, not how they would perform on real traffic.
"""

from collections import Counter
from datetime import UTC, datetime, timedelta
from statistics import mean, median

from fraudwave_atlas import dna_eval, keys, queue_eval
from fraudwave_atlas.analytics import Engine, infra_subgraph
from fraudwave_atlas.graph import INDICATOR_TYPES, GraphStore
from fraudwave_atlas.world import World

HOLDOUT_DAYS = 4
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)  # fixed, so the same seed gives the same numbers


def _build(events, registry) -> Engine:
    store = GraphStore(registry)
    for ev in events:
        store.ingest(ev)
    engine = Engine(store)
    engine.recompute()
    return engine


def _ratio(hit: int, total: int) -> float | None:
    return hit / total if total else None


def one_seed(seed: int) -> dict:
    world = World(seed, key=keys.DEMO_KEY)
    events = world.history(now=NOW)
    engine = _build(events, world.registry)
    store, an, truth = engine.store, engine.analysis, world.truth
    indicators = [n for n, a in store.g.nodes(data=True) if a["type"] in INDICATOR_TYPES]

    # rings: how many members of each detected ring belong to its majority gang
    majority = labelled = 0
    for ring in an.rings:
        codes = Counter(c for n, rid in an.ring_of.items() if rid == ring["id"] for c in truth.get(n, ()))
        majority += max(codes.values(), default=0)
        labelled += sum(1 for n, rid in an.ring_of.items() if rid == ring["id"] and n in truth)
    gang = [n for n in indicators if n in truth and store.status(n) != "official"]

    mules = {n for n in indicators if len(truth.get(n, ())) > 1 and n in infra_subgraph(store)}
    flagged = set(an.bridges)

    shadows = [n for n in indicators if engine.pre_emptive(an, n)]
    hidden = [n for n in gang if not an.base[n]]
    leads = [n for n in indicators if engine.network_lead(n) and an.base[n] < 1 and n.startswith("account:")]

    # temporal holdout: what was flagged by association at time t, and confirmed only afterwards
    cut = NOW - timedelta(days=HOLDOUT_DAYS)
    past = _build([e for e in events if e.ts < cut], world.registry)
    unconfirmed = [
        n
        for n, a in past.store.g.nodes(data=True)
        if a["type"] == "account" and not past.analysis.base[n] and past.store.status(n) != "official"
    ]
    later = set()
    for e in events:
        if e.ts >= cut and (e.kind in ("user_report", "mod_confirm", "public_warning") or e.verdict == "red"):
            later.update(i.node_id for i in e.indicators)
    early = [n for n in unconfirmed if past.pre_emptive(past.analysis, n)]
    rest = [n for n in unconfirmed if n not in set(early)]

    # the old mule rule (spans two Louvain rings), kept visible next to the new one
    infra = infra_subgraph(store)
    old = {
        n
        for n in infra.nodes
        if store.g.nodes[n]["type"] in INDICATOR_TYPES
        and len({an.ring_of.get(m) for m in [n, *infra.neighbors(n)]} - {None}) >= 2
    }
    scripted = dna_eval.rotation_scores(world, events, store.scripts.tau)
    bystanders = [n for n in leads if n in world.innocent]

    lead_times = [r["lead_hours"] for r in an.rings if r["lead_hours"] is not None]
    return {
        "ring_purity": _ratio(majority, labelled),
        "ring_coverage": _ratio(sum(n in an.ring_of for n in gang), len(gang)),
        "mule_precision": _ratio(len(flagged & mules), len(flagged)),
        "mule_recall": _ratio(len(flagged & mules), len(mules)),
        "shadow_precision": _ratio(sum(n in truth for n in shadows), len(shadows)),
        "shadow_recall": _ratio(sum(n in set(shadows) for n in hidden), len(hidden)),
        "amber_precision": _ratio(sum(n in truth for n in leads), len(leads)),
        "holdout_confirmed": _ratio(sum(n in later for n in early), len(early)),
        "holdout_baseline": _ratio(sum(n in later for n in rest), len(rest)),
        "lead_hours": median(lead_times) if lead_times else None,
        "mule_precision_old": _ratio(len(old & mules), len(old)),
        "innocent_amber_share": _ratio(len(bystanders), len(leads)),
        **{f"dna_{k}": v for k, v in scripted.items()},
    }


def evaluate(seeds: range = range(1, 6)) -> dict:
    runs = [one_seed(s) for s in seeds]
    out = {}
    for name in runs[0]:
        values = [r[name] for r in runs if r[name] is not None]
        out[name] = round(mean(values), 3) if values else None
    world = World(seeds[0], key=keys.DEMO_KEY)
    events = world.history(now=NOW)
    curve = [{"tau": t, **dna_eval.rotation_scores(world, events, t)} for t in dna_eval.TAUS]
    return {
        "seeds": list(seeds),
        "holdout_days": HOLDOUT_DAYS,
        "synthetic": True,
        "metrics": out,
        "dna_curve": curve,
        "queue_rounds": queue_eval.rounds(world, events),
        "dna_real": dna_eval.real_messages(),
    }
