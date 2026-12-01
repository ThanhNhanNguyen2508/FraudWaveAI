"""Guardian eval: what the bot would *do* (tier), not only per-head F1.

    uv run python scripts/eval_guardian.py data/eval/*.jsonl --out evals/guardian.json
    uv run python scripts/eval_guardian.py <benchmark.jsonl> --limit 1000 --out evals/guardian.json

Per file, with gold `lure` from the Claim Frame labels (lure == none means benign):
- public_false_alarm_rate: benign messages answered in public (tier >= 2). Target 0 (ScamShield:
  <= 1% on normal chat, <= 5% on look-alike genuine messages).
- mod_notice_rate_benign: benign messages sent to moderators (tier >= 1).
- recall_any / recall_public: scam messages with tier >= 1 / tier >= 2. Target >= 90% (any).
- latency p50/p95 of engine.screen() on this machine.

The test sets use invented org names and "[URL]" placeholders, so the registry rarely fires here:
the numbers mostly measure the model-only path, i.e. a lower bound on recall.
"""

import argparse
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from screen_text import build_engine, request_for  # noqa: E402


def evaluate(engine, path: Path, limit: int | None) -> dict:  # noqa: ANN001
    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    ]
    rows = rows[:limit] if limit else rows
    tiers = {"benign": Counter(), "scam": Counter()}
    latencies = []
    misses: list[dict] = []
    false_alarms: list[dict] = []
    for row in rows:
        started = time.perf_counter()
        result = engine.screen(request_for(row["text"]))
        latencies.append((time.perf_counter() - started) * 1000)
        kind = "benign" if row["lure"] == "none" else "scam"
        tiers[kind][result.tier] += 1
        record = {
            "id": row.get("id"),
            "gold_lure": row["lure"],
            "tier": result.tier,
            "codes": [c.code for c in result.contradictions],
        }
        if kind == "scam" and result.tier == 0:
            misses.append(record)
        if kind == "benign" and result.tier >= 2:
            false_alarms.append(record)
    benign, scam = sum(tiers["benign"].values()), sum(tiers["scam"].values())

    def share(counter: Counter, minimum: int, total: int) -> float | None:
        return (
            round(sum(v for k, v in counter.items() if k >= minimum) / total, 4) if total else None
        )

    latencies.sort()
    return {
        "file": path.name,
        "rows": len(rows),
        "benign": benign,
        "scam": scam,
        "public_false_alarm_rate": share(tiers["benign"], 2, benign),
        "mod_notice_rate_benign": share(tiers["benign"], 1, benign),
        "recall_any": share(tiers["scam"], 1, scam),
        "recall_public": share(tiers["scam"], 2, scam),
        "tiers_benign": dict(sorted(tiers["benign"].items())),
        "tiers_scam": dict(sorted(tiers["scam"].items())),
        "latency_ms_p50": round(statistics.median(latencies), 1),
        "latency_ms_p95": round(latencies[int(0.95 * (len(latencies) - 1))], 1),
        "false_alarm_ids": [r["id"] for r in false_alarms][:50],
        "missed_scam_ids": [r["id"] for r in misses][:50],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    engine = build_engine()
    engine.screen(request_for("khởi động model"))  # load weights before timing
    reports = [evaluate(engine, path, args.limit) for path in args.files]
    text = json.dumps(reports, ensure_ascii=False, indent=2)
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
