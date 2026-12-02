"""Run the frozen SafeTransfer eval set and write a report (T-24).

    uv run python scripts/run_eval.py [--out out/eval]

Needs `FW_TEST_DATABASE_URL` pointing at an empty database whose name ends in `_test`, already at
the latest schema (`alembic upgrade head`). Refuses to run when the eval set is not frozen.
The first line printed and the first line of the report is the synthetic-evaluation warning.
"""

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.dataset import EVAL_DIR, FreezeError
from fraudweave.eval.runner import run_eval
from fraudweave.eval.scoring import render_report, score
from fraudweave.storage.db import make_engine, to_sqlalchemy_url

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "out" / "eval"  # git-ignored


def _force_utf8_streams() -> None:
    """The warning is Vietnamese; a Windows pipe defaults to cp1252 and would crash print()."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the frozen synthetic eval set.")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="report folder")
    args = parser.parse_args(argv)
    _force_utf8_streams()
    print(SYNTHETIC_WARNING)
    if args.out.resolve().is_relative_to(EVAL_DIR.resolve()):
        print("--out must not be inside the frozen eval folder", file=sys.stderr)
        return 2
    url = os.environ.get("FW_TEST_DATABASE_URL", "").strip()
    if not url:
        print("FW_TEST_DATABASE_URL is not set", file=sys.stderr)
        return 2
    engine = make_engine(to_sqlalchemy_url(url))
    try:
        result = run_eval(engine)
    except FreezeError as exc:  # e.g. the live policy moved past the frozen 0.2 (T-41)
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    finally:
        engine.dispose()
    modes = {case.id: case.request.mode for case in result.eval_set.cases}
    graded = score(result.eval_set.labels, result.eval_set.design, result.observed, modes=modes)
    report = render_report(
        graded,
        policy_version=result.eval_set.freeze.policy_version,
        evaluation_instant=result.eval_set.freeze.evaluation_instant.isoformat(),
        drift=result.drift,
        label_revision=result.eval_set.label_revision,
        label_corrections=len(result.eval_set.label_changes),
    )
    if result.unexpected:
        report += f"\nCould not score (counted wrong): {result.unexpected}\n"
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.md").write_text(report, encoding="utf-8")
    print(report)
    return 0 if graded.passes and not result.unexpected else 1


if __name__ == "__main__":
    raise SystemExit(main())
