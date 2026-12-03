"""Run the frozen supplemental eval (T-41, T-42) and print a report.

The default run uses eval_v03 revision 3 (143 cases, frozen for st-policy-0.4). Older revisions
are history snapshots under contracts/fixtures/eval_history/ and are not run by this script.

    uv run python scripts/run_eval_v03.py

Needs `FW_TEST_DATABASE_URL` pointing at an empty database whose name ends in `_test`, already at
the latest schema (`alembic upgrade head`). Refuses a modified set or a different policy version.
Service level only (HTTP `/web` coverage is T-42); never calls a real lookup provider and never
writes a file. The report starts with the synthetic-evaluation warning.
"""

import os
import sys

from fraudweave.eval.dataset import FreezeError
from fraudweave.eval.supplemental import (
    load_supplemental,
    render_supplemental_report,
    run_supplemental,
)
from fraudweave.storage.db import make_engine, to_sqlalchemy_url


def _force_utf8_streams() -> None:
    """The warning is Vietnamese; a Windows pipe defaults to cp1252 and would crash print()."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")


def main() -> int:
    _force_utf8_streams()
    url = os.environ.get("FW_TEST_DATABASE_URL", "").strip()
    if not url:
        print("FW_TEST_DATABASE_URL is not set", file=sys.stderr)
        return 2
    engine = make_engine(to_sqlalchemy_url(url))
    try:
        loaded = load_supplemental()
        result = run_supplemental(engine, loaded=loaded)
    except FreezeError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    finally:
        engine.dispose()
    # the report starts with the synthetic warning
    print(render_supplemental_report(result, loaded.freeze.policy_version))
    return 0 if result.passes else 1


if __name__ == "__main__":
    raise SystemExit(main())
