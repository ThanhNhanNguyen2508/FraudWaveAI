"""Import TV3-approved public-warning records into the Evidence Store (T-43). Dry run by default.

Usage (needs DATABASE_URL and the real FW_HMAC_KEY, after `alembic upgrade head`):
    uv run python scripts/evidence_import.py --staging DIR --approval FILE [--apply]

Without `--apply` the whole check runs in a transaction that is rolled back. With `--apply`
everything is written in one transaction or not at all. Never updates, retracts or deletes.

Prints counts and record ids only: never account numbers, keys, paths or URLs.
Exit codes: 0 done, 1 refused or conflict, 2 missing configuration.
"""

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from fraudweave.common.hashing import InvalidHmacKeyError, hmac_key_from_env
from fraudweave.dataset.handoff import DatasetError
from fraudweave.dataset.importer import ImportConflictError, ImportRefusedError
from fraudweave.dataset.public_warnings import (
    WarningImportResult,
    WarningPlan,
    apply_warning_plan,
    build_warning_plan,
    load_warning_approval,
    load_warning_dataset,
)
from fraudweave.storage.db import DatabaseUrlError, make_engine, make_session_factory


def _run(plan: WarningPlan, write: bool) -> WarningImportResult:
    engine = make_engine()
    try:
        with make_session_factory(engine)() as session:
            try:
                result = apply_warning_plan(session, plan, write=write)
                if write:
                    session.commit()
                return result
            finally:
                session.rollback()  # no-op after commit; undoes a dry run or a failure
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--staging", type=Path, required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--apply", action="store_true", help="write (default: dry run)")
    args = parser.parse_args(argv)

    missing = [
        name for name in ("DATABASE_URL", "FW_HMAC_KEY") if not os.environ.get(name, "").strip()
    ]
    if missing:
        print(f"ERROR missing configuration: {', '.join(missing)}")
        return 2
    try:
        hmac_key = hmac_key_from_env()
    except InvalidHmacKeyError:
        print("ERROR missing configuration: FW_HMAC_KEY is too short")
        return 2

    try:
        dataset = load_warning_dataset(args.staging)
        approval_data = json.loads(
            args.approval.read_bytes().decode("utf-8-sig")
        )  # Notepad may add a BOM
        approval = load_warning_approval(dataset, approval_data)
        plan = build_warning_plan(dataset, approval, hmac_key, datetime.now(UTC))
    except ImportRefusedError as exc:
        print(f"REFUSED {exc}")
        return 1
    except (DatasetError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        detail = exc if isinstance(exc, DatasetError) else "unreadable input"
        print(f"ERROR {type(exc).__name__}: {detail}")
        return 1
    print(f"dataset {plan.dataset_version}: plan {len(plan.rows)} evidence row(s)")
    for row in plan.rows:
        if len(row.merged_record_ids) > 1:  # record ids only: how to find a merged record's row
            others = " ".join(i for i in row.merged_record_ids if i != row.dataset_record_id)
            print(f"merged: {row.dataset_record_id} <- {others}")

    try:
        result = _run(plan, write=args.apply)
    except ImportConflictError as exc:
        print(f"CONFLICT {exc} (nothing written)")
        return 1
    except DatabaseUrlError:
        print("ERROR missing configuration: DATABASE_URL is invalid")
        return 2
    except SQLAlchemyError as exc:
        # The exception text can hold bound parameters (recipient keys): name the type only.
        print(f"ERROR database unavailable ({type(exc).__name__}); nothing written")
        return 1

    mode = "APPLIED" if result.written else "DRY RUN (rolled back)"
    print(
        f"{mode}: new={result.new} unchanged={result.unchanged} conflict={result.conflict} "
        f"unapproved={result.unapproved} merged={result.merged}; "
        f"active={result.active} historical={result.historical} "
        f"beyond_window={result.beyond_window}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
