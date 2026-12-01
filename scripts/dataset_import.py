"""Import TV3-approved dataset records into the Org Registry (T-34-A3). Dry run by default.

Usage (needs DATABASE_URL and the real FW_HMAC_KEY, after `alembic upgrade head` and the seed):
    uv run python scripts/dataset_import.py --approval FILE [--staging DIR] [--apply]

`--staging` defaults to FW_DATASET_STAGING. Without `--apply` the whole check runs in a
transaction that is rolled back. With `--apply` everything is written in one transaction or not
at all. Never deletes, never touches synthetic rows or evidence, no network.

Prints counts and record ids only: never account numbers, keys, paths or URLs.
"""

import argparse
import json
import sys
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from fraudweave.common.hashing import InvalidHmacKeyError, hmac_key_from_env
from fraudweave.dataset.approval import load_approval
from fraudweave.dataset.handoff import DatasetError, load_handoff, staging_dir_from_env
from fraudweave.dataset.importer import (
    ImportConflictError,
    ImportPlan,
    ImportRefusedError,
    ImportResult,
    apply_plan,
    build_import_plan,
)
from fraudweave.dataset.validate import validate_handoff
from fraudweave.storage.db import DatabaseUrlError, make_engine, make_session_factory
from fraudweave.storage.seed import load_seed

DEFAULT_SEED_DIR = Path(__file__).resolve().parents[1] / "data" / "seed"


def _run(plan: ImportPlan, write: bool) -> ImportResult:
    engine = make_engine()
    try:
        with make_session_factory(engine)() as session:
            try:
                result = apply_plan(session, plan, write=write)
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
    parser.add_argument("--staging", type=Path)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--apply", action="store_true", help="write (default: dry run)")
    args = parser.parse_args(argv)

    try:
        handoff = load_handoff(args.staging or staging_dir_from_env())
        approval_data = json.loads(
            args.approval.read_bytes().decode("utf-8-sig")
        )  # Notepad may add a BOM
        approval = load_approval(handoff, approval_data)
        hmac_key = hmac_key_from_env()
    except InvalidHmacKeyError:
        print("ERROR FW_HMAC_KEY is missing or too short")
        return 1
    except (DatasetError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        detail = exc if isinstance(exc, DatasetError) else "unreadable input"
        print(f"ERROR {type(exc).__name__}: {detail}")
        return 1

    seed_orgs = [(o.org_id, o.name, o.aliases) for o in load_seed(DEFAULT_SEED_DIR).orgs]
    report = validate_handoff(handoff, hmac_key, seed_orgs)
    try:
        plan = build_import_plan(handoff, report, approval, hmac_key)
    except ImportRefusedError as exc:
        print(f"REFUSED {exc}")
        return 1
    size = f"{len(plan.orgs)} org(s), {len(plan.accounts)} account(s)"
    print(f"dataset {plan.dataset_version}: plan {size}")
    for warning in plan.warnings:
        print(f"WARNING {warning}")

    try:
        result = _run(plan, write=args.apply)
    except ImportConflictError as exc:
        print(f"CONFLICT {exc} (nothing written)")
        return 1
    except DatabaseUrlError:
        print("ERROR DATABASE_URL is missing or invalid")
        return 1
    except SQLAlchemyError as exc:
        # The exception text can hold bound parameters (recipient keys): name the type only.
        print(f"ERROR database unavailable ({type(exc).__name__}); nothing written")
        return 1

    mode = "APPLIED" if result.written else "DRY RUN (rolled back)"
    print(
        f"{mode}: orgs created={result.orgs_created} unchanged={result.orgs_unchanged}; "
        f"accounts created={result.accounts_created} unchanged={result.accounts_unchanged}; "
        f"evidence rows on imported accounts={result.evidence_on_imported_accounts}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
