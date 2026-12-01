"""Validate a dataset handoff from staging with the product modules (T-34-A1). Read-only.

Usage:
    uv run python scripts/dataset_validate.py [--staging DIR] [--approval FILE] [--check-db]

`--staging` defaults to FW_DATASET_STAGING. `--approval` defaults to the handoff's own
approval_template.json. `--check-db` also compares aliases and recipient keys with the database in
a read-only transaction; it needs DATABASE_URL and the real FW_HMAC_KEY. Without it a random key is
used: parity and duplicate checks do not depend on the key value.

Prints counts and record ids only: never account numbers, QR payloads, keys, paths or URLs.
Exit code 1 when the handoff has integrity issues or the approval is not acceptable.
"""

import argparse
import json
import secrets
import sys
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from fraudweave.common.hashing import InvalidHmacKeyError, hmac_key_from_env
from fraudweave.dataset.approval import load_approval
from fraudweave.dataset.handoff import DatasetError, Handoff, load_handoff, staging_dir_from_env
from fraudweave.dataset.validate import (
    ValidationReport,
    approval_issues,
    approval_warnings,
    db_collisions,
    validate_handoff,
)
from fraudweave.storage.db import DatabaseUrlError, make_engine, make_session_factory
from fraudweave.storage.seed import load_seed

DEFAULT_SEED_DIR = Path(__file__).resolve().parents[1] / "data" / "seed"


def _print_report(report: ValidationReport) -> None:
    print(f"dataset {report.dataset_version}")
    for name, value in report.counts().items():
        print(f"  {name}: {value}")
    groups = {
        "eligible (standard/restricted + all checks; NOT activated)": lambda c: c.eligible,
        "excluded (never imported)": lambda c: not c.reviewable,
        "unsupported BIN": lambda c: not c.bin_supported,
        "invalid account format": lambda c: not c.account_format_ok,
        "reviewable but failing a check": lambda c: c.reviewable and not c.technical_ok,
        "eligible needing a source exception": lambda c: c.eligible and c.needs_source_exception,
    }
    for title, predicate in groups.items():
        ids = report.ids(predicate)
        print(f"{title} ({len(ids)}): {', '.join(ids) or '-'}")
    for warning in report.warnings:
        print(f"WARNING {warning}")
    for issue in report.issues:
        print(f"ISSUE {issue}")


def _check_db(handoff: Handoff, hmac_key: bytes) -> tuple[list[str], int]:
    engine = make_engine()
    try:
        with make_session_factory(engine)() as session:
            try:
                return db_collisions(session, handoff, hmac_key)
            finally:
                session.rollback()  # read-only: never commit
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--staging", type=Path)
    parser.add_argument("--approval", type=Path)
    parser.add_argument("--check-db", action="store_true")
    args = parser.parse_args(argv)

    try:
        handoff = load_handoff(args.staging or staging_dir_from_env())
        approval_data = None
        if args.approval:
            approval_data = json.loads(args.approval.read_bytes().decode("utf-8"))
        approval = load_approval(handoff, approval_data)
    except (DatasetError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        detail = exc if isinstance(exc, DatasetError) else "unreadable input"
        print(f"ERROR {type(exc).__name__}: {detail}")
        return 1

    try:
        hmac_key = hmac_key_from_env() if args.check_db else secrets.token_bytes(32)
    except InvalidHmacKeyError:
        print("ERROR FW_HMAC_KEY is missing or too short (needed for --check-db)")
        return 1
    seed_orgs = [(o.org_id, o.name, o.aliases) for o in load_seed(DEFAULT_SEED_DIR).orgs]
    report = validate_handoff(handoff, hmac_key, seed_orgs)
    _print_report(report)

    problems = list(approval_issues(report, approval))
    print(f"approval: {len(approval.records)} record(s) approved")
    for warning in approval_warnings(report, approval):
        print(f"WARNING {warning}")
    if args.check_db:
        try:
            db_issues, evidence_rows = _check_db(handoff, hmac_key)
        except DatabaseUrlError:
            print("ERROR DATABASE_URL is missing or invalid (needed for --check-db)")
            return 1
        except SQLAlchemyError as exc:
            # The exception text can hold bound parameters (recipient keys): name the type only.
            print(f"ERROR database unavailable ({type(exc).__name__})")
            return 1
        problems += db_issues
        print(f"database: {len(db_issues)} collision(s), {evidence_rows} evidence row(s)")
    for problem in problems:
        print(f"ISSUE {problem}")
    return 0 if report.ok and not problems else 1


if __name__ == "__main__":
    sys.exit(main())
