"""Write FREEZE.json for the eval set once TV3 has adjudicated the labels (T-24, D-069).

    uv run python scripts/freeze_eval.py --decision D-069 \
        --instant 2026-12-01T00:00:00+07:00 --spec-revision <HARNESS commit of SPEC.md>

Records the SHA-256 of every file in `contracts/fixtures/eval/`, the policy version, the fixed
evaluation instant and the seed ages. Refuses to overwrite an existing freeze. Changing a frozen
label needs a decision entry and a new revision (D-071): copy the current labels.json and
FREEZE.json unchanged into `contracts/fixtures/eval_history/rN-<decision>/`, record the change in
labels.json (`revision`, `changes`), remove the old FREEZE.json, then run this script with
`--revision N+1 --supersedes contracts/fixtures/eval_history/rN-<decision>/FREEZE.json`.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from fraudweave.eval.dataset import (
    EVAL_DIR,
    EVAL_HISTORY_DIR,
    FREEZE_FILE,
    Freeze,
    freeze_record,
    load_eval_set,
    sha256,
)


def _spec_file(item: str) -> tuple[str, str]:
    name, separator, digest = item.partition("=")
    if not separator or not name or len(digest) != 64:
        raise SystemExit(f"--spec-file must look like NAME=<64 hex digits>, got {item!r}")
    return name, digest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Freeze the adjudicated eval set.")
    parser.add_argument("--decision", required=True, help="decision id, e.g. D-069")
    parser.add_argument("--instant", required=True, type=datetime.fromisoformat)
    parser.add_argument("--spec-revision", required=True, help="HARNESS commit of the spec")
    parser.add_argument(
        "--spec-file",
        action="append",
        required=True,
        metavar="NAME=SHA256",
        help="SHA-256 of the git blob at that commit: `git show REV:PATH | sha256sum` "
        "(repeat for SPEC.md and context/decisions.md)",
    )
    parser.add_argument("--product-revision", required=True, help="REPO commit (baseline)")
    parser.add_argument("--revision", type=int, default=1, help="freeze revision (1 = first)")
    parser.add_argument(
        "--supersedes",
        type=Path,
        help="the previous FREEZE.json, already copied into contracts/fixtures/eval_history/",
    )
    args = parser.parse_args(argv)
    supersedes = None
    if args.revision == 1 and args.supersedes is not None:
        print("revision 1 supersedes nothing; drop --supersedes", file=sys.stderr)
        return 2
    if args.revision > 1:
        previous = args.supersedes
        if previous is None or not previous.resolve().is_relative_to(EVAL_HISTORY_DIR.resolve()):
            print("a later revision needs --supersedes inside eval_history/", file=sys.stderr)
            return 2
        old = Freeze.model_validate(json.loads(previous.read_text(encoding="utf-8")))
        if old.revision != args.revision - 1:
            print(
                f"--supersedes is revision {old.revision}, expected {args.revision - 1}",
                file=sys.stderr,
            )
            return 2
        supersedes = sha256(previous)
    path = EVAL_DIR / FREEZE_FILE
    if path.exists():
        print(f"{FREEZE_FILE} already exists; refusing to overwrite a freeze", file=sys.stderr)
        return 2
    if not (EVAL_DIR / "labels.json").is_file():
        print("labels.json is missing: adjudicate the labels first", file=sys.stderr)
        return 2
    crlf = [p.name for p in EVAL_DIR.rglob("*") if p.is_file() and b"\r" in p.read_bytes()]
    if crlf:  # .gitattributes stores these as LF: a CRLF hash would never match a checkout
        print(f"files with CRLF line endings: {crlf}", file=sys.stderr)
        return 2
    record = freeze_record(
        EVAL_DIR,
        decision=args.decision,
        evaluation_instant=args.instant,
        spec_revision=args.spec_revision,
        spec_files=dict(_spec_file(item) for item in args.spec_file),
        product_revision=args.product_revision,
        frozen_at=datetime.now(UTC).isoformat(timespec="seconds"),
        revision=args.revision,
        supersedes=supersedes,
    )
    path.write_bytes((record.model_dump_json(indent=2) + "\n").encode("utf-8"))  # LF, not CRLF
    try:
        load_eval_set()  # the new freeze, labels and design must load together
    except Exception:
        path.unlink()  # never leave behind a freeze that does not load
        raise
    print(f"wrote {FREEZE_FILE}: {len(record.files)} files, policy {record.policy_version}")
    print(json.dumps({"evaluation_instant": record.evaluation_instant.isoformat()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
