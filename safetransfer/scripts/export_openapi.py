"""Generate contracts/openapi.json from the FastAPI app (Pydantic models are the source).

Usage:
    uv run python scripts/export_openapi.py            # write contracts/openapi.json
    uv run python scripts/export_openapi.py --check    # exit 1 if the file is stale
"""

import argparse
import json
import sys
from pathlib import Path

from fraudweave.api.main import create_app

DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "contracts" / "openapi.json"


def render() -> str:
    """Stable text: sorted keys, 2-space indent, trailing newline, so regeneration is a no-op."""
    return json.dumps(create_app().openapi(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="do not write; fail if stale")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    expected = render()
    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else None
        if current != expected:
            print(f"{args.output} is stale; run scripts/export_openapi.py", file=sys.stderr)
            return 1
        print(f"{args.output} is up to date")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(expected, encoding="utf-8", newline="\n")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
