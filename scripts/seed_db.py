"""Load the synthetic seed data (data/seed/*.json) into the database; safe to run repeatedly.

Usage (needs DATABASE_URL and FW_HMAC_KEY in the environment, after `alembic upgrade head`):
    uv run python scripts/seed_db.py [--seed-dir data/seed]

Prints record counts only: never keys, account numbers or the database URL.
"""

import argparse
import sys
from pathlib import Path

from fraudweave.common.hashing import hmac_key_from_env
from fraudweave.storage.db import make_engine, make_session_factory
from fraudweave.storage.seed import apply_seed, load_seed

DEFAULT_SEED_DIR = Path(__file__).resolve().parents[1] / "data" / "seed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed-dir", type=Path, default=DEFAULT_SEED_DIR)
    args = parser.parse_args(argv)

    bundle = load_seed(args.seed_dir)
    hmac_key = hmac_key_from_env()
    engine = make_engine()
    with make_session_factory(engine)() as session, session.begin():
        counts = apply_seed(session, bundle, hmac_key)
    engine.dispose()
    print("seeded " + ", ".join(f"{name}={count}" for name, count in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
