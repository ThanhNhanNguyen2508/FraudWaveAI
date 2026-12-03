"""Build the SafeTransfer database from the encrypted data bundle (T-35a). Dry run by default.

Usage (needs DATABASE_URL, FW_HMAC_KEY and the bundle passphrase):
    uv run --extra deploy python scripts/deploy_bootstrap.py [--data FILE] [--apply]

`--data` defaults to FW_DATA_BUNDLE, else FraudWave_Deployment_Data.zip next to this project.
The passphrase comes from FW_DATA_BUNDLE_KEY or an interactive prompt, never from the command
line. Prints counts and record ids only.
Exit codes: 0 done, 1 a check failed, 2 missing configuration or wrong passphrase.
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from fraudweave.common.hashing import InvalidHmacKeyError, hmac_key_from_env
from fraudweave.dataset import bootstrap
from fraudweave.dataset.bundle import BundleError
from fraudweave.dataset.handoff import DatasetError
from fraudweave.dataset.importer import ImportConflictError, ImportRefusedError
from fraudweave.storage.db import DatabaseUrlError, database_url_from_env, make_engine
from fraudweave.storage.seed import SeedConflictError

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_ENV = "FW_DATA_BUNDLE"
BUNDLE_KEY_ENV = "FW_DATA_BUNDLE_KEY"
DEFAULT_BUNDLE = ROOT / "FraudWave_Deployment_Data.zip"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--data", type=Path)
    parser.add_argument("--workdir", type=Path, default=ROOT / "data" / "local" / "deploy")
    parser.add_argument("--apply", action="store_true", help="write (default: dry run)")
    args = parser.parse_args(argv)
    archive = args.data or Path(os.environ.get(BUNDLE_ENV, "").strip() or DEFAULT_BUNDLE)

    try:
        database_url = database_url_from_env()
        hmac_key = hmac_key_from_env()
    except (DatabaseUrlError, InvalidHmacKeyError):
        print("ERROR missing configuration: DATABASE_URL and FW_HMAC_KEY (32+ characters)")
        return 2
    if not archive.is_file():
        print("ERROR missing configuration: the data bundle was not found")
        return 2
    passphrase = os.environ.get(BUNDLE_KEY_ENV, "") or getpass.getpass("Data bundle passphrase: ")

    engine = make_engine(database_url)
    try:
        bootstrap.run(
            archive=archive,
            passphrase=passphrase,
            database_url=database_url,
            hmac_key=hmac_key,
            repo_root=ROOT,
            workdir=args.workdir,
            engine=engine,
            apply=args.apply,
            report=print,
        )
    except BundleError as exc:
        print(f"ERROR bundle: {exc} (database not touched)")
        return 2
    except (
        bootstrap.BootstrapError,
        DatasetError,
        ImportRefusedError,
        ImportConflictError,
        SeedConflictError,
    ) as exc:
        print(f"FAILED {type(exc).__name__}: {exc}")
        return 1
    except SQLAlchemyError as exc:
        # The exception text can hold bound parameters (recipient keys): name the type only.
        print(f"ERROR database unavailable ({type(exc).__name__})")
        return 1
    except OSError as exc:
        print(f"ERROR cannot use the working directory or archive ({type(exc).__name__})")
        return 1
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
