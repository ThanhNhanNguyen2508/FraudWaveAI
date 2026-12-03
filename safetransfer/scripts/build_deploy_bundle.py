"""Build FraudWave_Deployment_Data.zip from the approved staging directories (T-35a). TV3 runs it.

Usage:
    uv run --extra deploy python scripts/build_deploy_bundle.py \
        --t34-staging DIR --t34-approval FILE --t43-staging DIR --t43-approval FILE [--out FILE]

The passphrase (20+ characters) is typed twice at a prompt (or read from FW_DATA_BUNDLE_KEY);
it is never a command-line argument and is not stored anywhere. Dataset files are copied byte for
byte into the encrypted payload, so the approvals stay bound to them. Before writing, the content
is checked with the same loaders the importers use; after writing, the archive is opened again.
Prints counts and checksums only.
"""

import argparse
import getpass
import json
import os
import secrets
import sys
from datetime import UTC, datetime
from pathlib import Path

from fraudweave.common.banks import load_bank_table
from fraudweave.dataset import bootstrap, bundle
from fraudweave.dataset.handoff import DatasetError, load_handoff
from fraudweave.dataset.importer import ImportRefusedError
from fraudweave.dataset.public_warnings import load_warning_dataset
from fraudweave.safetransfer.policy import POLICY_VERSION

ROOT = Path(__file__).resolve().parents[1]
KEY_ENV = "FW_DATA_BUNDLE_KEY"
# The accepted baseline (D-125, D-127). `--allow-any-counts` is for synthetic test datasets.
BASELINE = {"orgs": 40, "accounts": 67, "warnings": 69}
SEED_DIR = ROOT / "data" / "seed"
BANK_FILE = ROOT / "src" / "fraudweave" / "common" / "data" / "bank_aliases.json"

README = """# FraudWave Deployment Data

Dữ liệu để dựng database SafeTransfer. **Không chứa dữ liệu thật ở dạng đọc được.**

- `DATA_MANIFEST.json`: version dataset, số đếm kỳ vọng, checksum.
- `payload.bin`: dataset T-34 (registry tổ chức) và T-43 (cảnh báo công khai) cùng file approval,
  mã hoá AES-256-GCM, khoá dẫn xuất bằng scrypt từ passphrase.

Passphrase do TV3 gửi qua kênh riêng. Không ghi nó vào Git, chat nhóm, file log hay command line.

Cách dùng: xem `README_DEPLOY.md` (mục bootstrap). Tóm tắt:

    docker compose --profile local-db --profile bootstrap run --rm bootstrap          # dry run
    docker compose --profile local-db --profile bootstrap run --rm bootstrap --apply

Cảnh báo công khai không phải kết luận pháp lý về chủ tài khoản. Việc duyệt import không phải
là duyệt phân phối lại: không chuyển tiếp archive hay dữ liệu đã giải mã cho bên thứ ba.
"""


def _tree(source: Path, prefix: str, listed: list[str]) -> dict[str, bytes]:
    names = [bootstrap.SOURCE_MANIFEST, *listed]
    return {prefix + name: (source / name).read_bytes() for name in names}


def collect(args: argparse.Namespace) -> tuple[dict[str, bytes], dict]:
    """The files to encrypt and the public manifest describing them."""
    handoff = load_handoff(args.t34_staging)  # verifies every checksum, refuses stray files
    warnings = load_warning_dataset(args.t43_staging)
    files = {
        **_tree(args.t34_staging, bootstrap.T34_DIR, list(handoff.manifest.files_sha256)),
        **_tree(args.t43_staging, bootstrap.T43_DIR, list(warnings.manifest.files_sha256)),
        bootstrap.T34_APPROVAL: args.t34_approval.read_bytes(),
        bootstrap.T43_APPROVAL: args.t43_approval.read_bytes(),
    }
    datasets = {}
    for key, prefix, approval_name, source in (
        ("t34", bootstrap.T34_DIR, bootstrap.T34_APPROVAL, args.t34_approval),
        ("t43", bootstrap.T43_DIR, bootstrap.T43_APPROVAL, args.t43_approval),
    ):
        approval = json.loads(files[approval_name].decode("utf-8-sig"))
        datasets[key] = {
            "dataset_version": approval.get("dataset_version"),
            "manifest_sha256": bundle.sha256_hex(files[prefix + bootstrap.SOURCE_MANIFEST]),
            "approval_file": source.name,
            "approval_sha256": bundle.sha256_hex(files[approval_name]),
            "approved_records": len(approval.get("records", [])),
        }
    seed_files = sorted(SEED_DIR.glob("*.json"))
    manifest = {
        "format_version": bundle.FORMAT_VERSION,
        "built_at": datetime.now(UTC).date().isoformat(),
        "policy_version": POLICY_VERSION,
        "alembic_head": "0003",
        "encryption": {
            "cipher": "AES-256-GCM",
            "kdf": "scrypt",
            "n": bundle.SCRYPT_N,
            "r": bundle.SCRYPT_R,
            "p": bundle.SCRYPT_P,
        },
        "datasets": datasets,
        "bank_registry": {
            "version": json.loads(BANK_FILE.read_text("utf-8"))["snapshot"]["version"],
            "supported_banks": len(load_bank_table().banks),
            "sha256_lf": bundle.sha256_hex(BANK_FILE.read_bytes().replace(b"\r\n", b"\n")),
        },
        "seed_sha256_lf": {
            p.name: bundle.sha256_hex(p.read_bytes().replace(b"\r\n", b"\n")) for p in seed_files
        },
    }
    return files, manifest


def _passphrase() -> str:
    value = os.environ.get(KEY_ENV, "")
    if value:
        return value
    value = getpass.getpass("New bundle passphrase (20+ characters): ")
    if value != getpass.getpass("Repeat it: "):
        raise bundle.BundleError("the two passphrases differ")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    for name in ("--t34-staging", "--t34-approval", "--t43-staging", "--t43-approval"):
        parser.add_argument(name, type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "FraudWave_Deployment_Data.zip")
    parser.add_argument("--allow-any-counts", action="store_true", help="synthetic tests only")
    args = parser.parse_args(argv)

    try:
        files, manifest = collect(args)
        datasets = bootstrap.check_content(files, manifest)
        # Run the importers' planners once with a throwaway key: proves the content imports.
        workdir = ROOT / "data" / "local" / "bundle-build"
        plans = bootstrap.build_plans(
            datasets, workdir, SEED_DIR, secrets.token_bytes(32).hex().encode(), datetime.now(UTC)
        )
        counts = {
            "orgs": len(plans.registry.orgs),
            "accounts": len(plans.registry.accounts),
            "warnings": len(plans.warnings.rows),
        }
        if counts != BASELINE and not args.allow_any_counts:
            raise bootstrap.BootstrapError(f"counts {counts} differ from the baseline {BASELINE}")
        manifest["expected_counts"] = {
            "real_orgs": counts["orgs"],
            "real_official_accounts": counts["accounts"],
            "warning_evidence": counts["warnings"],
            "synthetic_orgs": len(plans.seed.orgs),
            "synthetic_evidence": len(plans.seed.evidence),
            "evidence_total": counts["warnings"] + len(plans.seed.evidence),
        }
        passphrase = _passphrase()
        bundle.write_bundle(args.out, README, manifest, bundle.seal(files, passphrase))
        reopened = bootstrap.open_datasets(args.out, passphrase)
        if dict(reopened.files) != files:
            raise bootstrap.BootstrapError("the reopened archive differs from the source files")
    except (
        bundle.BundleError,
        bootstrap.BootstrapError,
        DatasetError,
        ImportRefusedError,
    ) as exc:
        print(f"FAILED {type(exc).__name__}: {exc}")
        return 1
    except (OSError, ValueError) as exc:
        print(f"FAILED unreadable input ({type(exc).__name__})")
        return 1
    print(
        f"written: files={len(files)} orgs={counts['orgs']} accounts={counts['accounts']} "
        f"warnings={counts['warnings']} bytes={args.out.stat().st_size}"
    )
    print(f"sha256={bundle.sha256_hex(args.out.read_bytes())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
