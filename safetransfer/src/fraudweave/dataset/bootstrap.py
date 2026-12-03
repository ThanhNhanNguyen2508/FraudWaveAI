"""Build a SafeTransfer database from the encrypted data bundle (T-35a, D-126).

Two modes. The default one only reads: it decrypts and checks the bundle in memory and looks at the
database in a READ ONLY transaction; it creates no table and writes no file. `apply` then migrates
to the head revision, loads the synthetic seed and both approved datasets in one transaction (all
or nothing), and verifies counts, recipient-key parity with this environment's FW_HMAC_KEY and
that a second import would change nothing. Decrypted files exist only while the import runs.

Nothing here prints account numbers, keys, URLs or paths: messages are counts and record ids.
"""

import json
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import normalize_account_number
from fraudweave.dataset import bundle
from fraudweave.dataset.approval import Approval, load_approval, parse_approval
from fraudweave.dataset.handoff import DatasetError, load_handoff
from fraudweave.dataset.importer import ImportPlan, apply_plan, build_import_plan
from fraudweave.dataset.public_warnings import (
    WarningPlan,
    apply_warning_plan,
    build_warning_plan,
    load_warning_approval,
    load_warning_dataset,
)
from fraudweave.dataset.validate import validate_handoff
from fraudweave.evidence.lifecycle import HISTORY_WINDOW
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.storage.db import to_sqlalchemy_url
from fraudweave.storage.models import Evidence, Org, OrgOfficialAccount
from fraudweave.storage.seed import SeedBundle, apply_seed, load_seed

T34_DIR = "t34/handoff/"
T34_APPROVAL = "t34/approval.json"
T43_DIR = "t43/staging/"
T43_APPROVAL = "t43/approval.json"
SOURCE_MANIFEST = "manifest.json"

Report = Callable[[str], None]


class BootstrapError(RuntimeError):
    """A check failed. The message holds counts and record ids only."""


@dataclass(frozen=True)
class Datasets:
    """What the verified bundle contains, still only in memory."""

    files: Mapping[str, bytes]
    t34_version: str
    t43_version: str
    t34_approved: frozenset[str]
    t43_approved: frozenset[str]


def _json(files: Mapping[str, bytes], name: str):
    try:
        return json.loads(files[name].decode("utf-8-sig"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
        raise BootstrapError(f"the bundle lacks a readable {name}") from None


def _check_dataset(files: Mapping[str, bytes], prefix: str) -> str:
    """The dataset inside the bundle still matches its own manifest, byte for byte."""
    manifest = _json(files, prefix + SOURCE_MANIFEST)
    listed = manifest.get("files_sha256") if isinstance(manifest, dict) else None
    if not isinstance(listed, dict) or not listed:
        raise BootstrapError(f"{prefix}manifest.json lists no files")
    present = {n.removeprefix(prefix) for n in files if n.startswith(prefix)} - {SOURCE_MANIFEST}
    if present != set(listed):
        raise BootstrapError(f"{prefix} does not hold exactly the files its manifest lists")
    changed = sum(
        bundle.sha256_hex(files[prefix + name]) != str(digest).lower()
        for name, digest in listed.items()
    )
    if changed:
        raise BootstrapError(f"{prefix} has {changed} file(s) that differ from its manifest")
    return str(manifest.get("dataset_version", ""))


def _approval(files: Mapping[str, bytes], name: str, version: str) -> Approval:
    try:
        approval = parse_approval(_json(files, name))
    except DatasetError as exc:
        raise BootstrapError(f"{name}: {exc}") from None
    if approval.dataset_version != version or not approval.records:
        raise BootstrapError(f"{name} does not approve this dataset version")
    return approval


def check_content(files: Mapping[str, bytes], public_manifest: Mapping) -> Datasets:
    """Checksums, approval binding and the public manifest's claims, all in memory."""
    t34_version = _check_dataset(files, T34_DIR)
    t43_version = _check_dataset(files, T43_DIR)
    t34 = _approval(files, T34_APPROVAL, t34_version)
    t43 = _approval(files, T43_APPROVAL, t43_version)
    claimed = public_manifest.get("datasets", {})
    for key, prefix, approval_name, approval in (
        ("t34", T34_DIR, T34_APPROVAL, t34),
        ("t43", T43_DIR, T43_APPROVAL, t43),
    ):
        entry = claimed.get(key, {})
        if (
            entry.get("manifest_sha256") != bundle.sha256_hex(files[prefix + SOURCE_MANIFEST])
            or entry.get("approval_sha256") != bundle.sha256_hex(files[approval_name])
            or entry.get("approved_records") != len(approval.records)
        ):
            raise BootstrapError(f"the public manifest does not describe the {key} content")
    return Datasets(files, t34_version, t43_version, t34.record_ids, t43.record_ids)


def open_datasets(archive: Path, passphrase: str) -> Datasets:
    manifest, payload = bundle.read_bundle(archive)
    return check_content(bundle.open_payload(payload, passphrase), manifest)


@dataclass(frozen=True)
class Plans:
    seed: SeedBundle
    registry: ImportPlan
    warnings: WarningPlan
    registry_keys: frozenset[str]
    warning_keys: frozenset[str]


def build_plans(
    datasets: Datasets, workdir: Path, seed_dir: Path, hmac_key: bytes, now: datetime
) -> Plans:
    """Extract into `workdir`, run the existing loaders and importers' planners, remove it."""
    if workdir.exists() and any(workdir.iterdir()):
        raise BootstrapError("the working directory is not empty")
    seed = load_seed(seed_dir)
    try:
        bundle.extract(datasets.files, workdir)
        handoff = load_handoff(workdir / T34_DIR)
        approval = load_approval(handoff, _json(datasets.files, T34_APPROVAL))
        seed_orgs = [(o.org_id, o.name, o.aliases) for o in seed.orgs]
        report = validate_handoff(handoff, hmac_key, seed_orgs)
        registry = build_import_plan(handoff, report, approval, hmac_key)
        warning_set = load_warning_dataset(workdir / T43_DIR)
        warning_approval = load_warning_approval(warning_set, _json(datasets.files, T43_APPROVAL))
        warnings = build_warning_plan(warning_set, warning_approval, hmac_key, now)

        # Recomputed from the source records, independently of the planners, for the parity check.
        def key_of(record) -> str:
            account = normalize_account_number(record.account_number)
            return recipient_key(record.bank_bin, account, hmac_key)

        registry_keys = frozenset(
            key_of(r) for r in handoff.records if r.record_id in datasets.t34_approved
        )
        warning_keys = frozenset(
            key_of(r) for r in warning_set.records if r.record_id in datasets.t43_approved
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return Plans(seed, registry, warnings, registry_keys, warning_keys)


def head_revision(config: Config) -> str:
    return ScriptDirectory.from_config(config).get_current_head() or ""


def alembic_config(repo_root: Path, database_url: str) -> Config:
    config = Config(str(repo_root / "alembic.ini"))
    config.set_main_option("script_location", str(repo_root / "migrations"))
    config.set_main_option("sqlalchemy.url", to_sqlalchemy_url(database_url).replace("%", "%%"))
    return config


def schema_state(engine: Engine) -> str | None:
    """None for an empty database, else the Alembic revision. Refuses someone else's tables."""
    with engine.connect() as connection:
        connection.execute(text("SET TRANSACTION READ ONLY"))
        tables = set(
            connection.execute(
                text("SELECT table_name FROM information_schema.tables WHERE table_schema='public'")
            ).scalars()
        )
        if not tables:
            return None
        if "alembic_version" not in tables:
            raise BootstrapError("the database holds tables that are not from this project")
        return connection.execute(text("SELECT version_num FROM alembic_version")).scalar() or ""


def check_target(engine: Engine, plans: Plans, hmac_key: bytes, head: str) -> str | None:
    """Only an empty database, or one this bundle and key built, may be written."""
    revision = schema_state(engine)
    if revision is None:
        return None
    with Session(engine) as session:
        session.execute(text("SET TRANSACTION READ ONLY"))
        if revision != head:
            rows = sum(
                session.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
                for table in ("orgs", "evidence")
            )
            if rows:
                raise BootstrapError("the database holds data on an older schema")
            return revision
        seed_orgs = {o.org_id for o in plans.seed.orgs}
        planned_orgs = {o.org_id for o in plans.registry.orgs}
        strangers = [
            org_id
            for org_id, synthetic in session.execute(select(Org.org_id, Org.is_synthetic))
            if org_id not in (seed_orgs if synthetic else planned_orgs)
        ]
        real_keys = set(
            session.scalars(
                select(OrgOfficialAccount.recipient_key)
                .join(Org, Org.org_id == OrgOfficialAccount.org_id)
                .where(Org.is_synthetic.is_(False))
            )
        )
        seed_keys = {_seed_key(item, hmac_key) for item in plans.seed.evidence}
        planned = {r.recipient_key for r in plans.warnings.rows}
        foreign_evidence = sum(
            key not in (seed_keys if synthetic else planned)
            for key, synthetic in session.execute(
                select(Evidence.indicator_key, Evidence.is_synthetic)
            )
        )
    if strangers or real_keys - plans.registry_keys or foreign_evidence:
        raise BootstrapError(
            "the database holds rows that this bundle and FW_HMAC_KEY did not create: "
            f"orgs={len(strangers)} accounts={len(real_keys - plans.registry_keys)} "
            f"evidence={foreign_evidence}"
        )
    return revision


def _seed_key(item, hmac_key: bytes) -> str:
    from fraudweave.common.banks import resolve_bank

    account = normalize_account_number(item.account_no)
    return recipient_key(resolve_bank(item.bank).bank_bin, account, hmac_key)


def load_data(engine: Engine, plans: Plans, hmac_key: bytes, now: datetime) -> None:
    """Seed and both imports in one transaction: a failure leaves only the empty schema."""
    with Session(engine) as session, session.begin():
        apply_seed(session, plans.seed, hmac_key, now=now)
        session.flush()
        apply_plan(session, plans.registry, write=True)
        session.flush()
        apply_warning_plan(session, plans.warnings, write=True)


def verify(engine: Engine, plans: Plans, head: str, now: datetime, report: Report) -> None:
    """Counts, recipient-key parity and idempotency; raises on the first set of mismatches."""
    version = plans.warnings.dataset_version
    with Session(engine) as session:
        session.execute(text("SET TRANSACTION READ ONLY"))

        def count(model, *where) -> int:
            return session.scalar(select(func.count()).select_from(model).where(*where)) or 0

        from_dataset = Evidence.dataset_id == version
        actual = {
            "real_orgs": count(Org, Org.is_synthetic.is_(False)),
            "real_official_accounts": len(
                list(
                    session.scalars(
                        select(OrgOfficialAccount.recipient_key)
                        .join(Org, Org.org_id == OrgOfficialAccount.org_id)
                        .where(Org.is_synthetic.is_(False))
                    )
                )
            ),
            "synthetic_orgs": count(Org, Org.is_synthetic.is_(True)),
            "warning_evidence": count(Evidence, from_dataset),
            "synthetic_evidence": count(Evidence, Evidence.is_synthetic.is_(True)),
            "evidence_total": count(Evidence),
        }
        expected = {
            "real_orgs": len(plans.registry.orgs),
            "real_official_accounts": len(plans.registry.accounts),
            "synthetic_orgs": len(plans.seed.orgs),
            "warning_evidence": len(plans.warnings.rows),
            "synthetic_evidence": len(plans.seed.evidence),
            "evidence_total": len(plans.warnings.rows) + len(plans.seed.evidence),
        }
        approved_ids = {i for row in plans.warnings.rows for i in row.merged_record_ids}
        unapproved = [
            i
            for i in session.scalars(select(Evidence.dataset_record_id).where(from_dataset))
            if i not in approved_ids
        ]
        active = count(Evidence, from_dataset, Evidence.expires_at > now)
        historical = count(
            Evidence,
            from_dataset,
            Evidence.expires_at <= now,
            Evidence.expires_at > now - HISTORY_WINDOW,
        )
        revision = session.execute(text("SELECT version_num FROM alembic_version")).scalar()
        official = set(
            session.scalars(
                select(OrgOfficialAccount.recipient_key)
                .join(Org, Org.org_id == OrgOfficialAccount.org_id)
                .where(Org.is_synthetic.is_(False))
            )
        )
        warned = set(session.scalars(select(Evidence.indicator_key).where(from_dataset)))
    report(f"alembic={revision} policy={POLICY_VERSION}")
    report(" ".join(f"{name}={value}" for name, value in actual.items()))
    report(f"warnings active={active} historical={historical} (at {now.date().isoformat()})")
    wrong = [f"{k}={actual[k]} expected {v}" for k, v in expected.items() if actual[k] != v]
    if revision != head:
        wrong.append("alembic revision is not the head")
    if unapproved:
        wrong.append(f"{len(unapproved)} evidence row(s) from unapproved records")
    if wrong:
        raise BootstrapError("verification failed: " + "; ".join(wrong))
    matched = len(official & plans.registry_keys) + len(warned & plans.warning_keys)
    total = len(plans.registry_keys) + len(plans.warning_keys)
    report(f"recipient_key parity={matched}/{total}")
    if official != plans.registry_keys or warned != plans.warning_keys:
        raise BootstrapError("recipient keys in the database differ from this FW_HMAC_KEY")
    with Session(engine) as session:
        try:
            registry = apply_plan(session, plans.registry, write=False)
            warnings = apply_warning_plan(session, plans.warnings, write=False)
        finally:
            session.rollback()
    report(
        f"re-import: orgs new={registry.orgs_created} accounts new={registry.accounts_created} "
        f"warnings new={warnings.new} unchanged={warnings.unchanged} conflict={warnings.conflict}"
    )
    if registry.orgs_created or registry.accounts_created or warnings.new or warnings.conflict:
        raise BootstrapError("a second import would change the database")


def run(
    *,
    archive: Path,
    passphrase: str,
    database_url: str,
    hmac_key: bytes,
    repo_root: Path,
    workdir: Path,
    engine: Engine,
    apply: bool,
    report: Report,
    now: datetime | None = None,
) -> None:
    moment = now or datetime.now(UTC)
    datasets = open_datasets(archive, passphrase)  # every bundle failure happens before the DB
    report(
        f"bundle ok: registry {datasets.t34_version} approved={len(datasets.t34_approved)}; "
        f"warnings {datasets.t43_version} approved={len(datasets.t43_approved)}"
    )
    config = alembic_config(repo_root, database_url)
    head = head_revision(config)
    if not apply:
        revision = schema_state(engine)
        report(f"database schema: {revision or 'empty'} (head is {head})")
        report("DRY RUN: nothing was written. Run again with --apply.")
        return
    plans = build_plans(datasets, workdir, repo_root / "data" / "seed", hmac_key, moment)
    revision = check_target(engine, plans, hmac_key, head)
    if revision != head:
        command.upgrade(config, "head")
    load_data(engine, plans, hmac_key, moment)
    verify(engine, plans, head, moment, report)
    report("APPLIED and verified.")
