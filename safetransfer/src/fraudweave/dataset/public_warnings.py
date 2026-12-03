"""Import approved public-warning records into the Evidence Store (T-43, D-122).

Same two stages as the registry importer:
- `load_warning_dataset` verifies the staging directory against its manifest and parses
  `warning_records.json`; `build_warning_plan` is pure (approval checks, scam type mapping,
  merge of records that share an account and a scam type, recipient keys).
- `apply_warning_plan` checks the plan against the database in the caller's transaction and, if
  `write`, inserts what is missing. An identical row is "unchanged"; a row that differs in any
  way (from the API, retracted, another record or date) is a conflict and nothing is written.
  It never updates, retracts or deletes, and never touches the merge or revive rules of
  `evidence/ingestion.py`.

Privacy: account numbers and URLs stay in memory, are excluded from every `repr`, and never
appear in an error message or in the result (counts and record ids only).
"""

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from fraudweave.common.banks import UnknownBankError, bank_by_bin
from fraudweave.common.normalize import (
    InvalidRecipientError,
    build_recipient,
    normalize_account_number,
)
from fraudweave.common.urls import is_acceptable_public_url
from fraudweave.dataset.approval import Approval, parse_approval
from fraudweave.dataset.handoff import (
    MANIFEST_FILE,
    DatasetError,
    parse_model,
    read_json,
    verify_checksums,
)
from fraudweave.dataset.importer import ImportConflictError, ImportRefusedError
from fraudweave.evidence.lifecycle import HISTORY_WINDOW, VERIFIED_TTL
from fraudweave.storage.models import Evidence
from fraudweave.storage.seed import SYNTHETIC_ACCOUNT_PREFIX

RECORDS_FILE = "warning_records.json"
RECORD_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
MAX_DATASET_VERSION = 64  # evidence.dataset_id is String(64)

# D-122 Q9: dataset category -> contract scam type. Anything not listed is refused, never guessed.
SCAM_TYPE_MAP: Mapping[str, str] = {
    "charity_impersonation": "fake_fundraising",
    "investment_fraud": "investment",
    "purchase_deposit_fraud": "other",
    "online_shopping_fraud": "other",
    "service_payment_fraud": "other",
    "online_prize_fraud": "other",
}


class _StagingModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class WarningManifest(_StagingModel):
    dataset_version: StrictStr
    status: Literal["candidate_not_approved"]
    extracted_on: StrictStr
    source: dict[str, Any]
    record_count: StrictInt
    unique_pairs: StrictInt
    files_sha256: dict[str, StrictStr]


class WarningRecord(_StagingModel):
    record_id: StrictStr
    group: StrictStr = Field(pattern=r"^F\d\d$")
    bank_label: StrictStr
    bank_bin: StrictStr
    account_number: StrictStr = Field(repr=False)
    published_on: date
    authority: StrictStr
    publisher: StrictStr | None
    official_notice: StrictStr | None
    scam_category_candidate: StrictStr
    source_urls: list[StrictStr] = Field(repr=False)
    import_target: Literal["evidence", "staging_only"]
    approval_status: Literal["pending"]
    bank_resolved: StrictBool
    bank_resolution: StrictStr | None
    account_valid: StrictBool

    @field_validator("published_on", mode="before")
    @classmethod
    def _iso_date_text(cls, value: object) -> object:
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError("published_on must be YYYY-MM-DD")
        return value


@dataclass(frozen=True)
class WarningDataset:
    root: Path
    manifest: WarningManifest
    records: tuple[WarningRecord, ...]

    def __repr__(self) -> str:  # never print the staging path or any record content
        version = self.manifest.dataset_version
        return f"WarningDataset(version={version!r}, records={len(self.records)})"


def load_warning_dataset(root: Path) -> WarningDataset:
    """Verify every checksum in the manifest, then parse the records file."""
    if not root.is_dir():
        raise DatasetError("staging directory does not exist")
    manifest: WarningManifest = parse_model(
        WarningManifest, read_json(root, MANIFEST_FILE), MANIFEST_FILE
    )
    verify_checksums(root, manifest.files_sha256)
    if len(manifest.dataset_version) > MAX_DATASET_VERSION:
        raise DatasetError("dataset_version is longer than the evidence column allows")
    if RECORDS_FILE not in manifest.files_sha256:
        raise DatasetError(f"manifest does not list {RECORDS_FILE}")
    records: tuple[WarningRecord, ...] = tuple(
        parse_model(list[WarningRecord], read_json(root, RECORDS_FILE), RECORDS_FILE)
    )
    ids = [r.record_id for r in records]
    if len(ids) != len(set(ids)):
        raise DatasetError("a record_id appears twice")
    if any(not RECORD_ID_RE.fullmatch(i) for i in ids):
        raise DatasetError("a record_id has an unexpected format")
    if manifest.record_count != len(records):
        raise DatasetError("manifest record_count does not match the records file")
    return WarningDataset(root=root, manifest=manifest, records=records)


def load_warning_approval(dataset: WarningDataset, data: Any) -> Approval:
    """Parse the approval (already read JSON) and tie it to this dataset version."""
    approval = parse_approval(data)
    if approval.dataset_version != dataset.manifest.dataset_version:
        raise DatasetError("approval is for a different dataset version")
    return approval


@dataclass(frozen=True)
class EvidenceRow:
    recipient_key: str = field(repr=False)
    account_masked: str = field(repr=False)
    scam_type: str
    source_url: str = field(repr=False)
    first_seen: datetime
    last_seen: datetime
    expires_at: datetime
    dataset_id: str
    dataset_record_id: str
    authority: str
    published_on: date
    merged_record_ids: tuple[str, ...]


@dataclass(frozen=True)
class WarningPlan:
    dataset_version: str
    rows: tuple[EvidenceRow, ...]
    unapproved: int
    now: datetime

    @property
    def merged(self) -> int:
        """Approved records that were folded into another row of the same account and type."""
        return sum(len(r.merged_record_ids) for r in self.rows) - len(self.rows)

    def bucket_counts(self) -> dict[str, int]:
        """Rows by lifetime at `now`: still active, history (policy rule 3b) or past the window."""
        counts = {"active": 0, "historical": 0, "beyond_window": 0}
        for row in self.rows:
            if row.expires_at > self.now:
                counts["active"] += 1
            elif row.expires_at > self.now - HISTORY_WINDOW:
                counts["historical"] += 1
            else:
                counts["beyond_window"] += 1
        return counts


@dataclass
class WarningImportResult:
    new: int = 0
    unchanged: int = 0
    conflict: int = 0
    unapproved: int = 0
    merged: int = 0
    active: int = 0
    historical: int = 0
    beyond_window: int = 0
    written: bool = False
    conflict_record_ids: tuple[str, ...] = ()


def _midnight_utc(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC)


@dataclass(frozen=True)
class _Prepared:
    record: WarningRecord
    recipient_key: str = field(repr=False)
    account_masked: str = field(repr=False)
    scam_type: str
    source_url: str = field(repr=False)


def _prepare(record: WarningRecord, hmac_key: bytes, now: datetime) -> _Prepared:
    rid = record.record_id
    if record.group == "F09" or record.import_target != "evidence":
        # F09 is never imported, whatever import_target says (hard rule). The plan already refuses
        # staging-only records by name; this is the same check as a second line of defence.
        raise ImportRefusedError(f"{rid}: record is staging only and cannot be imported")
    if not record.bank_resolved or not record.account_valid:
        raise ImportRefusedError(f"{rid}: bank or account was not resolved in the dataset")
    scam_type = SCAM_TYPE_MAP.get(record.scam_category_candidate)
    if scam_type is None:
        raise ImportRefusedError(f"{rid}: scam category has no mapping")
    try:
        bank = bank_by_bin(record.bank_bin)
        account = normalize_account_number(record.account_number)
    except (UnknownBankError, InvalidRecipientError):
        raise ImportRefusedError(f"{rid}: bank or account number is not usable") from None
    if account.startswith(SYNTHETIC_ACCOUNT_PREFIX):
        raise ImportRefusedError(f"{rid}: account is in the synthetic seed range")
    if not record.source_urls or not is_acceptable_public_url(
        record.source_urls[0], https_only=True
    ):
        raise ImportRefusedError(f"{rid}: source URL is not an acceptable https link")
    if _midnight_utc(record.published_on) > now:
        raise ImportRefusedError(f"{rid}: published_on is in the future")
    recipient = build_recipient(bank, account, hmac_key, source="manual")
    return _Prepared(
        record=record,
        recipient_key=recipient.recipient_key,
        account_masked=recipient.account_masked,
        scam_type=scam_type,
        source_url=record.source_urls[0],
    )


def _merge(dataset_id: str, group: list[_Prepared]) -> EvidenceRow:
    """One row per (account, scam type): first_seen earliest, the rest from the latest record."""
    latest = min(group, key=lambda p: (-p.record.published_on.toordinal(), p.record.record_id))
    earliest_day = min(p.record.published_on for p in group)
    latest_day = latest.record.published_on
    return EvidenceRow(
        recipient_key=latest.recipient_key,
        account_masked=latest.account_masked,
        scam_type=latest.scam_type,
        source_url=latest.source_url,
        first_seen=_midnight_utc(earliest_day),
        last_seen=_midnight_utc(latest_day),
        expires_at=_midnight_utc(latest_day) + VERIFIED_TTL,
        dataset_id=dataset_id,
        dataset_record_id=latest.record.record_id,
        authority=latest.record.authority,
        published_on=latest_day,
        merged_record_ids=tuple(sorted(p.record.record_id for p in group)),
    )


def build_warning_plan(
    dataset: WarningDataset, approval: Approval, hmac_key: bytes, now: datetime
) -> WarningPlan:
    """Turn the approved records into evidence rows; refuse the whole batch on any problem."""
    if not approval.records:
        raise ImportRefusedError("nothing is approved")
    by_id = {r.record_id: r for r in dataset.records}
    unknown = sorted(approval.record_ids - by_id.keys())
    if unknown:
        raise ImportRefusedError(f"approval names {len(unknown)} record(s) not in the dataset")
    staging_only = sorted(
        i
        for i in approval.record_ids
        if by_id[i].group == "F09" or by_id[i].import_target != "evidence"
    )
    if staging_only:
        raise ImportRefusedError(
            f"approval names staging-only record(s): {', '.join(staging_only)}"
        )
    prepared = [_prepare(by_id[i], hmac_key, now) for i in sorted(approval.record_ids)]
    groups: dict[tuple[str, str], list[_Prepared]] = defaultdict(list)
    for item in prepared:
        groups[(item.recipient_key, item.scam_type)].append(item)
    dataset_id = dataset.manifest.dataset_version
    rows = sorted(
        (_merge(dataset_id, g) for g in groups.values()), key=lambda r: r.dataset_record_id
    )
    return WarningPlan(
        dataset_version=dataset_id,
        rows=tuple(rows),
        unapproved=len(dataset.records) - len(approval.record_ids),
        now=now,
    )


def _same(existing: Evidence, row: EvidenceRow) -> bool:
    return (
        existing.source == "public_warning"
        and existing.status == "verified"
        and existing.source_url == row.source_url
        and existing.first_seen == row.first_seen
        # an API report may only move last_seen forward (D-123 R1), so >= keeps a re-run idempotent
        and existing.last_seen >= row.last_seen
        and existing.expires_at == row.expires_at
        and existing.is_synthetic is False
        and existing.dataset_id == row.dataset_id
        and existing.dataset_record_id == row.dataset_record_id
        and existing.dataset_source_url == row.source_url
        and existing.authority == row.authority
        and existing.published_on == row.published_on
    )


def apply_warning_plan(session: Session, plan: WarningPlan, *, write: bool) -> WarningImportResult:
    """Check the plan against the database and, if `write`, insert the missing rows.

    Runs in the caller's transaction: on ImportConflictError, and after a dry run, the caller
    must roll back. The table lock keeps a concurrent writer from slipping a row in between the
    checks and the inserts.
    """
    session.execute(text("SET LOCAL lock_timeout = '5s'"))
    session.execute(text("LOCK TABLE evidence IN SHARE ROW EXCLUSIVE MODE"))
    result = WarningImportResult(
        unapproved=plan.unapproved, merged=plan.merged, **plan.bucket_counts()
    )
    to_insert: list[EvidenceRow] = []
    conflicts: list[str] = []
    for row in plan.rows:
        existing = session.scalar(
            select(Evidence).where(
                Evidence.indicator_key == row.recipient_key, Evidence.scam_type == row.scam_type
            )
        )
        if existing is None:
            to_insert.append(row)
        elif _same(existing, row):
            result.unchanged += 1
        else:
            conflicts.append(row.dataset_record_id)
    result.new = len(to_insert)
    result.conflict = len(conflicts)
    result.conflict_record_ids = tuple(conflicts)
    if conflicts:
        raise ImportConflictError(
            f"{len(conflicts)} evidence row(s) differ from the plan: {', '.join(conflicts)}"
        )
    if not write:
        return result
    session.add_all(
        Evidence(
            indicator_type="account",
            indicator_key=row.recipient_key,
            indicator_display=row.account_masked,
            scam_type=row.scam_type,
            source="public_warning",
            status="verified",
            source_url=row.source_url,
            distinct_reporters=0,
            first_seen=row.first_seen,
            last_seen=row.last_seen,
            expires_at=row.expires_at,
            is_synthetic=False,
            dataset_id=row.dataset_id,
            dataset_record_id=row.dataset_record_id,
            dataset_source_url=row.source_url,
            authority=row.authority,
            published_on=row.published_on,
        )
        for row in to_insert
    )
    session.flush()
    result.written = True
    return result
