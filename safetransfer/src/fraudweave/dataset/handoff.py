"""Load a frozen dataset handoff from staging and check it against its manifest (T-34-A1).

The handoff holds real public account numbers and QR payloads, so:
- they stay in memory only and are excluded from every `repr`;
- a schema error never carries the offending value (pydantic input is dropped from messages);
- the staging directory is never part of Git, CI or this repository (D-066, D-073).
"""

import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
)

STAGING_ENV = "FW_DATASET_STAGING"
MANIFEST_FILE = "manifest.json"
ORGS_FILE = "organizations.json"
RECORDS_FILE = "recipient_accounts.json"
SOURCES_FILE = "source_manifest.json"
BANK_DIRECTORY_FILE = "bank_directory.json"
BANK_IDENTITIES_FILE = "bank_identity_shortlist.json"
APPROVAL_FILE = "approval_template.json"

CurationClass = Literal[
    "standard_scoped_candidate",
    "restricted_local_scope",
    "restricted_campaign",
    "restricted_auction",
    "restricted_fallback",
    "excluded_known_campaign_end",
]
# D-073(5) as corrected by TV3 (P1, 01/12): every class except the excluded one may be reviewed
# for activation. The MVP checks recipient identity, not payment purpose or campaign scope, so
# `curation_class` and `purpose` stay as staging metadata only.
EXCLUDED_CLASSES = frozenset({"excluded_known_campaign_end"})


class DatasetError(ValueError):
    """The handoff is unreadable, altered or malformed. Messages never contain record values."""


class _StagingModel(BaseModel):
    # extra="forbid": a new field in a later handoff must be read and mapped on purpose (D-073(6)).
    model_config = ConfigDict(extra="forbid", frozen=True)


class Manifest(_StagingModel):
    dataset_version: StrictStr
    status: Literal["frozen_candidate_input_not_approved_registry"]
    input_archive_sha256: StrictStr
    record_count: StrictInt
    recipient_org_count: StrictInt
    approved_count: StrictInt
    files_sha256: dict[str, StrictStr]


class OrgProfile(_StagingModel):
    org_id: StrictStr
    canonical_name: StrictStr
    category: StrictStr
    aliases: list[StrictStr]
    alias_status: StrictStr
    parent_org_id: StrictStr | None  # advisory only: no trust is inherited (D-073(5))
    parent_relation_status: StrictStr | None
    official_domains: list[StrictStr]
    domain_candidates: list[StrictStr]  # advisory only, never trusted (D-073(9))
    domain_trust_enabled: StrictBool
    source_ids: list[StrictStr]
    recipient_record_ids: list[StrictStr]
    identity_status: StrictStr
    verified_at: StrictStr | None


class RecipientRecord(_StagingModel):
    record_id: StrictStr
    org_id: StrictStr
    source_id: StrictStr
    organization: StrictStr
    category: StrictStr
    account_holder_published: StrictStr
    bank: StrictStr
    # Strings, never numbers: a JSON number would lose leading zeros.
    bank_bin: StrictStr
    account_number: StrictStr = Field(repr=False)
    currency: StrictStr
    source_url: StrictStr = Field(repr=False)
    source_date: StrictStr | None  # may be partial ("2025-10"); optional per D-073(5)
    source_type: StrictStr
    source_checked_at: StrictStr | None
    verified_at: StrictStr | None
    valid_until: StrictStr | None
    purpose: StrictStr
    notes: StrictStr = Field(repr=False)
    review_status: StrictStr
    allow_green: StrictBool
    bank_name_inquiry_verified: StrictBool
    qr_origin: StrictStr
    org_key_candidate: StrictStr
    qr_payload: StrictStr = Field(repr=False)
    qr_file: StrictStr
    qr_roundtrip_ok: StrictBool
    curation_class: CurationClass
    curation_reason: StrictStr
    approval_status: StrictStr
    import_target: StrictStr
    published_qr_reference_id: StrictStr | None = None


class SourceEntry(_StagingModel):
    source_id: StrictStr
    source_url: StrictStr = Field(repr=False)
    source_type: StrictStr
    source_host: StrictStr
    source_checked_at_original: StrictStr | None
    source_date_original: StrictStr | None
    review_status: StrictStr
    record_ids: list[StrictStr]


class BankDirectoryEntry(_StagingModel):
    bank: StrictStr
    bank_bin: StrictStr
    in_identity_shortlist: StrictBool
    bin_source_url: StrictStr = Field(repr=False)
    mvp_supported: StrictBool | None


class BankIdentity(_StagingModel):
    """Bank identity profile: kept out of the live registry and out of org counts (D-073(9))."""

    bank: StrictStr
    bank_bin: StrictStr
    scope: StrictStr
    bank_own_candidate_ids: list[StrictStr]
    source_url: StrictStr = Field(repr=False)
    bin_source_url: StrictStr = Field(repr=False)


@dataclass(frozen=True)
class Handoff:
    root: Path
    manifest: Manifest
    orgs: tuple[OrgProfile, ...]
    records: tuple[RecipientRecord, ...]
    sources: tuple[SourceEntry, ...]
    bank_directory: tuple[BankDirectoryEntry, ...]
    bank_identities: tuple[BankIdentity, ...]

    def __repr__(self) -> str:  # never print the staging path or any record content
        return f"Handoff(version={self.manifest.dataset_version!r}, records={len(self.records)})"

    def read_bytes(self, relative: str) -> bytes:
        """Read a file that the manifest lists (for example a QR image)."""
        if relative not in self.manifest.files_sha256:
            raise DatasetError(f"file not listed in manifest: {relative}")
        return _resolve_inside(self.root, relative).read_bytes()


def staging_dir_from_env(environ: Mapping[str, str] | None = None) -> Path:
    """Return the staging directory from `FW_DATASET_STAGING` (raises DatasetError if unset)."""
    env = os.environ if environ is None else environ
    value = env.get(STAGING_ENV, "").strip()
    if not value:
        raise DatasetError(f"{STAGING_ENV} is not set")
    return Path(value)


def _resolve_inside(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise DatasetError(f"manifest path escapes the handoff directory: {relative}")
    return path


def verify_checksums(root: Path, files_sha256: Mapping[str, str]) -> None:
    """Check every listed file's SHA-256 and refuse any file the manifest does not list."""
    mismatched = []
    for relative, expected in sorted(files_sha256.items()):
        path = _resolve_inside(root, relative)
        if not path.is_file():
            raise DatasetError(f"file listed in manifest is missing: {relative}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected.lower():
            mismatched.append(relative)
    if mismatched:
        raise DatasetError(f"SHA-256 mismatch: {', '.join(mismatched)}")
    listed = set(files_sha256) | {MANIFEST_FILE}
    unlisted = sorted(
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p.relative_to(root).as_posix() not in listed
    )
    if unlisted:
        # Count only: a stray file could be named after an account number.
        raise DatasetError(f"{len(unlisted)} file(s) not listed in manifest")


def read_json(root: Path, relative: str) -> Any:
    try:
        text = _resolve_inside(root, relative).read_bytes().decode("utf-8")
        return json.loads(text)
    except FileNotFoundError as exc:
        raise DatasetError(f"missing file: {relative}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DatasetError(f"{relative} is not UTF-8 JSON") from exc


def parse_model(model: Any, data: Any, what: str) -> Any:
    try:
        return TypeAdapter(model).validate_python(data)
    except ValidationError as exc:
        # include_input=False keeps account numbers and payloads out of the message.
        problems = "; ".join(
            f"{'.'.join(str(part) for part in err['loc'])}: {err['type']}"
            for err in exc.errors(include_input=False, include_url=False)[:10]
        )
        raise DatasetError(f"{what} does not match the expected schema: {problems}") from None


def load_handoff(root: Path) -> Handoff:
    """Verify every checksum in the manifest, then parse the JSON files of the handoff."""
    if not root.is_dir():
        raise DatasetError("staging directory does not exist")
    manifest: Manifest = parse_model(Manifest, read_json(root, MANIFEST_FILE), MANIFEST_FILE)
    verify_checksums(root, manifest.files_sha256)
    for required in (
        ORGS_FILE,
        RECORDS_FILE,
        SOURCES_FILE,
        BANK_DIRECTORY_FILE,
        BANK_IDENTITIES_FILE,
    ):
        if required not in manifest.files_sha256:
            raise DatasetError(f"manifest does not list {required}")
    return Handoff(
        root=root,
        manifest=manifest,
        orgs=tuple(parse_model(list[OrgProfile], read_json(root, ORGS_FILE), ORGS_FILE)),
        records=tuple(
            parse_model(list[RecipientRecord], read_json(root, RECORDS_FILE), RECORDS_FILE)
        ),
        sources=tuple(parse_model(list[SourceEntry], read_json(root, SOURCES_FILE), SOURCES_FILE)),
        bank_directory=tuple(
            parse_model(
                list[BankDirectoryEntry], read_json(root, BANK_DIRECTORY_FILE), BANK_DIRECTORY_FILE
            )
        ),
        bank_identities=tuple(
            parse_model(
                list[BankIdentity], read_json(root, BANK_IDENTITIES_FILE), BANK_IDENTITIES_FILE
            )
        ),
    )
