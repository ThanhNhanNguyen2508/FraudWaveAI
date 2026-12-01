"""Read-only validation of a dataset handoff with the product modules (T-34-A1, D-073).

Two independent dimensions are reported for every record:
- curation: the class TV3's curation gave it (standard / restricted / excluded);
- technical: what the product itself makes of it (account format, supported BIN, QR image, QR
  parser, QR-vs-manual recipient_key parity).
A record of any non-excluded class (standard or restricted, D-073(5)) that passes every technical
check is *eligible* for approval; nothing is activated here. The report carries record ids and
counts only: no account number, payload or key.
"""

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from fraudweave.common.banks import UnknownBankError, bank_by_bin, resolve_bank
from fraudweave.common.normalize import (
    InvalidRecipientError,
    build_recipient,
    normalize_account_number,
)
from fraudweave.common.text import normalize_text
from fraudweave.common.vietqr.decode_image import decode_qr_image
from fraudweave.common.vietqr.parse import InvalidQrError, parse_vietqr
from fraudweave.dataset.approval import Approval
from fraudweave.dataset.handoff import EXCLUDED_CLASSES, Handoff, RecipientRecord
from fraudweave.storage.models import Evidence, GroupFundAccount, Org, OrgOfficialAccount

# Source types that need no explicit exception from TV3 to be activated (D-073(8)); mirrors,
# partner publishers and auction documents do.
OFFICIAL_SOURCE_TYPES = frozenset({"official_web", "official_organization_website"})
STAGING_CURRENCY = "VND"
STAGING_APPROVAL_STATUSES = frozenset({"pending", "excluded"})
STAGING_IMPORT_TARGETS = frozenset({"staging_only", "historical_fixture_only"})


@dataclass(frozen=True)
class RecordCheck:
    record_id: str
    org_id: str
    curation_class: str
    source_type: str
    account_format_ok: bool
    bin_supported: bool
    bank_label_matches_bin: bool
    qr_image_matches_payload: bool
    qr_parse: str  # ok | unknown_bank | invalid_recipient | invalid_qr
    key_parity: bool  # QR recipient_key == manual recipient_key (False when either fails)
    qr_static: bool  # no amount, no memo
    staging_flags_ok: bool  # allow_green false, verified_at null, VND

    @property
    def reviewable(self) -> bool:
        """Standard or restricted: may be reviewed; excluded/historical never."""
        return self.curation_class not in EXCLUDED_CLASSES

    @property
    def technical_ok(self) -> bool:
        return (
            self.account_format_ok
            and self.bin_supported
            and self.bank_label_matches_bin
            and self.qr_image_matches_payload
            and self.qr_parse == "ok"
            and self.key_parity
            and self.qr_static
            and self.staging_flags_ok
        )

    @property
    def eligible(self) -> bool:
        """Can be proposed for TV3 approval; still not activated (D-073(5))."""
        return self.reviewable and self.technical_ok

    @property
    def reaches_policy(self) -> bool:
        """The API would score this account; otherwise it answers 422 (unknown_bank or
        invalid_recipient) before any verdict, so closed-world C2 can never apply to it."""
        return self.bin_supported and self.account_format_ok

    @property
    def needs_source_exception(self) -> bool:
        return self.source_type not in OFFICIAL_SOURCE_TYPES


@dataclass(frozen=True)
class ValidationReport:
    dataset_version: str
    checks: tuple[RecordCheck, ...]
    issues: tuple[str, ...]  # integrity problems: the handoff must not be imported
    warnings: tuple[str, ...] = ()  # accepted risks to show to TV3 (for example D-073(6))
    org_count: int = 0
    alias_count: int = 0
    bank_identity_count: int = 0

    @property
    def ok(self) -> bool:
        return not self.issues

    def ids(self, predicate: Callable[[RecordCheck], bool]) -> list[str]:
        return [c.record_id for c in self.checks if predicate(c)]

    def counts(self) -> dict[str, int]:
        curation = Counter(c.curation_class for c in self.checks)
        return {
            "records": len(self.checks),
            "orgs": self.org_count,
            "aliases": self.alias_count,
            "bank_identities": self.bank_identity_count,
            "standard": curation["standard_scoped_candidate"],
            "restricted": sum(n for k, n in curation.items() if k.startswith("restricted_")),
            "excluded": sum(n for k, n in curation.items() if k in EXCLUDED_CLASSES),
            "invalid_account": sum(not c.account_format_ok for c in self.checks),
            "unsupported_bin": sum(not c.bin_supported for c in self.checks),
            "qr_image_mismatch": sum(not c.qr_image_matches_payload for c in self.checks),
            "qr_key_parity": sum(c.key_parity for c in self.checks),
            "eligible": sum(c.eligible for c in self.checks),
            "eligible_needing_source_exception": sum(
                c.eligible and c.needs_source_exception for c in self.checks
            ),
        }


@dataclass
class _Keys:
    """Recipient identities seen so far; kept in memory only to find duplicates."""

    pairs: dict[tuple[str, str], str] = field(default_factory=dict)
    recipient_keys: dict[str, str] = field(default_factory=dict)


def _bank_label_matches(record: RecipientRecord) -> bool:
    try:
        return resolve_bank(record.bank).bank_bin == record.bank_bin
    except UnknownBankError:
        return False


def _image_matches(handoff: Handoff, record: RecipientRecord) -> bool:
    # Decoded on its own, before parsing, so an unsupported or invalid record is still reported.
    try:
        return decode_qr_image(handoff.read_bytes(record.qr_file)) == record.qr_payload
    except ValueError:  # InvalidImageError, or DatasetError for an unlisted file
        return False


def _check_record(
    handoff: Handoff, record: RecipientRecord, hmac_key: bytes, keys: _Keys, issues: list[str]
) -> RecordCheck:
    try:
        account = normalize_account_number(record.account_number)
        account_ok = account == record.account_number  # staging must already be canonical
    except InvalidRecipientError:
        account, account_ok = None, False
    try:
        bank = bank_by_bin(record.bank_bin)
    except UnknownBankError:
        bank = None

    pair = (record.bank_bin, account or record.account_number)
    if pair in keys.pairs:
        issues.append(f"duplicate BIN+account: {record.record_id} and {keys.pairs[pair]}")
    keys.pairs[pair] = record.record_id

    manual_key = None
    if bank is not None and account_ok and account is not None:
        manual_key = build_recipient(bank, account, hmac_key, source="manual").recipient_key
        if manual_key in keys.recipient_keys:
            other = keys.recipient_keys[manual_key]
            issues.append(f"duplicate recipient_key: {record.record_id} and {other}")
        keys.recipient_keys[manual_key] = record.record_id

    qr_parse, qr_key, qr_static = "ok", None, False
    try:
        parsed = parse_vietqr(record.qr_payload, hmac_key)
        qr_key, qr_static = (
            parsed.recipient_key,
            parsed.qr_amount is None and parsed.qr_memo is None,
        )
    except UnknownBankError:
        qr_parse = "unknown_bank"
    except InvalidRecipientError:
        qr_parse = "invalid_recipient"
    except InvalidQrError:
        qr_parse = "invalid_qr"

    staging_flags_ok = _staging_flags_ok(record)
    if not staging_flags_ok:
        # A frozen candidate handoff never carries approval: the whole handoff is suspect.
        issues.append(f"{record.record_id}: staging record carries approval or verification flags")
    return RecordCheck(
        record_id=record.record_id,
        org_id=record.org_id,
        curation_class=record.curation_class,
        source_type=record.source_type,
        account_format_ok=account_ok,
        bin_supported=bank is not None,
        bank_label_matches_bin=_bank_label_matches(record),
        qr_image_matches_payload=_image_matches(handoff, record),
        qr_parse=qr_parse,
        key_parity=manual_key is not None and qr_key == manual_key,
        qr_static=qr_static,
        staging_flags_ok=staging_flags_ok,
    )


def _staging_flags_ok(record: RecipientRecord) -> bool:
    excluded = record.curation_class in EXCLUDED_CLASSES
    return (
        not record.allow_green
        and record.verified_at is None
        and not record.bank_name_inquiry_verified
        and record.currency == STAGING_CURRENCY
        and record.approval_status in STAGING_APPROVAL_STATUSES
        and record.import_target in STAGING_IMPORT_TARGETS
        # An excluded record must say so everywhere, and only an excluded one may.
        and excluded == (record.approval_status == "excluded")
        and excluded == (record.import_target == "historical_fixture_only")
    )


def _duplicates(values: Iterable[str], what: str) -> list[str]:
    return [f"duplicate {what}: {v}" for v, n in Counter(values).items() if n > 1]


def _reference_issues(handoff: Handoff) -> list[str]:
    issues = _duplicates((r.record_id for r in handoff.records), "record_id")
    issues += _duplicates((o.org_id for o in handoff.orgs), "org_id")
    issues += _duplicates((s.source_id for s in handoff.sources), "source_id")
    orgs = {o.org_id: o for o in handoff.orgs}
    sources = {s.source_id: s for s in handoff.sources}
    for r in handoff.records:
        org, source = orgs.get(r.org_id), sources.get(r.source_id)
        if org is None:
            issues.append(f"{r.record_id}: unknown org_id")
        elif r.record_id not in org.recipient_record_ids or r.source_id not in org.source_ids:
            issues.append(f"{r.record_id}: org profile does not list this record or its source")
        if source is None:
            issues.append(f"{r.record_id}: unknown source_id")
        elif (
            r.record_id not in source.record_ids
            or r.source_url != source.source_url
            or r.source_type != source.source_type  # source_type decides the exception rule
        ):
            issues.append(f"{r.record_id}: source manifest disagrees with the record")
    records = {r.record_id: r for r in handoff.records}
    for o in handoff.orgs:
        issues += [
            f"{o.org_id}: lists record {x} that is unknown or belongs to another org"
            for x in o.recipient_record_ids
            if x not in records or records[x].org_id != o.org_id
        ]
        issues += [
            f"{o.org_id}: lists unknown source {x}" for x in o.source_ids if x not in sources
        ]
        if o.parent_org_id is not None and o.parent_org_id not in orgs:
            issues.append(f"{o.org_id}: unknown parent_org_id")
        if o.verified_at is not None or o.domain_trust_enabled:
            issues.append(f"{o.org_id}: staging must not carry verified_at or domain trust")
    for s in handoff.sources:
        issues += [
            f"{s.source_id}: lists record {x} that is unknown or cites another source"
            for x in s.record_ids
            if x not in records or records[x].source_id != s.source_id
        ]
    manifest = handoff.manifest
    if manifest.record_count != len(handoff.records):
        issues.append("manifest record_count does not match recipient_accounts.json")
    if manifest.recipient_org_count != len(handoff.orgs):
        issues.append("manifest recipient_org_count does not match organizations.json")
    if manifest.approved_count != 0:
        issues.append("a frozen candidate handoff must not claim approved records")
    return issues


def alias_collisions(
    handoff: Handoff,
    existing: Iterable[tuple[str, str, Iterable[str]]],
    *,
    outside_only: bool = False,
) -> list[str]:
    """Labels (name or alias, after `normalize_text`) shared by two different orgs.

    `existing` is (org_id, name, aliases) of orgs outside the handoff: the seed and/or the DB.
    An org_id already present outside the handoff is a collision too (no silent overwrite).
    With `outside_only`, collisions inside the handoff are left out (already reported).
    """
    owners: dict[str, set[str]] = defaultdict(set)
    inside_ids = {o.org_id for o in handoff.orgs}
    outside_ids: set[str] = set()
    for org_id, name, aliases in existing:
        outside_ids.add(org_id)
        for label in (name, *aliases):
            owners[normalize_text(label)].add(org_id)
    for org in handoff.orgs:
        for label in (org.canonical_name, *org.aliases):
            owners[normalize_text(label)].add(org.org_id)
    issues = [
        f"org_id already exists outside the handoff: {o.org_id}"
        for o in handoff.orgs
        if o.org_id in outside_ids
    ]
    issues += [
        f"alias collision {label!r}: {', '.join(sorted(ids))}"
        for label, ids in sorted(owners.items())
        if len(ids) > 1 and (not outside_only or (ids & outside_ids and ids & inside_ids))
    ]
    return issues


def _mixed_org_warnings(handoff: Handoff, checks: Iterable[RecordCheck]) -> list[str]:
    """D-073(6): activating an org makes its known, non-activated accounts a C2 false Red."""
    by_org: dict[str, list[RecordCheck]] = defaultdict(list)
    for c in checks:
        by_org[c.org_id].append(c)
    warnings = []
    for org_id, items in sorted(by_org.items()):
        inactive = [c.record_id for c in items if not c.eligible and c.reaches_policy]
        if inactive and any(c.eligible for c in items):
            warnings.append(
                f"{org_id}: if activated, known non-activated accounts {', '.join(inactive)} "
                "would be red C2 (closed-world, D-073(6))"
            )
    return warnings


def validate_handoff(
    handoff: Handoff,
    hmac_key: bytes,
    existing_orgs: Iterable[tuple[str, str, Iterable[str]]] = (),
) -> ValidationReport:
    issues = _reference_issues(handoff)
    keys = _Keys()
    checks = tuple(_check_record(handoff, r, hmac_key, keys, issues) for r in handoff.records)
    issues += alias_collisions(handoff, existing_orgs)
    return ValidationReport(
        dataset_version=handoff.manifest.dataset_version,
        checks=checks,
        issues=tuple(issues),
        warnings=tuple(_mixed_org_warnings(handoff, checks)),
        org_count=len(handoff.orgs),
        alias_count=sum(len(o.aliases) for o in handoff.orgs),
        bank_identity_count=len(handoff.bank_identities),
    )


def approval_issues(report: ValidationReport, approval: Approval) -> list[str]:
    """Problems that would stop an approved record from being activated (checked again in A3)."""
    checks = {c.record_id: c for c in report.checks}
    issues = []
    for item in approval.records:
        check = checks.get(item.record_id)
        if check is None:
            issues.append(f"approved record not in handoff: {item.record_id}")
        elif not check.eligible:
            issues.append(
                f"approved record is not eligible (reviewable class + all checks): {item.record_id}"
            )
        elif check.needs_source_exception and not item.source_exception_accepted:
            issues.append(f"approved record needs source_exception_accepted: {item.record_id}")
    return issues


def approval_warnings(report: ValidationReport, approval: Approval) -> list[str]:
    """D-073(6) for the approved set: known accounts of an approved org left out of it."""
    approved = approval.record_ids
    by_org: dict[str, list[str]] = defaultdict(list)
    for c in report.checks:
        if c.reaches_policy:  # unsupported BIN / invalid account: 422, never a verdict
            by_org[c.org_id].append(c.record_id)
    orgs_with_approval = {c.org_id for c in report.checks if c.record_id in approved}
    warnings = []
    for org_id in sorted(orgs_with_approval):
        left_out = [r for r in by_org[org_id] if r not in approved]
        if left_out:
            warnings.append(
                f"{org_id}: approved, but known accounts {', '.join(left_out)} are not; "
                "they would be red C2 (closed-world, D-073(6))"
            )
    return warnings


def db_collisions(session: Session, handoff: Handoff, hmac_key: bytes) -> tuple[list[str], int]:
    """Read-only check against the live database; returns (issues, evidence rows on dataset keys).

    `hmac_key` must be the deployment's `FW_HMAC_KEY` or the key comparison means nothing.
    Evidence on a dataset account is reported as a count, never as an issue: it is real data that
    the importer must not touch (D-073(9)).
    """
    session.execute(text("SET TRANSACTION READ ONLY"))
    existing = [(o.org_id, o.name, o.aliases) for o in session.scalars(select(Org))]
    issues = alias_collisions(handoff, existing, outside_only=True)
    keys: dict[str, str] = {}
    for r in handoff.records:
        try:
            bank, account = bank_by_bin(r.bank_bin), normalize_account_number(r.account_number)
        except (UnknownBankError, InvalidRecipientError):
            continue
        keys[build_recipient(bank, account, hmac_key, source="manual").recipient_key] = r.record_id
    if not keys:
        return issues, 0
    for table, what in (
        (OrgOfficialAccount, "org official account"),
        (GroupFundAccount, "group fund account"),
    ):
        found = session.scalars(select(table.recipient_key).where(table.recipient_key.in_(keys)))
        issues += [f"{keys[k]}: already a {what} in the database" for k in sorted(set(found))]
    evidence = session.scalars(
        select(Evidence.indicator_key).where(Evidence.indicator_key.in_(keys))
    )
    return issues, len(list(evidence))
