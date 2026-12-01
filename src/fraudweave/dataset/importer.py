"""Import approved dataset records into the Org Registry (T-34-A3, D-073, D-074).

Two stages:
- `build_import_plan` is pure: it re-validates the handoff, checks the approval and turns every
  approved record into an org row and an official-account row (key + masked number only).
- `apply_plan` writes the plan in the caller's transaction on the current schema. It is
  idempotent (an identical row is "unchanged"), fails closed on any conflict (the caller's
  transaction is rolled back, nothing is written), never deletes or prunes, never touches
  synthetic rows or the Evidence Store, and never goes to the network.

Under `st-policy-0.2` an activated org is closed-world: any account not imported for it is red C2
(D-073(6)). The plan carries those warnings for TV3.

Operational notes: run with the same FW_HMAC_KEY as the API, or every imported key misses and
each claim of an imported org turns red C2; the LOCK needs a role with UPDATE/DELETE/TRUNCATE on
the locked tables (the owner role in dev/demo).
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from fraudweave.common.banks import bank_by_bin
from fraudweave.common.normalize import build_recipient, normalize_account_number
from fraudweave.common.text import normalize_text
from fraudweave.dataset.approval import Approval
from fraudweave.dataset.handoff import Handoff, OrgProfile, RecipientRecord
from fraudweave.dataset.validate import (
    OFFICIAL_SOURCE_TYPES,
    ValidationReport,
    approval_issues,
    approval_warnings,
)
from fraudweave.storage.models import Evidence, GroupFundAccount, Org, OrgOfficialAccount
from fraudweave.storage.seed import SYNTHETIC_ACCOUNT_PREFIX


class ImportRefusedError(ValueError):
    """The plan cannot be built: invalid handoff, unacceptable approval or a guard tripped."""


class ImportConflictError(RuntimeError):
    """The database already holds something the plan would overwrite; nothing was written."""


@dataclass(frozen=True)
class OrgRow:
    org_id: str
    name: str
    aliases: tuple[str, ...]
    source_url: str = field(repr=False)
    verified_at: date


@dataclass(frozen=True)
class AccountRow:
    org_id: str
    record_id: str
    recipient_key: str = field(repr=False)
    account_masked: str = field(repr=False)


@dataclass(frozen=True)
class ImportPlan:
    dataset_version: str
    orgs: tuple[OrgRow, ...]
    accounts: tuple[AccountRow, ...]
    warnings: tuple[str, ...]


@dataclass
class ImportResult:
    orgs_created: int = 0
    orgs_unchanged: int = 0
    accounts_created: int = 0
    accounts_unchanged: int = 0
    evidence_on_imported_accounts: int = 0
    written: bool = False


def _representative_source(records: list[RecipientRecord]) -> str:
    """D-073(8): official website first, then the smallest record_id at the same trust level."""
    best = min(records, key=lambda r: (r.source_type not in OFFICIAL_SOURCE_TYPES, r.record_id))
    return best.source_url


def _account_row(record: RecipientRecord, hmac_key: bytes) -> AccountRow:
    account = normalize_account_number(record.account_number)
    if account.startswith(SYNTHETIC_ACCOUNT_PREFIX):
        # The reserved seed range must never become a real official account (D-066 guard).
        raise ImportRefusedError(f"{record.record_id}: account is in the synthetic seed range")
    recipient = build_recipient(bank_by_bin(record.bank_bin), account, hmac_key, source="manual")
    return AccountRow(
        org_id=record.org_id,
        record_id=record.record_id,
        recipient_key=recipient.recipient_key,
        account_masked=recipient.account_masked,
    )


def _org_row(org: OrgProfile, records: list[RecipientRecord], approved_at: date) -> OrgRow:
    return OrgRow(
        org_id=org.org_id,
        name=org.canonical_name,
        aliases=tuple(org.aliases),
        source_url=_representative_source(records),
        verified_at=approved_at,
    )


def build_import_plan(
    handoff: Handoff, report: ValidationReport, approval: Approval, hmac_key: bytes
) -> ImportPlan:
    """Turn the approved records into rows; refuse unless the handoff and approval are clean.

    `report` must come from `validate_handoff` on this handoff with the same `hmac_key`.
    Orgs without an approved record are not imported; no account is inherited from a parent org
    or a bank identity (D-073(5)).
    """
    if not report.ok:
        raise ImportRefusedError(f"handoff has {len(report.issues)} integrity issue(s)")
    problems = approval_issues(report, approval)
    if problems:
        raise ImportRefusedError("approval is not acceptable: " + "; ".join(problems))
    if not approval.records or approval.approved_at is None:
        raise ImportRefusedError("nothing is approved")

    approved = approval.record_ids
    records = [r for r in handoff.records if r.record_id in approved]
    by_org: dict[str, list[RecipientRecord]] = defaultdict(list)
    for record in records:
        by_org[record.org_id].append(record)
    orgs = {o.org_id: o for o in handoff.orgs}
    return ImportPlan(
        dataset_version=handoff.manifest.dataset_version,
        orgs=tuple(
            _org_row(orgs[org_id], by_org[org_id], approval.approved_at)
            for org_id in sorted(by_org)
        ),
        accounts=tuple(
            _account_row(r, hmac_key) for r in sorted(records, key=lambda r: r.record_id)
        ),
        warnings=tuple(approval_warnings(report, approval)),
    )


def _labels(name: str, aliases: tuple[str, ...] | list[str]) -> set[str]:
    return {normalize_text(label) for label in (name, *aliases)}


def _check_orgs(session: Session, plan: ImportPlan, result: ImportResult) -> list[OrgRow]:
    """Return the org rows to insert; raise on any difference from what is already stored."""
    plan_ids = {o.org_id for o in plan.orgs}
    other_labels: dict[str, str] = {}
    for org in session.scalars(select(Org)):
        if org.org_id not in plan_ids:
            for label in _labels(org.name, org.aliases):
                other_labels[label] = org.org_id
    to_insert = []
    for row in plan.orgs:
        clash = sorted(
            {other_labels[x] for x in _labels(row.name, row.aliases) if x in other_labels}
        )
        if clash:
            raise ImportConflictError(
                f"{row.org_id}: name or alias already used by {', '.join(clash)}"
            )
        existing = session.get(Org, row.org_id)
        if existing is None:
            to_insert.append(row)
            continue
        same = (
            not existing.is_synthetic
            and existing.name == row.name
            and tuple(existing.aliases) == row.aliases
            and existing.source_url == row.source_url
            and existing.verified_at == row.verified_at
            and not existing.domains
            and not existing.hotlines
            and not existing.never_asks
        )
        if not same:
            raise ImportConflictError(f"{row.org_id}: a different org with this id already exists")
        result.orgs_unchanged += 1
    return to_insert


def _check_accounts(session: Session, plan: ImportPlan, result: ImportResult) -> list[AccountRow]:
    keys = {a.recipient_key: a for a in plan.accounts}
    if not keys:
        return []
    official = session.execute(
        select(OrgOfficialAccount.recipient_key, OrgOfficialAccount.org_id).where(
            OrgOfficialAccount.recipient_key.in_(keys)
        )
    ).all()
    owners: dict[str, set[str]] = defaultdict(set)
    for key, org_id in official:
        owners[key].add(org_id)
    funds = set(
        session.scalars(
            select(GroupFundAccount.recipient_key).where(GroupFundAccount.recipient_key.in_(keys))
        )
    )
    to_insert = []
    for key, row in keys.items():
        if key in funds:
            raise ImportConflictError(f"{row.record_id}: account is a declared group fund account")
        if owners[key] - {row.org_id}:
            raise ImportConflictError(f"{row.record_id}: account is official for another org")
        if row.org_id in owners[key]:
            result.accounts_unchanged += 1
        else:
            to_insert.append(row)
    result.evidence_on_imported_accounts = session.scalar(
        select(func.count()).select_from(Evidence).where(Evidence.indicator_key.in_(keys))
    )
    return to_insert


def apply_plan(session: Session, plan: ImportPlan, *, write: bool) -> ImportResult:
    """Check the plan against the database and, if `write`, insert what is missing.

    Runs inside the caller's transaction: on ImportConflictError the caller must roll back, and
    with `write=False` the caller should roll back too (dry run). The table lock keeps a
    concurrent writer from slipping a conflicting row in between the checks and the inserts.
    """
    # Fail fast instead of hanging if another writer holds the tables.
    session.execute(text("SET LOCAL lock_timeout = '5s'"))
    session.execute(
        text(
            "LOCK TABLE orgs, org_official_accounts, group_fund_accounts"
            " IN SHARE ROW EXCLUSIVE MODE"
        )
    )
    result = ImportResult()
    new_orgs = _check_orgs(session, plan, result)
    new_accounts = _check_accounts(session, plan, result)
    result.orgs_created = len(new_orgs)
    result.accounts_created = len(new_accounts)
    if not write:
        return result
    session.add_all(
        Org(
            org_id=row.org_id,
            name=row.name,
            aliases=list(row.aliases),
            domains=[],  # domain candidates are advisory only (D-073(9))
            hotlines=[],
            never_asks=[],
            source_url=row.source_url,
            verified_at=row.verified_at,
            is_synthetic=False,
        )
        for row in new_orgs
    )
    session.flush()
    session.add_all(
        OrgOfficialAccount(
            org_id=row.org_id, recipient_key=row.recipient_key, account_masked=row.account_masked
        )
        for row in new_accounts
    )
    session.flush()
    result.written = True
    return result
