"""Synthetic seed data for the demo and the golden fixtures (T-15).

The JSON files in `data/seed/` hold synthetic account numbers (prefix `999000`) because the
`recipient_key` depends on the secret `FW_HMAC_KEY`. They are turned into keys in memory; only the
key and the masked number reach the database. Every record carries `synthetic: true` and is stored
with `is_synthetic = true`. Applying the seed is idempotent: it upserts by natural key and replaces
the child rows (official accounts, anchors, fund accounts) of each org and group it lists. It never
deletes anything that is not in the files.
"""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import EvidenceSource, EvidenceStatus, ScamType
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import mask_account, normalize_account_number
from fraudweave.evidence.lifecycle import expires_at
from fraudweave.storage.models import (
    Evidence,
    Group,
    GroupAnchor,
    GroupFundAccount,
    Org,
    OrgOfficialAccount,
)

SYNTHETIC_ACCOUNT_PREFIX = "999000"  # fixtures and seed use this range only (never real accounts)
SEED_FILES = ("orgs.json", "groups.json", "evidence.json")
# Contract s5.3: the server sets status from the source, so a seed row must agree with it.
STATUS_BY_SOURCE = {
    "mod_confirmed": "verified",
    "curated_feed": "verified",
    "public_warning": "verified",
    "user_report": "unverified",
    "simulation": "simulation",
}


class SeedConflictError(RuntimeError):
    """The seed would overwrite a row that is not synthetic (for example a real org)."""


class _SeedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SeedAccount(_SeedModel):
    bank: str
    account_no: str

    @field_validator("bank")
    @classmethod
    def _bank_is_supported(cls, value: str) -> str:
        resolve_bank(value)  # raises UnknownBankError (a ValueError)
        return value

    @field_validator("account_no")
    @classmethod
    def _account_is_synthetic(cls, value: str) -> str:
        if not normalize_account_number(value).startswith(SYNTHETIC_ACCOUNT_PREFIX):
            raise ValueError("seed accounts must use the synthetic 999000 range")
        return value


class SeedOrg(_SeedModel):
    org_id: str
    name: str
    aliases: list[str]
    domains: list[str]
    hotlines: list[str]
    never_asks: list[str]
    source_url: Annotated[str, Field(min_length=1)]
    verified_at: date
    synthetic: Literal[True]
    official_accounts: list[SeedAccount]


class SeedAnchor(_SeedModel):
    role: str
    member_hash: str
    display_name: str | None = None


class SeedGroup(_SeedModel):
    guild_hash: str
    payment_policy: Literal["declared_accounts_only", "none"]
    set_by_hash: str | None = None
    synthetic: Literal[True]
    anchors: list[SeedAnchor]
    fund_accounts: list[SeedAccount]


class SeedEvidence(SeedAccount):
    scam_type: ScamType
    source: EvidenceSource
    status: EvidenceStatus
    source_url: str | None = None
    distinct_reporters: Annotated[int, Field(ge=0)] = 1
    synthetic: Literal[True]
    # How long ago the record was first seen: lets the seed hold an expired (historical) warning.
    age_days: Annotated[int, Field(ge=0, le=3650)] = 0

    @model_validator(mode="after")
    def _status_follows_source(self) -> "SeedEvidence":
        expected = STATUS_BY_SOURCE.get(self.source)
        if expected is not None and self.status != expected:
            raise ValueError(f"source {self.source} implies status {expected}")
        return self


class SeedBundle(_SeedModel):
    orgs: list[SeedOrg]
    groups: list[SeedGroup]
    evidence: list[SeedEvidence]


def load_seed(seed_dir: Path) -> SeedBundle:
    """Read and validate the seed files; a bad record fails here, before any database write."""
    raw = {
        name.removesuffix(".json"): json.loads((seed_dir / name).read_text("utf-8"))
        for name in SEED_FILES
    }
    return SeedBundle(
        orgs=raw["orgs"]["orgs"],
        groups=raw["groups"]["groups"],
        evidence=raw["evidence"]["evidence"],
    )


def _account(spec: SeedAccount, hmac_key: bytes) -> tuple[str, str]:
    """Return (recipient_key, account_masked); the raw number never leaves this function."""
    account_no = normalize_account_number(spec.account_no)
    bank = resolve_bank(spec.bank)
    return recipient_key(bank.bank_bin, account_no, hmac_key), mask_account(account_no)


def _refuse_to_overwrite_real_data(
    session: Session, model: type[Org] | type[Group], key: str
) -> None:
    existing = session.get(model, key)
    if existing is not None and not existing.is_synthetic:
        raise SeedConflictError(f"seed would overwrite a non-synthetic {model.__tablename__} row")


def _apply_org(session: Session, org: SeedOrg, hmac_key: bytes) -> None:
    _refuse_to_overwrite_real_data(session, Org, org.org_id)
    session.merge(
        Org(
            org_id=org.org_id,
            name=org.name,
            aliases=org.aliases,
            domains=org.domains,
            hotlines=org.hotlines,
            never_asks=org.never_asks,
            source_url=org.source_url,
            verified_at=org.verified_at,
            is_synthetic=True,
        )
    )
    session.flush()
    session.execute(delete(OrgOfficialAccount).where(OrgOfficialAccount.org_id == org.org_id))
    for spec in org.official_accounts:
        key, masked = _account(spec, hmac_key)
        session.add(OrgOfficialAccount(org_id=org.org_id, recipient_key=key, account_masked=masked))


def _apply_group(session: Session, group: SeedGroup, hmac_key: bytes, now: datetime) -> None:
    _refuse_to_overwrite_real_data(session, Group, group.guild_hash)
    session.merge(
        Group(
            guild_hash=group.guild_hash,
            payment_policy=group.payment_policy,
            set_by_hash=group.set_by_hash,
            updated_at=now,
            is_synthetic=True,
        )
    )
    session.flush()
    session.execute(delete(GroupAnchor).where(GroupAnchor.guild_hash == group.guild_hash))
    session.execute(delete(GroupFundAccount).where(GroupFundAccount.guild_hash == group.guild_hash))
    for anchor in group.anchors:
        session.add(GroupAnchor(guild_hash=group.guild_hash, **anchor.model_dump()))
    for spec in group.fund_accounts:
        key, masked = _account(spec, hmac_key)
        session.add(
            GroupFundAccount(guild_hash=group.guild_hash, recipient_key=key, account_masked=masked)
        )


def _apply_evidence(session: Session, item: SeedEvidence, hmac_key: bytes, now: datetime) -> None:
    key, masked = _account(item, hmac_key)
    # Like orgs and groups: never turn a real evidence row into a synthetic one (D-062); live
    # lookups ignore synthetic rows, so that would silently hide a real report.
    real = session.scalar(
        select(Evidence.evidence_id).where(
            Evidence.indicator_key == key,
            Evidence.scam_type == item.scam_type,
            Evidence.is_synthetic.is_(False),
        )
    )
    if real is not None:
        raise SeedConflictError("seed would overwrite a non-synthetic evidence row")
    seen = now - timedelta(days=item.age_days)
    values = {
        "indicator_type": "account",
        "indicator_key": key,
        "indicator_display": masked,
        "scam_type": item.scam_type,
        "source": item.source,
        "status": item.status,
        "source_url": item.source_url,
        "distinct_reporters": item.distinct_reporters,
        "first_seen": seen,
        "last_seen": seen,
        "expires_at": expires_at(item.status, seen),
        "is_synthetic": True,
    }
    refresh = {
        k: v for k, v in values.items() if k not in ("indicator_key", "scam_type", "first_seen")
    }
    session.execute(
        pg_insert(Evidence)
        .values(**values)
        .on_conflict_do_update(constraint="uq_evidence_dedup", set_=refresh)
    )


def apply_seed(
    session: Session, bundle: SeedBundle, hmac_key: bytes, *, now: datetime | None = None
) -> dict[str, int]:
    """Upsert the bundle in the caller's transaction and return how many records of each kind."""
    moment = now or datetime.now(UTC)
    for org in bundle.orgs:
        _apply_org(session, org, hmac_key)
    for group in bundle.groups:
        _apply_group(session, group, hmac_key, moment)
    for item in bundle.evidence:
        _apply_evidence(session, item, hmac_key, moment)
    return {
        "orgs": len(bundle.orgs),
        "groups": len(bundle.groups),
        "evidence": len(bundle.evidence),
    }
