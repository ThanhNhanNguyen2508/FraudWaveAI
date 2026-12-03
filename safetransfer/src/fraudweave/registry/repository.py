"""Read access to the Org Registry and Group Trust (T-16, contract v0.1 s5.4, s5.5).

Rows come back as frozen dataclasses so the policy and the service never touch ORM objects.
Org matching is exact after `normalize_text` (D-020): no fuzzy matching. Only `recipient_key`s are
ever read; raw account numbers do not exist in the database.
"""

from dataclasses import dataclass
from datetime import date

from sqlalchemy import select
from sqlalchemy.orm import Session

from fraudweave.common.text import normalize_text
from fraudweave.storage.models import (
    Group,
    GroupAnchor,
    GroupFundAccount,
    Org,
    OrgOfficialAccount,
)

MAX_SEARCH_RESULTS = 50  # the registry holds 10 to 50 orgs (G3)


@dataclass(frozen=True, slots=True)
class OrgRecord:
    org_id: str
    name: str
    aliases: tuple[str, ...]
    domains: tuple[str, ...]
    hotlines: tuple[str, ...]
    never_asks: tuple[str, ...]
    source_url: str
    verified_at: date
    official_account_keys: frozenset[str]
    is_synthetic: bool

    def has_official_account(self, recipient_key: str) -> bool:
        return recipient_key in self.official_account_keys


@dataclass(frozen=True, slots=True)
class AnchorRecord:
    role: str
    member_hash: str
    display_name: str | None


@dataclass(frozen=True, slots=True)
class GroupTrust:
    guild_hash: str
    payment_policy: str  # declared_accounts_only | none
    anchors: tuple[AnchorRecord, ...]
    fund_account_keys: frozenset[str]
    is_synthetic: bool

    def declares_account(self, recipient_key: str) -> bool:
        return recipient_key in self.fund_account_keys


def _org_record(session: Session, org: Org) -> OrgRecord:
    keys = session.scalars(
        select(OrgOfficialAccount.recipient_key).where(OrgOfficialAccount.org_id == org.org_id)
    )
    return OrgRecord(
        org_id=org.org_id,
        name=org.name,
        aliases=tuple(org.aliases),
        domains=tuple(org.domains),
        hotlines=tuple(org.hotlines),
        never_asks=tuple(org.never_asks),
        source_url=org.source_url,
        verified_at=org.verified_at,
        official_account_keys=frozenset(keys),
        is_synthetic=org.is_synthetic,
    )


def get_org(session: Session, org_id: str, *, include_synthetic: bool) -> OrgRecord | None:
    """Return one org; a synthetic org is hidden when `include_synthetic` is False (live)."""
    org = session.get(Org, org_id)
    if org is None or (org.is_synthetic and not include_synthetic):
        return None
    return _org_record(session, org)


def find_orgs_by_official_account(
    session: Session, recipient_key: str, *, include_synthetic: bool
) -> tuple[OrgRecord, ...]:
    """Every org in scope that lists this account as official, ordered by `org_id` (D-118).

    Reverse lookup by `recipient_key` (indexed). Synthetic orgs are filtered in SQL when
    `include_synthetic` is False, so a live check never sees them. No default: a caller that
    forgets the flag fails instead of leaking demo data.
    """
    query = (
        select(Org)
        .join(OrgOfficialAccount, OrgOfficialAccount.org_id == Org.org_id)
        .where(OrgOfficialAccount.recipient_key == recipient_key)
        .order_by(Org.org_id)
    )
    if not include_synthetic:
        query = query.where(Org.is_synthetic.is_(False))
    return tuple(_org_record(session, org) for org in session.scalars(query))


def find_org_by_claim(
    session: Session, claimed_org_raw: str | None, *, include_synthetic: bool
) -> OrgRecord | None:
    """Resolve the text a user claimed to a registry org, or None if it does not resolve.

    The claim must equal an org's name or one of its aliases after `normalize_text`. A claim that
    matches two different orgs is treated as unresolved: the policy then falls back to amber
    (`org_not_in_registry`), never to a verdict that trusts a guess. The registry is small
    (10 to 50 orgs), so matching in Python avoids a second, normalised alias column.
    Without `include_synthetic` demo orgs are left out before matching, so they cannot even make a
    live claim ambiguous.
    """
    if not claimed_org_raw or not claimed_org_raw.strip():
        return None
    wanted = normalize_text(claimed_org_raw)
    matches = [
        org
        for org in session.scalars(select(Org))
        if (include_synthetic or not org.is_synthetic)
        and wanted in {normalize_text(label) for label in (org.name, *org.aliases)}
    ]
    if len(matches) != 1:
        return None
    return _org_record(session, matches[0])


def get_group_trust(
    session: Session, guild_hash: str | None, *, include_synthetic: bool
) -> GroupTrust | None:
    """Return the trust settings of one guild, or None if it never ran `/setup`.

    A synthetic (demo) group is hidden when `include_synthetic` is False, as for live verdicts.
    The flag has no default: a caller that forgets it fails instead of leaking demo data.
    """
    if not guild_hash:
        return None
    group = session.get(Group, guild_hash)
    if group is None or (group.is_synthetic and not include_synthetic):
        return None
    anchors = session.scalars(
        select(GroupAnchor)
        .where(GroupAnchor.guild_hash == guild_hash)
        .order_by(GroupAnchor.role, GroupAnchor.member_hash)
    )
    keys = session.scalars(
        select(GroupFundAccount.recipient_key).where(GroupFundAccount.guild_hash == guild_hash)
    )
    return GroupTrust(
        guild_hash=group.guild_hash,
        payment_policy=group.payment_policy,
        anchors=tuple(AnchorRecord(a.role, a.member_hash, a.display_name) for a in anchors),
        fund_account_keys=frozenset(keys),
        is_synthetic=group.is_synthetic,
    )


def search_orgs(
    session: Session, query: str | None, limit: int = MAX_SEARCH_RESULTS
) -> list[OrgRecord]:
    """List orgs whose id, name or an alias contains `query` (after `normalize_text`), by name.

    This is for autocomplete only. It is looser than `find_org_by_claim` on purpose and must never
    feed a verdict: claims still resolve by exact match (D-020).
    """
    wanted = normalize_text(query) if query and query.strip() else ""
    orgs = session.scalars(select(Org).order_by(Org.name, Org.org_id))
    found = [
        org
        for org in orgs
        if not wanted
        or any(wanted in normalize_text(label) for label in (org.org_id, org.name, *org.aliases))
    ]
    return [_org_record(session, org) for org in found[:limit]]
