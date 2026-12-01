"""B3: look up the claimed organisation and the guild's declared fund accounts.

Facts (official domains, hotlines, accounts) come from TV3's Org Registry and Group Trust, never
from the model. Two sources share one interface:
- `SqlDirectory`: TV3's Postgres through `fraudweave.registry.repository` (inside the app).
- `JsonDirectory`: a registry file in the TV3 seed format (`orgs.json`), for tests, the CLI and
  running without a database.

Org matching follows TV3 (D-020): exact match of name or alias after `normalize_text`; a claim
that matches two orgs is unresolved. Guardian additionally looks for a registry alias *inside* the
org span the model found ("Tổng đài Vietcombank" -> Vietcombank), longest alias first.
"""

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from fraudweave.common.banks import UnknownBankError
from fraudweave.common.normalize import InvalidRecipientError, normalize_manual_recipient
from fraudweave.common.text import normalize_text

from fraudweave_guardian.indicators import normalize_phone
from fraudweave_guardian.textfold import keyword_pattern

MIN_ALIAS_IN_SPAN = 3  # shorter aliases ("TP") are too ambiguous to find inside a span


@dataclass(frozen=True, slots=True)
class OrgFacts:
    org_id: str
    name: str
    aliases: tuple[str, ...]
    domains: tuple[str, ...]  # lowercase
    hotlines: tuple[str, ...]  # normalised like `indicators.normalize_phone`
    official_account_keys: frozenset[str]
    never_asks: tuple[str, ...]
    is_synthetic: bool

    def brand_tokens(self) -> tuple[str, ...]:
        """Folded, space-free names used to spot look-alike domains (vietcombank, vcb...)."""
        tokens = {normalize_text(a).replace(" ", "") for a in (self.name, *self.aliases)}
        for domain in self.domains:
            tokens.add(domain.split(".")[0])
        return tuple(sorted(t for t in tokens if len(t) >= 3 and t.isascii() and t.isalnum()))

    def owns_domain(self, host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.domains)


class Directory(Protocol):
    def find_org(self, claimed: str) -> OrgFacts | None: ...

    def group_fund_keys(self, guild_hash: str) -> frozenset[str] | None:
        """Declared fund account keys when the guild set `declared_accounts_only`, else None."""
        ...


def _match(orgs: Iterable[OrgFacts], claimed: str) -> OrgFacts | None:
    orgs = list(orgs)
    key = normalize_text(claimed)
    if not key:
        return None
    exact = {o.org_id: o for o in orgs if key in {normalize_text(x) for x in (o.name, *o.aliases)}}
    if len(exact) == 1:
        return next(iter(exact.values()))
    if exact:
        return None  # ambiguous: never guess
    best: dict[str, tuple[int, OrgFacts]] = {}
    for org in orgs:
        for alias in (org.name, *org.aliases):
            alias_key = normalize_text(alias)
            if (
                len(alias_key) >= MIN_ALIAS_IN_SPAN
                and keyword_pattern(alias_key).search(key)
                and len(alias_key) > best.get(org.org_id, (0, org))[0]
            ):
                best[org.org_id] = (len(alias_key), org)
    if not best:
        return None
    ranked = sorted(best.values(), key=lambda item: -item[0])
    if len(ranked) > 1 and ranked[0][0] == ranked[1][0]:
        return None
    return ranked[0][1]


class JsonDirectory:
    """Registry and groups loaded from TV3-format JSON files."""

    def __init__(
        self,
        orgs: list[OrgFacts],
        groups: dict[str, frozenset[str]] | None = None,
        *,
        include_synthetic: bool,
    ) -> None:
        self._orgs = [o for o in orgs if include_synthetic or not o.is_synthetic]
        self._groups = groups or {}

    @classmethod
    def from_files(
        cls,
        orgs_file: Path,
        hmac_key: bytes,
        *,
        include_synthetic: bool,
        groups_file: Path | None = None,
    ) -> "JsonDirectory":
        data = json.loads(Path(orgs_file).read_text(encoding="utf-8"))
        orgs = [_org_from_seed(item, hmac_key) for item in data["orgs"]]
        groups: dict[str, frozenset[str]] = {}
        if groups_file is not None:
            gdata = json.loads(Path(groups_file).read_text(encoding="utf-8"))
            for group in gdata.get("groups", []):
                if group.get("synthetic", False) and not include_synthetic:
                    continue
                if group.get("payment_policy") != "declared_accounts_only":
                    continue
                groups[group["guild_hash"]] = frozenset(
                    _keys(
                        group.get("fund_accounts", group.get("declared_fund_accounts", [])),
                        hmac_key,
                    )
                )
        return cls(orgs, groups, include_synthetic=include_synthetic)

    def find_org(self, claimed: str) -> OrgFacts | None:
        return _match(self._orgs, claimed)

    def group_fund_keys(self, guild_hash: str) -> frozenset[str] | None:
        return self._groups.get(guild_hash)


def _keys(accounts: list[dict[str, str]], hmac_key: bytes) -> list[str]:
    keys = []
    for account in accounts:
        try:
            keys.append(
                normalize_manual_recipient(
                    account["bank"], account["account_no"], hmac_key
                ).recipient_key
            )
        except (InvalidRecipientError, UnknownBankError):
            continue
    return keys


def _org_from_seed(item: dict, hmac_key: bytes) -> OrgFacts:
    return OrgFacts(
        org_id=item["org_id"],
        name=item["name"],
        aliases=tuple(item.get("aliases", [])),
        domains=tuple(d.lower().removeprefix("www.") for d in item.get("domains", [])),
        hotlines=tuple(normalize_phone(h) for h in item.get("hotlines", [])),
        official_account_keys=frozenset(_keys(item.get("official_accounts", []), hmac_key)),
        never_asks=tuple(item.get("never_asks", [])),
        is_synthetic=bool(item.get("synthetic", False)),
    )


class SqlDirectory:
    """TV3's registry and group trust in Postgres (read only)."""

    def __init__(self, session_factory: Callable, *, include_synthetic: bool) -> None:
        self._sessions = session_factory
        self._include_synthetic = include_synthetic

    def _all_orgs(self, session) -> list[OrgFacts]:  # noqa: ANN001
        from fraudweave.registry.repository import get_org
        from fraudweave.storage.models import Org
        from sqlalchemy import select

        ids = session.scalars(select(Org.org_id)).all()
        facts = []
        for org_id in ids:
            record = get_org(session, org_id, include_synthetic=self._include_synthetic)
            if record is not None:
                facts.append(_org_from_record(record))
        return facts

    def find_org(self, claimed: str) -> OrgFacts | None:
        from fraudweave.registry.repository import find_org_by_claim

        with self._sessions() as session:
            record = find_org_by_claim(session, claimed, include_synthetic=self._include_synthetic)
            if record is not None:
                return _org_from_record(record)
            # the registry is small (10-50 orgs): look for an alias inside the span in Python
            return _match(self._all_orgs(session), claimed)

    def group_fund_keys(self, guild_hash: str) -> frozenset[str] | None:
        from fraudweave.registry.repository import get_group_trust

        with self._sessions() as session:
            group = get_group_trust(session, guild_hash, include_synthetic=self._include_synthetic)
        if group is None or group.payment_policy != "declared_accounts_only":
            return None
        return frozenset(group.fund_account_keys)


def _org_from_record(record) -> OrgFacts:  # noqa: ANN001  (fraudweave OrgRecord)
    return OrgFacts(
        org_id=record.org_id,
        name=record.name,
        aliases=tuple(record.aliases),
        domains=tuple(d.lower().removeprefix("www.") for d in record.domains),
        hotlines=tuple(normalize_phone(h) for h in record.hotlines),
        official_account_keys=frozenset(record.official_account_keys),
        never_asks=tuple(record.never_asks),
        is_synthetic=record.is_synthetic,
    )
