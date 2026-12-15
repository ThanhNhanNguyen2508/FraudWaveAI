"""Official channels of organisations (accounts, domains, hotlines).

A listed channel is never a conduit: it neither passes nor receives risk, even when a scammer
pastes it into a message to look legitimate. It stays visible, marked as official and abused.
The file has the shape of SafeTransfer's `data/seed/orgs.json`, so that file can be used as is.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path

from fraudwave_atlas import keys
from fraudwave_atlas.contracts import Indicator

DEFAULT_REGISTRY = Path(__file__).resolve().parents[2] / "data" / "official.json"


@dataclass
class Official:
    org: str
    indicator: Indicator


@dataclass
class Registry:
    entries: dict[str, Official] = field(default_factory=dict)  # node id -> entry
    aliases: dict[str, str] = field(default_factory=dict)  # lowercase alias -> org name

    def __contains__(self, node_id: str) -> bool:
        return node_id in self.entries

    def org_of(self, node_id: str) -> str | None:
        entry = self.entries.get(node_id)
        return entry.org if entry else None

    def org_name(self, claimed: str | None) -> str | None:
        """One label per organisation, whatever id or alias the sender used."""
        return self.aliases.get(claimed.lower(), claimed) if claimed else None

    def add(self, org: str, indicator: Indicator) -> None:
        self.entries[indicator.node_id] = Official(org, indicator)


def load(path: Path | None = None, key: bytes | None = None) -> Registry:
    """Read the registry; raw numbers are hashed while reading and not kept."""
    reg = Registry()
    path = path or DEFAULT_REGISTRY
    if not path.exists():
        return reg
    key = key or keys.active_key()
    for org in json.loads(path.read_text(encoding="utf-8"))["orgs"]:
        name = org["name"]
        for alias in [name, org.get("org_id") or name, *org.get("aliases", [])]:
            reg.aliases[alias.lower()] = name
        for domain in org.get("domains", []):
            reg.add(name, Indicator(type="domain", key=domain, display=domain))
        for phone in org.get("hotlines", []):
            ind = Indicator(type="phone", key=keys.phone_key(phone, key), display=keys.mask_phone(phone))
            reg.add(name, ind)
        for acc in org.get("official_accounts", []):
            bank = acc["bank"]
            bank_bin = keys.BANK_BINS.get(bank)
            if not bank_bin:
                continue
            ind = Indicator(
                type="account",
                key=keys.recipient_key(bank_bin, acc["account_no"], key),
                display=keys.mask_account(acc["account_no"]),
                bank=bank,
            )
            reg.add(name, ind)
    return reg
