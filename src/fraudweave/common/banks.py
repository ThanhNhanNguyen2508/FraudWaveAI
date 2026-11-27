"""Bank table: 6-digit NAPAS BIN <-> short name <-> aliases (K01, T-07).

MVP scope (D-042): only the banks listed in `data/bank_aliases.json`, each with a source row in
docs/vietqr-spec-notes.md. A BIN or name is accepted only if it is in the table, never because
of a prefix such as `9704`. Matching is exact after `normalize_text` (D-020): no fuzzy matching.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any, Self

from fraudweave.common.text import normalize_text

_BIN_RE = re.compile(r"[0-9]{6}")
_DATA_FILE = "bank_aliases.json"


class UnknownBankError(ValueError):
    """The bank is not in the supported table (API error code `unknown_bank`)."""


@dataclass(frozen=True, slots=True)
class Bank:
    bank_bin: str
    short_name: str  # contract `bank_short`, e.g. "VCB"
    name: str


class BankTable:
    """Immutable lookup built from records; every BIN and alias maps to exactly one bank."""

    def __init__(
        self,
        banks: tuple[Bank, ...],
        keys: Mapping[str, Bank],
        sources: Mapping[str, str],
    ) -> None:
        # Read-only views: the table is cached and shared, so callers must not be able to edit it.
        self.banks = banks
        self.sources: Mapping[str, str] = MappingProxyType(dict(sources))
        self._keys: Mapping[str, Bank] = MappingProxyType(dict(keys))
        # BIN acceptance comes only from the BIN column, never from a BIN-like alias.
        self._by_bin: Mapping[str, Bank] = MappingProxyType({b.bank_bin: b for b in banks})

    @classmethod
    def from_records(
        cls,
        records: Sequence[Mapping[str, Any]],
        sources: Mapping[str, str] | None = None,
    ) -> Self:
        """Validate records and build the table; raises ValueError on any ambiguity."""
        banks: list[Bank] = []
        keys: dict[str, Bank] = {}
        seen_bins: set[str] = set()

        def add_key(raw: str, bank: Bank) -> None:
            key = normalize_text(raw)
            if not key:
                raise ValueError(f"empty alias for BIN {bank.bank_bin}")
            if key in keys:
                raise ValueError(f"duplicate alias {key!r}")
            keys[key] = bank

        for record in records:
            bank_bin = str(record["bank_bin"])
            if not _BIN_RE.fullmatch(bank_bin):
                raise ValueError(f"invalid BIN {bank_bin!r}: must be 6 ASCII digits")
            if bank_bin in seen_bins:
                raise ValueError(f"duplicate BIN {bank_bin}")
            seen_bins.add(bank_bin)

            bank = Bank(bank_bin, str(record["short_name"]), str(record["name"]))
            banks.append(bank)
            add_key(bank_bin, bank)
            add_key(bank.short_name, bank)
            aliases = record.get("aliases", [])
            if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
                raise ValueError(f"aliases of BIN {bank_bin} must be a list of strings")
            for alias in aliases:
                if normalize_text(alias) in (normalize_text(bank.short_name), bank_bin):
                    continue  # the short name and BIN are already keys of this bank
                add_key(alias, bank)

        return cls(tuple(banks), keys, sources or {})

    def resolve(self, value: str) -> Bank:
        """Resolve a BIN, short name or alias; raises UnknownBankError if not in the table."""
        bank = self._keys.get(normalize_text(value))
        if bank is None:
            raise UnknownBankError("unknown bank")
        return bank

    def by_bin(self, bank_bin: str) -> Bank:
        """Resolve an exact 6-digit BIN only (used when a QR carries a BIN)."""
        bank = self._by_bin.get(bank_bin)
        if bank is None:
            raise UnknownBankError("unknown bank")
        return bank

    def alias_keys(self, bank_bin: str) -> frozenset[str]:
        """Normalised keys (BIN, short name, aliases) that resolve to this BIN."""
        return frozenset(k for k, b in self._keys.items() if b.bank_bin == bank_bin)


@cache
def load_bank_table() -> BankTable:
    text = resources.files("fraudweave.common").joinpath("data", _DATA_FILE).read_text("utf-8")
    data = json.loads(text)
    return BankTable.from_records(data["banks"], data["sources"])


def resolve_bank(value: str) -> Bank:
    return load_bank_table().resolve(value)


def bank_by_bin(bank_bin: str) -> Bank:
    return load_bank_table().by_bin(bank_bin)
