"""Bank table: 6-digit NAPAS BIN <-> short name <-> aliases (K01, T-07, T-39).

Scope (D-104(C), replaces the 10-bank rule of D-042): `data/bank_aliases.json` is a versioned
snapshot of the VietQR institution list. An entry is accepted (`decode_supported`) only if it has
a transfer or lookup capability, a 6-digit BIN and passes the encode/parse round-trip tests; the
other entries stay in the file for provenance and raise `UnknownBankError`. A BIN or name is
accepted only if it is in the accepted set, never because of a prefix such as `9704`. Matching is
exact after `normalize_text` (D-020): no fuzzy matching.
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
INSTITUTION_TYPES = frozenset({"bank", "e_wallet", "foreign_bank_branch", "other"})
VERIFICATION_LEVELS = frozenset({"spec-only", "real-world-tested"})
# Where the BIN comes from: SBV list (PRIMARY) for the 10 MVP banks, VietQR snapshot otherwise.
BIN_SOURCES = frozenset({"sbv-primary", "vietqr-secondary"})


class UnknownBankError(ValueError):
    """The bank is not in the supported table (API error code `unknown_bank`)."""


@dataclass(frozen=True, slots=True)
class Bank:
    bank_bin: str
    short_name: str  # contract `bank_short`, e.g. "VCB"
    name: str
    # Snapshot provenance and capabilities. Defaults keep hand-built Banks valid in tests.
    code: str = ""
    institution_type: str = "bank"
    decode_supported: bool = True
    transfer_supported: bool = False
    lookup_supported: bool = False  # informational for T-40; does not mean lookup works here
    verification: str = "spec-only"
    bin_source: str = "vietqr-secondary"


def _flag(record: Mapping[str, Any], field: str, bank_bin: str) -> bool:
    value = record.get(field)
    if not isinstance(value, bool):
        raise ValueError(f"{field} of BIN {bank_bin} must be a boolean")
    return value


def _bank_from_record(record: Mapping[str, Any], bank_bin: str, *, strict: bool) -> Bank:
    short_name, name = str(record["short_name"]), str(record["name"])
    # The legacy shape (no capability fields) is only for hand-built test tables; the real data
    # file is loaded with strict=True and must carry every v2 field.
    if "decode_supported" not in record and not strict:
        return Bank(bank_bin, short_name, name, short_name)
    if record.get("institution_type") not in INSTITUTION_TYPES:
        raise ValueError(f"invalid institution_type for BIN {bank_bin}")
    if record.get("verification") not in VERIFICATION_LEVELS:
        raise ValueError(f"invalid verification for BIN {bank_bin}")
    if record.get("bin_source") not in BIN_SOURCES:
        raise ValueError(f"invalid bin_source for BIN {bank_bin}")
    code = record.get("code")
    if not isinstance(code, str) or not code.strip():
        raise ValueError(f"missing code for BIN {bank_bin}")
    return Bank(
        bank_bin,
        short_name,
        name,
        code,
        str(record["institution_type"]),
        _flag(record, "decode_supported", bank_bin),
        _flag(record, "transfer_supported", bank_bin),
        _flag(record, "lookup_supported", bank_bin),
        str(record["verification"]),
        str(record["bin_source"]),
    )


class BankTable:
    """Immutable lookup built from records; every BIN and alias maps to exactly one bank."""

    def __init__(
        self,
        banks: tuple[Bank, ...],
        keys: Mapping[str, Bank],
        sources: Mapping[str, str],
        all_institutions: tuple[Bank, ...] | None = None,
        snapshot: Mapping[str, Any] | None = None,
    ) -> None:
        # Read-only views: the table is cached and shared, so callers must not be able to edit it.
        self.banks = banks  # accepted banks only: dropdown, resolve, by_bin
        self.all_institutions = all_institutions if all_institutions is not None else banks
        self.snapshot: Mapping[str, Any] = MappingProxyType(dict(snapshot or {}))
        self.sources: Mapping[str, str] = MappingProxyType(dict(sources))
        self._keys: Mapping[str, Bank] = MappingProxyType(dict(keys))
        # BIN acceptance comes only from the BIN column, never from a BIN-like alias.
        self._by_bin: Mapping[str, Bank] = MappingProxyType({b.bank_bin: b for b in banks})

    @classmethod
    def from_records(
        cls,
        records: Sequence[Mapping[str, Any]],
        sources: Mapping[str, str] | None = None,
        snapshot: Mapping[str, Any] | None = None,
        *,
        strict: bool = False,
    ) -> Self:
        """Validate records and build the table; raises ValueError on any ambiguity."""
        accepted: list[Bank] = []
        everything: list[Bank] = []
        keys: dict[str, Bank] = {}  # accepted banks only
        claimed: set[str] = set()  # every normalised BIN/code/name/alias of ALL institutions
        seen_bins: set[str] = set()
        seen_codes: set[str] = set()

        def add_key(raw: str, bank: Bank) -> None:
            key = normalize_text(raw)
            if not key:
                raise ValueError(f"empty alias for BIN {bank.bank_bin}")
            # Checked against rejected entries too, so an accepted alias can never equal the
            # BIN/code/alias of an institution we refuse (that would hide a data-entry mistake).
            if key in claimed:
                raise ValueError(f"duplicate alias {key!r}")
            claimed.add(key)
            if bank.decode_supported:
                keys[key] = bank

        for record in records:
            bank_bin = str(record["bank_bin"])
            if not _BIN_RE.fullmatch(bank_bin):
                raise ValueError(f"invalid BIN {bank_bin!r}: must be 6 ASCII digits")
            if bank_bin in seen_bins:
                raise ValueError(f"duplicate BIN {bank_bin}")
            seen_bins.add(bank_bin)

            bank = _bank_from_record(record, bank_bin, strict=strict)
            if bank.code in seen_codes:
                raise ValueError(f"duplicate code {bank.code!r}")
            seen_codes.add(bank.code)
            aliases = record.get("aliases", [])
            if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
                raise ValueError(f"aliases of BIN {bank_bin} must be a list of strings")
            everything.append(bank)
            if bank.decode_supported:
                accepted.append(bank)  # rejected entries get no keys: every lookup raises
            own = {bank_bin, normalize_text(bank.short_name)}
            add_key(bank_bin, bank)
            add_key(bank.short_name, bank)
            for extra in (bank.code, *aliases):
                if normalize_text(extra) in own or extra == bank_bin:
                    continue  # already a key of this bank
                own.add(normalize_text(extra))
                add_key(extra, bank)

        return cls(tuple(accepted), keys, sources or {}, tuple(everything), snapshot)

    def resolve(self, value: str) -> Bank:
        """Resolve a BIN, short name or alias; raises UnknownBankError if not accepted."""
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
    return BankTable.from_records(data["banks"], data["sources"], data["snapshot"], strict=True)


def resolve_bank(value: str) -> Bank:
    return load_bank_table().resolve(value)


def bank_by_bin(bank_bin: str) -> Bank:
    return load_bank_table().by_bin(bank_bin)
