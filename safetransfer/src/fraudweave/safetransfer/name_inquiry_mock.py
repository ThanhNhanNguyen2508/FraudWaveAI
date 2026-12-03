"""Name inquiry mock (T-18): who holds an account, for synthetic accounts only.

SafeTransfer never calls a bank (SPEC s2: real name inquiry is out of scope). The mock reads
`data/mock/name_inquiry.json`, turns each synthetic account into a `recipient_key` in memory, and
answers by key. An account that is not listed has `holder_type = unknown`, which never fires C3
(D-036).
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict

from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import NameInquiry
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import normalize_account_number
from fraudweave.storage.seed import SeedAccount

UNKNOWN_HOLDER = NameInquiry(holder_name_masked="***", holder_type="unknown", source="mock")


class NameInquiryProvider(Protocol):
    def lookup(self, recipient_key: str) -> NameInquiry: ...


class _Holder(SeedAccount):
    holder_type: Literal["personal", "organization", "unknown"]
    holder_name_masked: str


class _HolderFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    synthetic: Literal[True]
    holders: list[_Holder]


class NameInquiryMock:
    """Immutable lookup from `recipient_key` to the mock holder."""

    def __init__(self, holders: Mapping[str, NameInquiry]) -> None:
        self._holders = dict(holders)

    @classmethod
    def from_file(cls, path: Path, hmac_key: bytes) -> "NameInquiryMock":
        """Load and validate the file; a bad record (real-looking account, unknown bank) raises."""
        data = _HolderFile.model_validate(json.loads(path.read_text(encoding="utf-8")))
        holders: dict[str, NameInquiry] = {}
        for holder in data.holders:
            key = recipient_key(
                resolve_bank(holder.bank).bank_bin,
                normalize_account_number(holder.account_no),
                hmac_key,
            )
            if key in holders:
                raise ValueError("an account is listed twice in the name inquiry file")
            holders[key] = NameInquiry(
                holder_name_masked=holder.holder_name_masked,
                holder_type=holder.holder_type,
                source="mock",
            )
        return cls(holders)

    def lookup(self, recipient_key: str) -> NameInquiry:
        return self._holders.get(recipient_key, UNKNOWN_HOLDER)


def mock_lookup_entries(path: Path) -> dict[tuple[str, str], str]:
    """`(bank_bin, account_no) -> masked holder name` for the synthetic account lookup (T-42).

    Same file and validation as `NameInquiryMock`. The keys are raw synthetic account numbers
    (`999000` range only, enforced by the file model), so they are safe to hold in memory.
    """
    data = _HolderFile.model_validate(json.loads(path.read_text(encoding="utf-8")))
    return {
        (
            resolve_bank(h.bank).bank_bin,
            normalize_account_number(h.account_no),
        ): h.holder_name_masked
        for h in data.holders
    }
