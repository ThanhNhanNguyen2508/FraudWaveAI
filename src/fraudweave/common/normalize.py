"""Recipient normalisation (contract v0.1 s4.1 rules 1, 2 and 4, K01).

Manual input is handled by `normalize_manual_recipient`; the VietQR parser (T-10) reuses
`normalize_account_number` and `build_recipient` so both paths give the same recipient_key.
Raw account numbers live only in local variables; they are never logged and never put in an error
message. Callers map the errors to API codes: InvalidRecipientError -> `invalid_recipient`,
UnknownBankError -> `unknown_bank` (both HTTP 422).
"""

from typing import Literal

from fraudweave.common.banks import Bank, resolve_bank
from fraudweave.common.contracts import NormalizedRecipient
from fraudweave.common.hashing import ACCOUNT_NUMBER_RE, recipient_key

_DROP_SEPARATORS = str.maketrans("", "", ".-")


class InvalidRecipientError(ValueError):
    """The account number cannot be normalised (API error code `invalid_recipient`)."""


def normalize_account_number(raw: str) -> str:
    """Remove whitespace, `.` and `-`, then require 6-19 ASCII digits; leading zeros are kept."""
    cleaned = "".join(raw.split()).translate(_DROP_SEPARATORS)
    if not ACCOUNT_NUMBER_RE.fullmatch(cleaned):
        raise InvalidRecipientError("account number must be 6-19 digits")
    return cleaned


def mask_account(account_no: str) -> str:
    """Hide all but the last four digits, keeping the length (e.g. `******7890`)."""
    if not ACCOUNT_NUMBER_RE.fullmatch(account_no):
        raise InvalidRecipientError("account number must be 6-19 digits")
    return "*" * (len(account_no) - 4) + account_no[-4:]


def build_recipient(
    bank: Bank,
    account_no: str,
    hmac_key: bytes,
    *,
    source: Literal["manual", "vietqr"],
    qr_amount: int | None = None,
    qr_memo: str | None = None,
) -> NormalizedRecipient:
    """Build the response-side recipient from a known bank and an already normalised account."""
    return NormalizedRecipient(
        bank_bin=bank.bank_bin,
        bank_short=bank.short_name,
        account_masked=mask_account(account_no),
        recipient_key=recipient_key(bank.bank_bin, account_no, hmac_key),
        kind="account",
        source=source,
        qr_amount=qr_amount,
        qr_memo=qr_memo,
    )


def normalize_manual_recipient(bank: str, account_no: str, hmac_key: bytes) -> NormalizedRecipient:
    """Resolve the bank, clean the account number, and build the response-side recipient."""
    bank_info = resolve_bank(bank)
    account = normalize_account_number(account_no)
    return build_recipient(bank_info, account, hmac_key, source="manual")
