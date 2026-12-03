"""Which data a web check may use: the server decides, never the page (T-42, D-114).

- `FW_WEB_MODE=demo` (local/test only) is always the synthetic scope.
- `live` is the real scope, except inside a valid test session and only for an account in the
  synthetic range (`999000`). `999100` is the non-synthetic test range and is always real.
An unreadable account counts as real: the service then answers with its usual 422.
"""

from typing import Literal

from fraudweave.common.contracts import RecipientInput
from fraudweave.common.golden import SYNTHETIC_ACCOUNT_PREFIX
from fraudweave.common.normalize import normalize_account_number
from fraudweave.common.vietqr.parse import vietqr_account_number

Scope = Literal["synthetic", "real"]


def account_digits(recipient: RecipientInput) -> str | None:
    """The normalised account digits (memory only), or None when the input cannot be read."""
    try:
        if recipient.vietqr_payload:
            return vietqr_account_number(recipient.vietqr_payload)
        return normalize_account_number(recipient.account_no or "")
    except (
        ValueError
    ):  # InvalidQrError, InvalidRecipientError and UnknownBankError are all ValueErrors
        return None


def resolve_scope(mode: str, session_valid: bool, account_no: str | None) -> Scope:
    if mode == "demo":
        return "synthetic"
    if session_valid and account_no is not None and account_no.startswith(SYNTHETIC_ACCOUNT_PREFIX):
        return "synthetic"
    return "real"
