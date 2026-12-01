"""recipient_key: the only thing stored in place of an account number (contract v0.1 s4.1, K01).

recipient_key = "rk_" + hex(HMAC_SHA256(FW_HMAC_KEY, f"acct:{bin}:{account_no}"))[:32]

The inputs must already be normalised: hashing never cleans them, so "0071 001" and "0071001"
cannot end up sharing a key by accident. Error messages never contain the account number or the
key. Rotating FW_HMAC_KEY changes every recipient_key, so it is not rotated during the contest.
"""

import hashlib
import hmac
import os
import re
from collections.abc import Mapping

HMAC_KEY_ENV = "FW_HMAC_KEY"
# `.env.example` asks for 32 random bytes as hex (64 characters); this only blocks placeholders.
MIN_HMAC_KEY_LENGTH = 32
BIN_RE = re.compile(r"[0-9]{6}")
ACCOUNT_NUMBER_RE = re.compile(r"[0-9]{6,19}")  # ASCII digits only; contract s4.1 rule 1


class InvalidHmacKeyError(ValueError):
    """FW_HMAC_KEY is missing, too short, or empty."""


def hmac_key_from_env(environ: Mapping[str, str] | None = None) -> bytes:
    """Read FW_HMAC_KEY and return its UTF-8 bytes (the string is used as-is, not hex-decoded).

    Surrounding whitespace is stripped so a stray newline in `.env` cannot change every key.
    """
    env = os.environ if environ is None else environ
    value = env.get(HMAC_KEY_ENV, "").strip()
    if len(value) < MIN_HMAC_KEY_LENGTH:
        raise InvalidHmacKeyError(
            f"{HMAC_KEY_ENV} must be set to at least {MIN_HMAC_KEY_LENGTH} characters"
        )
    return value.encode("utf-8")


def recipient_key(bank_bin: str, account_no: str, hmac_key: bytes) -> str:
    """Return the `rk_` key for a normalised 6-digit BIN and 6-19 digit account number."""
    if not BIN_RE.fullmatch(bank_bin):
        raise ValueError("invalid BIN: must be 6 ASCII digits")
    if not ACCOUNT_NUMBER_RE.fullmatch(account_no):
        raise ValueError("invalid account: must be 6-19 ASCII digits and already normalised")
    if not hmac_key:
        raise InvalidHmacKeyError("empty HMAC key")
    digest = hmac.new(hmac_key, f"acct:{bank_bin}:{account_no}".encode(), hashlib.sha256)
    return f"rk_{digest.hexdigest()[:32]}"
