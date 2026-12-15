"""Keyed hashing, identical to SafeTransfer so both sides name an account the same way.

`recipient_key` repeats the formula of `safetransfer/src/fraudweave/common/hashing.py`
(contract v0.1 s4.1). Atlas stays a standalone package, so it is repeated here and pinned by a
test instead of imported. Raw numbers live only in the caller's local variables.

With `FW_HMAC_KEY` set (the same value SafeTransfer uses), graph keys line up with real checks.
Without it a public demo key is used: synthetic data only, and nothing matches SafeTransfer.
"""

import hashlib
import hmac
import os

HMAC_KEY_ENV = "FW_HMAC_KEY"
MIN_KEY_LENGTH = 32
DEMO_KEY = b"atlas-demo-key-not-a-secret-0123456789"
SYNTHETIC_PREFIX = "999000"  # SafeTransfer's synthetic account range

BANK_BINS = {
    "VCB": "970436",
    "MB": "970422",
    "TCB": "970407",
    "ACB": "970416",
    "VPB": "970432",
    "TPB": "970423",
    "BIDV": "970418",
    "Agribank": "970405",
    "VIB": "970441",
    "Sacombank": "970403",
}


def configured_key() -> bytes | None:
    """The shared FW_HMAC_KEY, or None when it is not set (or is a placeholder)."""
    value = os.environ.get(HMAC_KEY_ENV, "").strip()
    return value.encode() if len(value) >= MIN_KEY_LENGTH else None


def active_key() -> bytes:
    return configured_key() or DEMO_KEY


def _digest(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()[:32]


def recipient_key(bank_bin: str, account_no: str, key: bytes) -> str:
    return "rk_" + _digest(key, f"acct:{bank_bin}:{account_no}")


def phone_key(phone: str, key: bytes) -> str:
    """Keyed, not a bare hash: a phone number is short enough to brute-force without the key."""
    return "ph_" + _digest(key, f"phone:{normalize_phone(phone)}")


def normalize_phone(raw: str) -> str:
    digits = "".join(c for c in raw if c.isdigit())
    if digits.startswith("84") and len(digits) == 11:
        return "0" + digits[2:]
    return digits


def mask_account(account_no: str) -> str:
    return "*" * max(len(account_no) - 4, 2) + account_no[-4:]


def mask_phone(phone: str) -> str:
    digits = normalize_phone(phone)
    return digits[:2] + "*" * max(len(digits) - 4, 2) + digits[-2:]
