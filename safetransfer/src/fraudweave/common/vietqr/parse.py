"""Parse a decoded VietQR payload into a NormalizedRecipient (T-10, K02).

Rules and their sources are in docs/vietqr-spec-notes.md (VQ-xx, VQ-Qx). MVP scope (D-042,
D-043): only account transfers (`QRIBFTTA`) to one of the supported banks. Every structural problem
raises InvalidQrError (`invalid_qr`); an unlisted BIN raises UnknownBankError (`unknown_bank`); an
unusable account number raises InvalidRecipientError (`invalid_recipient`), in that order.

The payload is never trimmed or otherwise altered. Error messages never contain payload content,
because the payload holds an account number.
"""

import re

from fraudweave.common.banks import Bank, bank_by_bin
from fraudweave.common.contracts import NormalizedRecipient
from fraudweave.common.normalize import build_recipient, normalize_account_number
from fraudweave.common.vietqr.crc import crc_matches
from fraudweave.common.vietqr.tlv import TlvError, parse_tlv

NAPAS_GUID = "A000000727"  # VQ-05
ACCOUNT_TRANSFER = "QRIBFTTA"  # VQ-07, VQ-Q5: the only service code supported in the MVP
# VQ-09 + D-043: ASCII digits only, at most 13 characters; the value must also be positive.
_AMOUNT_RE = re.compile(r"[0-9]{1,13}")


class InvalidQrError(ValueError):
    """The payload is not a supported VietQR account-transfer code (API error `invalid_qr`)."""


def _parse_level(value: str, what: str) -> dict[str, str]:
    try:
        return parse_tlv(value)
    except TlvError as exc:
        raise InvalidQrError(f"malformed {what}") from exc


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise InvalidQrError(message)


def _parse_amount(root: dict[str, str]) -> int | None:
    value = root.get("54")
    if value is None:
        return None
    _require(_AMOUNT_RE.fullmatch(value) is not None and int(value) > 0, "invalid amount")
    return int(value)


def _parse_memo(root: dict[str, str]) -> str | None:
    additional = root.get("62")
    if additional is None:
        return None
    return _parse_level(additional, "additional data").get("08")  # VQ-11


def _parse_account_transfer(payload: str) -> tuple[Bank, str, int | None, str | None]:
    """Validate the payload and return (bank, normalised account, amount, memo)."""
    root = _parse_level(payload, "payload")
    ids = list(root)

    # VQ-12: tag 63 must be the last object and exactly 4 characters long, because crc_matches
    # only inspects the last 8 characters (a longer tag 63 could swallow other objects).
    _require(ids[-1] == "63" and len(root["63"]) == 4, "invalid CRC object")
    _require(crc_matches(payload), "CRC check failed")
    _require(ids[0] == "00" and root["00"] == "01", "invalid payload format indicator")  # VQ-02
    _require(root.get("01") in {"11", "12"}, "invalid point of initiation")  # VQ-03
    _require(root.get("53", "704") == "704", "unsupported currency")  # VQ-08
    _require(root.get("58", "VN") == "VN", "unsupported country")  # VQ-10

    # VQ-Q1: only tag 38 carrying the NAPAS GUID is read; other templates are ignored.
    _require("38" in root, "missing merchant account template")
    template = _parse_level(root["38"], "merchant account template")
    _require(template.get("00") == NAPAS_GUID, "missing NAPAS GUID")
    _require(template.get("02") == ACCOUNT_TRANSFER, "unsupported service code")  # VQ-Q5
    _require("01" in template, "missing beneficiary")
    beneficiary = _parse_level(template["01"], "beneficiary")  # VQ-06
    bank_bin, account_no = beneficiary.get("00"), beneficiary.get("01")
    if bank_bin is None or account_no is None:
        raise InvalidQrError("incomplete beneficiary")

    qr_amount = _parse_amount(root)
    qr_memo = _parse_memo(root)

    bank = bank_by_bin(bank_bin)  # UnknownBankError if the BIN is not in the table (VQ-Q3)
    account = normalize_account_number(account_no)  # InvalidRecipientError (VQ-Q3)
    return bank, account, qr_amount, qr_memo


def parse_vietqr(payload: str, hmac_key: bytes) -> NormalizedRecipient:
    """Return the recipient described by a VietQR payload, or raise a ValueError subclass.

    InvalidHmacKeyError (an empty key) is a configuration error, not bad input: callers should
    map it to a 5xx "cannot check" response, never to a verdict.
    """
    bank, account, qr_amount, qr_memo = _parse_account_transfer(payload)
    return build_recipient(
        bank, account, hmac_key, source="vietqr", qr_amount=qr_amount, qr_memo=qr_memo
    )


def vietqr_account_number(payload: str) -> str:
    """Return the normalised account number of a VietQR payload; raises like `parse_vietqr`.

    The result is a raw account number: keep it in memory only, never log or store it.
    """
    return _parse_account_transfer(payload)[1]
