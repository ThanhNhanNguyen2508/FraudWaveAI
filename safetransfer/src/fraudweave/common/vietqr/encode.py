"""Encode a VietQR account-transfer payload (T-11, K02): the inverse of `parse.py`.

Scope matches the parser (D-042, D-043): service code `QRIBFTTA`, one of the supported banks,
tag 54 only as a positive integer of at most 13 digits, memo in tag 62/08 counted in characters
(code points, as the parser does; control characters are not filtered, and a reader that counts
UTF-8 bytes or UTF-16 units would read a memo of many non-ASCII characters differently).
The output is therefore always accepted by `parse_vietqr`; a value the parser would refuse is
refused here first. Error messages never contain the account number or the memo.

Used for demo QR images (`scripts/gen_demo_qr.py`) and to test the decoder (T-12). The payloads
it produces are only as real as their inputs: demo callers must pass synthetic accounts.
"""

from fraudweave.common.banks import bank_by_bin
from fraudweave.common.normalize import normalize_account_number
from fraudweave.common.vietqr.crc import append_crc
from fraudweave.common.vietqr.parse import ACCOUNT_TRANSFER, NAPAS_GUID
from fraudweave.common.vietqr.tlv import MAX_VALUE_LENGTH, encode_tlv

MAX_AMOUNT_DIGITS = 13  # VQ-09, same bound as the parser
# Tag 62 holds one sub-object `08` + 2-digit length + memo, and its value is capped at 99.
MAX_MEMO_LENGTH = MAX_VALUE_LENGTH - len("0800")
STATIC_QR = "11"  # VQ-03: reusable code, no amount
DYNAMIC_QR = "12"  # VQ-03: one-off code, carries an amount


def _validated_amount(amount: int | None) -> str | None:
    if amount is None:
        return None
    # bool is an int subclass, but True is never a sensible amount.
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise ValueError("amount must be an integer")
    if not 0 < amount < 10**MAX_AMOUNT_DIGITS:
        raise ValueError(f"amount must be a positive integer of at most {MAX_AMOUNT_DIGITS} digits")
    return str(amount)


def _validated_memo(memo: str | None) -> str | None:
    if memo is None:
        return None
    if not isinstance(memo, str) or not 1 <= len(memo) <= MAX_MEMO_LENGTH:
        raise ValueError(f"memo must be 1-{MAX_MEMO_LENGTH} characters")
    try:
        memo.encode("utf-8")  # the CRC is computed over UTF-8, so lone surrogates cannot be coded
    except UnicodeEncodeError:
        raise ValueError("memo must be valid text") from None
    return memo


def encode_vietqr(
    bank_bin: str, account_no: str, *, amount: int | None = None, memo: str | None = None
) -> str:
    """Return the payload for an account transfer, ending with an uppercase CRC.

    `bank_bin` must be in the bank table (UnknownBankError otherwise). `account_no` is cleaned
    with the same rules as manual input (InvalidRecipientError if unusable). Without `amount` the
    code is static (`01` = 11); with one it is dynamic (`01` = 12), as in fixtures Q01 and Q02.
    """
    bank = bank_by_bin(bank_bin)
    account = normalize_account_number(account_no)
    amount_text = _validated_amount(amount)
    memo_text = _validated_memo(memo)

    beneficiary = encode_tlv([("00", bank.bank_bin), ("01", account)])
    template = encode_tlv([("00", NAPAS_GUID), ("01", beneficiary), ("02", ACCOUNT_TRANSFER)])
    objects = [
        ("00", "01"),
        ("01", DYNAMIC_QR if amount_text else STATIC_QR),
        ("38", template),
        ("53", "704"),
    ]
    if amount_text:
        objects.append(("54", amount_text))
    objects.append(("58", "VN"))
    if memo_text:
        objects.append(("62", encode_tlv([("08", memo_text)])))
    return append_crc(encode_tlv(objects))
