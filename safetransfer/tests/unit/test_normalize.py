"""Account normalisation and masking (contract v0.1 s4.1 rules 1-2 and 4, K01, T-08)."""

import logging

import pytest

from fraudweave.common.banks import UnknownBankError
from fraudweave.common.contracts import NormalizedRecipient
from fraudweave.common.normalize import (
    InvalidRecipientError,
    mask_account,
    normalize_account_number,
    normalize_manual_recipient,
)

# Synthetic digits only (reserved range 999000...).
ACCOUNT = "9990000000001"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("9990000000001", "9990000000001"),
        ("9990 0000 0000 1", "9990000000001"),  # spaces
        ("9990.0000.0000.1", "9990000000001"),  # dots
        ("9990-0000-0000-1", "9990000000001"),  # dashes
        (" 9990 . 0000-0 0001 ", "9990000000001"),  # all separators mixed, padded
        ("9990 0000\t0000\n1", "9990000000001"),  # NBSP, tab, newline from copy-paste
    ],
)
def test_separators_are_removed(raw: str, expected: str) -> None:
    assert normalize_account_number(raw) == expected


@pytest.mark.parametrize("raw", ["0071001234567", "000000", "007100", "0 0 7 1 0 0"])
def test_leading_zeros_are_kept(raw: str) -> None:
    cleaned = normalize_account_number(raw)

    assert cleaned.startswith("00")
    assert len(cleaned) == len(raw.replace(" ", ""))


@pytest.mark.parametrize("length", [6, 7, 12, 13, 19])
def test_six_to_nineteen_digits_are_accepted(length: int) -> None:
    assert normalize_account_number("9" * length) == "9" * length


@pytest.mark.parametrize("length", [0, 1, 5, 20, 25])
def test_other_lengths_are_rejected(length: int) -> None:
    with pytest.raises(InvalidRecipientError):
        normalize_account_number("9" * length)


@pytest.mark.parametrize(
    "raw",
    [
        "12AB",  # golden E1
        "9990000000A01",
        "99900000000-1x",
        "+849990000001",  # plus sign
        "9990/0000/0001",  # other separators are not silently dropped
        "9990_0000_0001",
        "999000000000١",  # Arabic-Indic digit
        "９９９９９９",  # fullwidth digits
        "9990​0000001",  # zero-width space is not whitespace
        "",
        "   ",
        "- . -",
        "1e10000",
        "0x123456",
        "١٢٣٤٥٦",  # Arabic-Indic digits
    ],
)
def test_non_digit_content_is_rejected(raw: str) -> None:
    with pytest.raises(InvalidRecipientError):
        normalize_account_number(raw)


def test_length_is_checked_after_cleaning() -> None:
    assert normalize_account_number("1 2 3 4 5 6") == "123456"
    with pytest.raises(InvalidRecipientError):
        normalize_account_number("1 2 3 4 5")


def test_errors_never_echo_the_input() -> None:
    raw = "0071-0012-34x"

    with pytest.raises(InvalidRecipientError) as info:
        normalize_account_number(raw)

    assert "0071" not in str(info.value)
    assert "1234" not in str(info.value)


def test_invalid_recipient_error_is_a_value_error() -> None:
    assert issubclass(InvalidRecipientError, ValueError)


# --- masking ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("account", "masked"),
    [
        ("1234567890", "******7890"),  # NormalizedRecipient example in contract s4.2
        ("0071001234567", "*********4567"),  # response example in contract s5.1
        ("123456", "**3456"),
        ("0000000000000000001", "***************0001"),
    ],
)
def test_mask_keeps_only_the_last_four_digits(account: str, masked: str) -> None:
    assert mask_account(account) == masked
    assert len(mask_account(account)) == len(account)


def test_mask_never_contains_more_than_four_digits() -> None:
    masked = mask_account(ACCOUNT)

    assert sum(ch.isdigit() for ch in masked) == 4
    assert masked.startswith("*")


@pytest.mark.parametrize("bad", ["12345", "12AB567890", "", "1" * 20])
def test_mask_requires_a_normalised_account(bad: str) -> None:
    with pytest.raises(InvalidRecipientError):
        mask_account(bad)


# --- normalize_manual_recipient ---------------------------------------------------------


def test_manual_recipient_is_built_for_every_spelling(hmac_key: bytes) -> None:
    spellings = [
        ("VCB", ACCOUNT),
        ("vcb", "9990 0000 0000 1"),
        ("Vietcombank", "9990.0000.0000.1"),
        ("970436", "9990-0000-0000-1"),
        (" VIETCOMBANK ", " 9990000000001 "),
    ]

    results = [normalize_manual_recipient(bank, account, hmac_key) for bank, account in spellings]

    assert len({r.recipient_key for r in results}) == 1
    assert all(r == results[0] for r in results)


def test_manual_recipient_fields(hmac_key: bytes) -> None:
    recipient = normalize_manual_recipient("VCB", ACCOUNT, hmac_key)

    assert isinstance(recipient, NormalizedRecipient)
    assert recipient.bank_bin == "970436"
    assert recipient.bank_short == "VCB"
    assert recipient.account_masked == "*********0001"
    assert recipient.recipient_key.startswith("rk_")
    assert len(recipient.recipient_key) == 35
    assert recipient.kind == "account"
    assert recipient.source == "manual"
    assert recipient.qr_amount is None
    assert recipient.qr_memo is None


def test_different_bank_or_account_gives_a_different_key(hmac_key: bytes) -> None:
    base = normalize_manual_recipient("VCB", ACCOUNT, hmac_key).recipient_key

    assert normalize_manual_recipient("ICB", ACCOUNT, hmac_key).recipient_key != base
    assert normalize_manual_recipient("VCB", "9990000000002", hmac_key).recipient_key != base


def test_leading_zero_is_part_of_the_identity(hmac_key: bytes) -> None:
    with_zero = normalize_manual_recipient("VCB", "0071001234567", hmac_key)
    without_zero = normalize_manual_recipient("VCB", "71001234567", hmac_key)

    assert with_zero.recipient_key != without_zero.recipient_key


def test_unknown_bank_and_invalid_account_raise_different_errors(hmac_key: bytes) -> None:
    with pytest.raises(UnknownBankError):
        normalize_manual_recipient("KEBHANAHCM", ACCOUNT, hmac_key)
    with pytest.raises(InvalidRecipientError):
        normalize_manual_recipient("VCB", "12AB", hmac_key)  # golden E1


def test_manual_recipient_result_has_no_raw_account(hmac_key: bytes) -> None:
    recipient = normalize_manual_recipient("VCB", ACCOUNT, hmac_key)

    assert ACCOUNT not in recipient.model_dump_json()
    assert ACCOUNT not in repr(recipient)


def test_nothing_is_logged(hmac_key: bytes, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        normalize_manual_recipient("VCB", ACCOUNT, hmac_key)
        with pytest.raises(InvalidRecipientError):
            normalize_manual_recipient("VCB", "12AB", hmac_key)

    assert caplog.records == []
