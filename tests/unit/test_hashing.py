"""recipient_key = "rk_" + hex(HMAC_SHA256(FW_HMAC_KEY, f"acct:{bin}:{account_no}"))[:32] (K01)."""

import hashlib
import hmac
import logging
import re

import pytest

from fraudweave.common.hashing import (
    HMAC_KEY_ENV,
    MIN_HMAC_KEY_LENGTH,
    InvalidHmacKeyError,
    hmac_key_from_env,
    recipient_key,
)

# Regression vectors computed once with the stdlib `hmac` module; the key is fake.
VECTOR_KEY = b"regression-vector-key-not-a-secret-01"
VECTORS = [
    ("970436", "0071001234567", "rk_606ae6887dcd18564c3c0fcddc629dcf"),
    ("970436", "71001234567", "rk_d6cf32655f8070610a027a6aec0e6bf6"),  # leading zeros matter
    ("970415", "0071001234567", "rk_4af02e14a655a0a67d45ff270124bb67"),  # bank matters
    ("970422", "123456", "rk_8c54f164b1c9b38c3fab3f51f62c67ad"),
]


@pytest.mark.parametrize(("bank_bin", "account", "expected"), VECTORS)
def test_known_vectors(bank_bin: str, account: str, expected: str) -> None:
    assert recipient_key(bank_bin, account, VECTOR_KEY) == expected


def test_matches_the_contract_formula(hmac_key: bytes) -> None:
    digest = hmac.new(hmac_key, b"acct:970436:9990000000001", hashlib.sha256).hexdigest()

    assert recipient_key("970436", "9990000000001", hmac_key) == "rk_" + digest[:32]


def test_format_is_rk_plus_32_lowercase_hex(hmac_key: bytes) -> None:
    key = recipient_key("970436", "9990000000001", hmac_key)

    assert re.fullmatch(r"rk_[0-9a-f]{32}", key)


def test_key_is_stable(hmac_key: bytes) -> None:
    first = recipient_key("970436", "9990000000001", hmac_key)

    assert all(recipient_key("970436", "9990000000001", hmac_key) == first for _ in range(5))


def test_a_different_hmac_key_gives_a_different_recipient_key(hmac_key: bytes) -> None:
    other = b"another-unit-test-only-key-0123456789ab"

    assert recipient_key("970436", "9990000000001", hmac_key) != recipient_key(
        "970436", "9990000000001", other
    )


@pytest.mark.parametrize("bank_bin", ["97043", "9704366", "97043a", "", "٩٧٠٤٣٦"])
def test_bin_must_be_six_ascii_digits(bank_bin: str, hmac_key: bytes) -> None:
    with pytest.raises(ValueError, match="BIN"):
        recipient_key(bank_bin, "9990000000001", hmac_key)


@pytest.mark.parametrize("account", ["", "12345", "1" * 20, "12AB567890", " 9990000000001"])
def test_account_must_already_be_normalised(account: str, hmac_key: bytes) -> None:
    # hashing never cleans input: "0071 001" and "0071001" would otherwise share a key by accident
    with pytest.raises(ValueError, match="account"):
        recipient_key("970436", account, hmac_key)


def test_empty_hmac_key_is_rejected_at_call_time() -> None:
    with pytest.raises(InvalidHmacKeyError):
        recipient_key("970436", "9990000000001", b"")


def test_raw_values_never_appear_in_errors_or_logs(
    hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        recipient_key("970436", "9990000000001", hmac_key)
        with pytest.raises(ValueError) as info:
            recipient_key("970436", "12AB567890", hmac_key)

    assert "12AB567890" not in str(info.value)
    assert caplog.records == []


# --- key from the environment ----------------------------------------------------------


GOOD_KEY = "k" * MIN_HMAC_KEY_LENGTH


def test_key_is_read_from_the_environment_as_utf8_bytes() -> None:
    assert hmac_key_from_env({HMAC_KEY_ENV: GOOD_KEY}) == GOOD_KEY.encode("utf-8")


def test_key_is_not_hex_decoded() -> None:
    hex_key = "ab" * 32

    assert hmac_key_from_env({HMAC_KEY_ENV: hex_key}) == hex_key.encode("utf-8")


@pytest.mark.parametrize(
    "value",
    [
        None,  # missing
        "",
        "   ",
        "change-me",  # the .env.example placeholder
        "k" * (MIN_HMAC_KEY_LENGTH - 1),
        " " + "k" * (MIN_HMAC_KEY_LENGTH - 1),  # padding does not count
    ],
)
def test_missing_or_weak_key_is_rejected(value: str | None) -> None:
    env = {} if value is None else {HMAC_KEY_ENV: value}

    with pytest.raises(InvalidHmacKeyError):
        hmac_key_from_env(env)


def test_surrounding_whitespace_is_stripped() -> None:
    # a trailing newline from `echo >> .env` must not silently change every recipient_key
    assert hmac_key_from_env({HMAC_KEY_ENV: GOOD_KEY + "\n"}) == GOOD_KEY.encode("utf-8")


def test_key_error_never_contains_the_key() -> None:
    with pytest.raises(InvalidHmacKeyError) as info:
        hmac_key_from_env({HMAC_KEY_ENV: "super-secret-short"})

    assert "super-secret-short" not in str(info.value)


def test_environment_defaults_to_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(HMAC_KEY_ENV, GOOD_KEY)

    assert hmac_key_from_env() == GOOD_KEY.encode("utf-8")

    monkeypatch.delenv(HMAC_KEY_ENV)
    with pytest.raises(InvalidHmacKeyError):
        hmac_key_from_env()
