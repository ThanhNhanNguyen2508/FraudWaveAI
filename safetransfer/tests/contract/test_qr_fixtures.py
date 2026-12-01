"""VietQR fixtures (contracts/fixtures/qr/): synthetic payloads and expected outcomes (T-10)."""

import json
from pathlib import Path

import pytest

from fraudweave.common.banks import UnknownBankError
from fraudweave.common.normalize import InvalidRecipientError
from fraudweave.common.vietqr.parse import InvalidQrError, parse_vietqr
from fraudweave.common.vietqr.tlv import TlvError, parse_tlv

QR_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "qr"
ERRORS = {
    "invalid_qr": InvalidQrError,
    "unknown_bank": UnknownBankError,
    "invalid_recipient": InvalidRecipientError,
}
SYNTHETIC_PREFIX = "999000"  # same reserved range as the transfer fixtures


def load_cases() -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(QR_DIR.glob("*.json"))]


CASES = load_cases()


def test_fixtures_exist_with_unique_ids() -> None:
    ids = [c["id"] for c in CASES]

    assert len(ids) >= 15
    assert len(set(ids)) == len(ids)


def test_file_names_start_with_the_case_id() -> None:
    for path in sorted(QR_DIR.glob("*.json")):
        case_id = json.loads(path.read_text(encoding="utf-8"))["id"]
        assert path.name.startswith(f"{case_id.lower()}_"), path.name


def test_every_fixture_is_flagged_synthetic() -> None:
    assert all(c["synthetic"] is True for c in CASES)


def test_error_codes_and_outcomes_are_known() -> None:
    for c in CASES:
        expected = c["expected"]
        assert expected["outcome"] in {"ok", "error"}, c["id"]
        if expected["outcome"] == "error":
            assert expected["error_code"] in ERRORS, c["id"]


def test_both_valid_and_failing_cases_cover_every_error_code() -> None:
    codes = {c["expected"].get("error_code") for c in CASES}

    assert {"invalid_qr", "unknown_bank", "invalid_recipient"} <= codes
    assert any(c["expected"]["outcome"] == "ok" for c in CASES)


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_parser_matches_the_expected_outcome(case: dict, hmac_key: bytes) -> None:
    expected = case["expected"]

    if expected["outcome"] == "error":
        with pytest.raises(ERRORS[expected["error_code"]]):
            parse_vietqr(case["payload"], hmac_key)
        return

    recipient = parse_vietqr(case["payload"], hmac_key)
    assert recipient.source == "vietqr"
    assert recipient.kind == "account"
    assert recipient.bank_bin == expected["bank_bin"]
    assert recipient.bank_short == expected["bank_short"]
    assert recipient.account_masked == expected["account_masked"]
    assert recipient.qr_amount == expected["qr_amount"]
    assert recipient.qr_memo == expected["qr_memo"]


def _embedded_account(payload: str) -> str | None:
    """The account value inside tag 38, or None if the payload is malformed before it."""
    try:
        return parse_tlv(parse_tlv(parse_tlv(payload)["38"])["01"])["01"]
    except (TlvError, KeyError):
        return None


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_accounts_inside_fixtures_are_synthetic(case: dict) -> None:
    account = _embedded_account(case["payload"])

    # Q21 carries a deliberately invalid value that is not an account number at all
    assert account is None or account.startswith(SYNTHETIC_PREFIX) or not account.isdigit()


def test_expected_blocks_carry_no_raw_account_number_or_key() -> None:
    allowed = {"outcome", "bank_bin", "bank_short", "account_masked", "qr_amount", "qr_memo"}
    for c in CASES:
        expected = c["expected"]
        assert set(expected) <= allowed | {"error_code"}, c["id"]
        masked = expected.get("account_masked")
        if masked is not None:
            assert sum(ch.isdigit() for ch in masked) == 4, c["id"]
