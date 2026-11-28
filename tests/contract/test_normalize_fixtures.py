"""Normalisation fixtures (contracts/fixtures/normalize/): one recipient, six ways (T-13, K01).

TV1 runs the same files in its CI, so the expected key is recomputed here with the standard
library (contract v0.1 s4.1 formula) instead of by `fraudweave.common.hashing`: a bug in the
shared code cannot then agree with itself.
"""

import hashlib
import hmac
import json
from pathlib import Path

import pytest

from fraudweave.common.normalize import normalize_manual_recipient
from fraudweave.common.vietqr.parse import parse_vietqr

NORMALIZE_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "normalize"
NBSP = chr(0xA0)
TAB = chr(9)
BACKSLASH = chr(92)
SYNTHETIC_PREFIX = "999000"  # same reserved range as the transfer and QR fixtures


def load_cases() -> list[dict]:
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(NORMALIZE_DIR.glob("*.json"))]


CASES = load_cases()
# One case today. Parametrize every test below over CASES when N02 is added, so that a new
# file is never silently skipped.
assert len(CASES) == 1, "parametrize the tests over CASES when adding a second normalize case"
CASE = CASES[0]
KEY = CASE["hmac_key"].encode("utf-8")
INPUTS = CASE["inputs"]
MANUAL = [i for i in INPUTS if i["kind"] == "manual"]
QR = [i for i in INPUTS if i["kind"] == "vietqr"]
BY_ID = {i["id"]: i for i in INPUTS}
ACCOUNT_NO = CASE["normalized_account_no"]


def reference_key(bank_bin: str, account_no: str) -> str:
    """Contract s4.1: "rk_" + hex(HMAC_SHA256(key, f"acct:{bin}:{account}"))[:32]."""
    digest = hmac.new(KEY, f"acct:{bank_bin}:{account_no}".encode(), hashlib.sha256)
    return "rk_" + digest.hexdigest()[:32]


def test_fixture_files_exist_with_unique_ids() -> None:
    ids = [c["id"] for c in CASES]

    assert len(ids) >= 1
    assert len(set(ids)) == len(ids)


def test_file_names_start_with_the_case_id() -> None:
    for path in sorted(NORMALIZE_DIR.glob("*.json")):
        case_id = json.loads(path.read_text(encoding="utf-8"))["id"]
        assert path.name.startswith(f"{case_id.lower()}_"), path.name


def test_the_case_is_flagged_synthetic_and_uses_the_reserved_account_range() -> None:
    assert CASE["synthetic"] is True
    assert ACCOUNT_NO.startswith(SYNTHETIC_PREFIX)
    for item in [*MANUAL, *CASE["must_differ"]]:
        digits = "".join(ch for ch in item["account_no"] if ch.isdigit())
        # x3 adds a leading zero on purpose, so look for the prefix after any leading zeros.
        assert digits.lstrip("0").startswith(SYNTHETIC_PREFIX), item["id"]


def test_the_nbsp_and_tab_spellings_are_really_in_the_file() -> None:
    # An editor that turns a non-breaking space into a plain space would silently weaken N01-d.
    raw = BY_ID["N01-d"]["account_no"]
    text = (NORMALIZE_DIR / "n01_same_recipient_six_ways.json").read_text(encoding="utf-8")

    assert NBSP in raw
    assert TAB in raw
    # Stored as JSON escapes, so the characters stay visible to humans and in diffs.
    assert NBSP not in text
    assert BACKSLASH + "u00a0" in text


def test_the_case_has_six_inputs_covering_manual_and_qr_paths() -> None:
    assert len(INPUTS) == 6
    assert len(MANUAL) == 4
    assert len(QR) == 2
    assert len({i["id"] for i in INPUTS}) == 6


def test_the_expected_key_matches_the_contract_formula() -> None:
    expected = CASE["expected"]

    assert expected["recipient_key"] == reference_key(expected["bank_bin"], ACCOUNT_NO)


def test_the_fixture_key_is_a_public_throwaway_not_a_real_secret() -> None:
    assert "not-a-secret" in CASE["hmac_key"]
    assert len(CASE["hmac_key"]) >= 32  # long enough for hmac_key_from_env (D-044)


@pytest.mark.parametrize("item", MANUAL, ids=[i["id"] for i in MANUAL])
def test_manual_entries_normalise_to_the_expected_recipient(item: dict) -> None:
    expected = CASE["expected"]

    recipient = normalize_manual_recipient(item["bank"], item["account_no"], KEY)

    assert recipient.recipient_key == expected["recipient_key"]
    assert recipient.bank_bin == expected["bank_bin"]
    assert recipient.bank_short == expected["bank_short"]
    assert recipient.account_masked == expected["account_masked"]
    assert recipient.source == "manual"


@pytest.mark.parametrize("item", QR, ids=[i["id"] for i in QR])
def test_vietqr_payloads_parse_to_the_same_recipient(item: dict) -> None:
    expected = CASE["expected"]

    recipient = parse_vietqr(item["payload"], KEY)

    assert recipient.recipient_key == expected["recipient_key"]
    assert recipient.bank_bin == expected["bank_bin"]
    assert recipient.bank_short == expected["bank_short"]
    assert recipient.account_masked == expected["account_masked"]
    assert recipient.source == "vietqr"
    assert recipient.qr_amount == item["qr_amount"]
    assert recipient.qr_memo is None


def test_all_six_ways_give_exactly_one_key() -> None:
    keys = {
        normalize_manual_recipient(i["bank"], i["account_no"], KEY).recipient_key for i in MANUAL
    } | {parse_vietqr(i["payload"], KEY).recipient_key for i in QR}

    assert keys == {CASE["expected"]["recipient_key"]}


@pytest.mark.parametrize("item", CASE["must_differ"], ids=[i["id"] for i in CASE["must_differ"]])
def test_different_recipients_never_share_the_key(item: dict) -> None:
    recipient = normalize_manual_recipient(item["bank"], item["account_no"], KEY)

    assert recipient.recipient_key != CASE["expected"]["recipient_key"]
    assert recipient.recipient_key == reference_key(recipient.bank_bin, item["account_no"])


def test_the_amount_in_a_qr_never_changes_the_key() -> None:
    with_amount = parse_vietqr(BY_ID["N01-f"]["payload"], KEY)
    without_amount = parse_vietqr(BY_ID["N01-e"]["payload"], KEY)

    assert with_amount.qr_amount == 250000
    assert without_amount.qr_amount is None
    assert with_amount.recipient_key == without_amount.recipient_key


def test_no_input_account_number_appears_in_any_expected_field() -> None:
    # The fixture's expected block must hold only the key and the masked number.
    expected_text = json.dumps(CASE["expected"])

    assert ACCOUNT_NO not in expected_text
