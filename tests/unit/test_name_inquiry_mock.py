"""Name inquiry mock (T-18): synthetic holders by recipient_key, unknown otherwise."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from fraudweave.common.banks import resolve_bank
from fraudweave.common.hashing import recipient_key
from fraudweave.safetransfer.name_inquiry_mock import UNKNOWN_HOLDER, NameInquiryMock

FILE = Path(__file__).resolve().parents[2] / "data" / "mock" / "name_inquiry.json"


def _key(bank: str, account_no: str, hmac_key: bytes) -> str:
    return recipient_key(resolve_bank(bank).bank_bin, account_no, hmac_key)


@pytest.fixture
def mock(hmac_key: bytes) -> NameInquiryMock:
    return NameInquiryMock.from_file(FILE, hmac_key)


def _edited(tmp_path: Path, edit) -> Path:
    data = json.loads(FILE.read_text("utf-8"))
    edit(data)
    path = tmp_path / "name_inquiry.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("bank", "account_no", "holder_type"),
    [
        ("VCB", "9990000000001", "organization"),  # G1 account A
        ("VCB", "9990000000010", "organization"),  # A3 account A'
        ("MB", "9990000000002", "personal"),  # G2 account B
        ("VCB", "9990000000004", "personal"),  # R2 account D
        ("VCB", "9990000000011", "personal"),  # A4 account J
    ],
)
def test_listed_accounts_return_their_holder_type(mock, hmac_key, bank, account_no, holder_type):
    found = mock.lookup(_key(bank, account_no, hmac_key))

    assert found.holder_type == holder_type
    assert found.source == "mock"
    assert "(demo)" in found.holder_name_masked


@pytest.mark.parametrize("account_no", ["9990000000003", "9990000000007", "9990000000008"])
def test_unlisted_accounts_are_unknown(mock, hmac_key, account_no) -> None:
    # C (R1), G (A2), H (Y1) have no name inquiry entry: unknown never fires C3 (D-036)
    assert mock.lookup(_key("VCB", account_no, hmac_key)) == UNKNOWN_HOLDER
    assert UNKNOWN_HOLDER.holder_type == "unknown"


def test_the_same_number_at_another_bank_is_a_different_account(mock, hmac_key) -> None:
    assert mock.lookup(_key("MB", "9990000000001", hmac_key)) == UNKNOWN_HOLDER


def test_the_mock_is_keyed_by_hmac_key_not_by_account_number(hmac_key: bytes) -> None:
    other = NameInquiryMock.from_file(FILE, b"another-test-only-hmac-key-0123456789")

    assert other.lookup(_key("VCB", "9990000000001", hmac_key)) == UNKNOWN_HOLDER


def test_lookup_of_a_made_up_key_is_unknown(mock) -> None:
    assert mock.lookup("rk_" + "0" * 32) == UNKNOWN_HOLDER


def test_masked_names_never_contain_an_account_number(mock) -> None:
    text = FILE.read_text("utf-8")
    for line in json.loads(text)["holders"]:
        assert line["account_no"] not in line["holder_name_masked"]
        assert "*" in line["holder_name_masked"]


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d.update(synthetic=False),
        lambda d: d["holders"][0].update(account_no="123456789012"),
        lambda d: d["holders"][0].update(bank="NoSuchBank"),
        lambda d: d["holders"][0].update(holder_type="company"),
        lambda d: d["holders"][0].update(surprise="x"),
    ],
    ids=[
        "not-synthetic",
        "real-looking-account",
        "unknown-bank",
        "bad-holder-type",
        "unknown-field",
    ],
)
def test_a_bad_file_is_rejected(tmp_path: Path, hmac_key: bytes, edit) -> None:
    with pytest.raises(ValidationError):
        NameInquiryMock.from_file(_edited(tmp_path, edit), hmac_key)


def test_a_duplicate_account_is_rejected(tmp_path: Path, hmac_key: bytes) -> None:
    path = _edited(tmp_path, lambda d: d["holders"].append(dict(d["holders"][0])))

    with pytest.raises(ValueError, match="twice"):
        NameInquiryMock.from_file(path, hmac_key)
