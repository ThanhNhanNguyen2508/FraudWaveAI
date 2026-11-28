"""VietQR encoder (T-11, K02): `parse(encode(x)) == x` plus byte-for-byte checks against the
hand-written fixtures of T-10, so the encoder is not only consistent with its own parser."""

import json
from pathlib import Path

import pytest

from fraudweave.common.banks import UnknownBankError
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import InvalidRecipientError
from fraudweave.common.vietqr.crc import crc_matches
from fraudweave.common.vietqr.encode import MAX_MEMO_LENGTH, encode_vietqr
from fraudweave.common.vietqr.parse import parse_vietqr
from fraudweave.common.vietqr.tlv import parse_tlv

QR_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "qr"
# Every BIN in bank_aliases.json (D-042): the encoder must work for all ten, not a sample.
SUPPORTED_BINS = [
    "970436",
    "970415",
    "970418",
    "970405",
    "970407",
    "970422",
    "970416",
    "970432",
    "970403",
    "970423",
]


def _fixture(name: str) -> dict:
    return json.loads((QR_DIR / name).read_text(encoding="utf-8"))


# --- round trip ---------------------------------------------------------------------------


@pytest.mark.parametrize("bank_bin", SUPPORTED_BINS)
@pytest.mark.parametrize(
    ("account_no", "amount", "memo"),
    [
        ("9990000000001", None, None),
        ("9990000000002", 55000, None),
        ("9990000000003", None, "Banh mi"),
        ("9990000000004", 1, "Quy lop 5A"),
        ("9990000000005", 9_999_999_999_999, "Chuyển khoản học phí"),
        ("999000", None, None),  # shortest account, 6 digits
        ("9990000000000000000", 250000, "x"),  # longest account, 19 digits
        ("0099900000001", 100000, None),  # leading zeros survive
    ],
)
def test_parse_of_encode_returns_the_same_recipient(
    bank_bin: str, account_no: str, amount: int | None, memo: str | None, hmac_key: bytes
) -> None:
    payload = encode_vietqr(bank_bin, account_no, amount=amount, memo=memo)

    recipient = parse_vietqr(payload, hmac_key)

    assert recipient.bank_bin == bank_bin
    assert recipient.recipient_key == recipient_key(bank_bin, account_no, hmac_key)
    assert recipient.account_masked == "*" * (len(account_no) - 4) + account_no[-4:]
    assert recipient.qr_amount == amount
    assert recipient.qr_memo == memo
    assert recipient.source == "vietqr"
    assert recipient.kind == "account"


def test_a_memo_at_the_length_limit_round_trips(hmac_key: bytes) -> None:
    memo = "m" * MAX_MEMO_LENGTH

    recipient = parse_vietqr(encode_vietqr("970436", "9990000000001", memo=memo), hmac_key)

    assert recipient.qr_memo == memo


# --- agreement with the hand-written fixtures ---------------------------------------------


def test_encoder_reproduces_the_static_fixture_q01_exactly() -> None:
    assert (
        encode_vietqr("970436", "9990000000001") == _fixture("q01_static_no_amount.json")["payload"]
    )


def test_encoder_agrees_with_the_dynamic_fixture_q02_apart_from_tag_order() -> None:
    # Q02 was written by hand with tag 54 after tag 58; the parser reads tags by ID (D-043), so
    # the two payloads carry the same objects. Only the CRC differs, because the order differs.
    payload = encode_vietqr("970415", "9990000000002", amount=55000, memo="Banh mi")

    ours = parse_tlv(payload)
    theirs = parse_tlv(_fixture("q02_dynamic_amount_memo.json")["payload"])

    assert {k: v for k, v in ours.items() if k != "63"} == {
        k: v for k, v in theirs.items() if k != "63"
    }


def test_encoder_reproduces_the_vietnamese_memo_fixture_q03_exactly() -> None:
    case = _fixture("q03_vietnamese_memo.json")
    root = parse_tlv(case["payload"])
    beneficiary = parse_tlv(parse_tlv(root["38"])["01"])
    memo = parse_tlv(root["62"])["08"]

    payload = encode_vietqr(
        beneficiary["00"],
        beneficiary["01"],
        amount=int(root["54"]) if "54" in root else None,
        memo=memo,
    )

    assert payload == case["payload"]


# --- payload shape ------------------------------------------------------------------------


def test_payload_without_amount_is_static_and_with_amount_is_dynamic() -> None:
    static = parse_tlv(encode_vietqr("970436", "9990000000001"))
    dynamic = parse_tlv(encode_vietqr("970436", "9990000000001", amount=1000))

    assert static["01"] == "11"
    assert "54" not in static
    assert dynamic["01"] == "12"
    assert dynamic["54"] == "1000"


def test_payload_is_well_formed_with_an_uppercase_crc_as_the_last_object() -> None:
    payload = encode_vietqr("970436", "9990000000001", amount=5000, memo="a")
    root = parse_tlv(payload)

    assert crc_matches(payload)
    assert list(root)[-1] == "63"
    assert root["63"] == root["63"].upper()
    assert root["53"] == "704"
    assert root["58"] == "VN"
    assert list(root) == sorted(root)  # ascending IDs: 00 first, 63 last, like bank apps


def test_encoding_is_deterministic() -> None:
    first = encode_vietqr("970436", "9990000000001", amount=5000, memo="a")

    assert encode_vietqr("970436", "9990000000001", amount=5000, memo="a") == first


def test_an_account_with_separators_is_written_in_its_normalised_form() -> None:
    assert encode_vietqr("970436", "999 0000-000.001") == encode_vietqr("970436", "9990000000001")


# --- invalid input ------------------------------------------------------------------------


def test_a_bin_outside_the_bank_table_is_unknown_bank() -> None:
    with pytest.raises(UnknownBankError):
        encode_vietqr("970499", "9990000000001")


@pytest.mark.parametrize("account_no", ["", "12345", "1" * 20, "99900000000O1", "٩٩٩٠٠٠٠٠٠٠٠٠١"])
def test_an_unusable_account_number_is_rejected(account_no: str) -> None:
    with pytest.raises(InvalidRecipientError):
        encode_vietqr("970436", account_no)


@pytest.mark.parametrize(
    "amount", [0, -1, 10**13, pytest.param(10**5000, id="huge"), 1.5, "5000", True]
)
def test_an_amount_that_the_parser_would_refuse_is_rejected(amount: object) -> None:
    with pytest.raises(ValueError, match="amount"):
        encode_vietqr("970436", "9990000000001", amount=amount)  # type: ignore[arg-type]


@pytest.mark.parametrize("memo", ["", "m" * (MAX_MEMO_LENGTH + 1), 5, "a" + chr(0xD800)])
def test_a_memo_that_does_not_fit_tag_62_is_rejected(memo: object) -> None:
    with pytest.raises(ValueError, match="memo"):
        encode_vietqr("970436", "9990000000001", memo=memo)  # type: ignore[arg-type]


def test_error_messages_never_contain_the_account_number_or_the_memo() -> None:
    account, memo = "99900000000O1", "secret memo " * 20
    for kwargs in ({"account_no": account}, {"account_no": "9990000000001", "memo": memo}):
        with pytest.raises(ValueError) as excinfo:
            encode_vietqr("970436", **kwargs)  # type: ignore[arg-type]
        assert account not in str(excinfo.value)
        assert "secret memo" not in str(excinfo.value)
