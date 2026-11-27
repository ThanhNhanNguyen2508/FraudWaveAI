"""EMVCo TLV parser/encoder (docs/vietqr-spec-notes.md VQ-01, VQ-15, VQ-Q2, VQ-Q6, VQ-Q7)."""

import pytest

from fraudweave.common.vietqr.tlv import TlvError, encode_object, encode_tlv, parse_tlv

# Synthetic values only (reserved range 999000...).
ACCOUNT = "9990000000001"


def test_encode_object_uses_two_digit_id_and_character_length() -> None:
    # VQ-01
    assert encode_object("00", "01") == "000201"
    assert encode_object("59", "A" * 12) == "5912" + "A" * 12


def test_length_counts_characters_not_utf8_bytes() -> None:
    # VQ-01 / VQ-Q7 / D-043: "Nguyễn" is 6 characters, 8 UTF-8 bytes
    encoded = encode_object("59", "Nguyễn")

    assert encoded == "5906Nguyễn"
    assert parse_tlv(encoded) == {"59": "Nguyễn"}


def test_parse_returns_objects_in_payload_order() -> None:
    payload = encode_tlv([("00", "01"), ("01", "12"), ("58", "VN")])

    assert list(parse_tlv(payload).items()) == [("00", "01"), ("01", "12"), ("58", "VN")]


def test_round_trip_nested_template() -> None:
    inner = encode_tlv([("00", "970436"), ("01", ACCOUNT)])
    template = encode_tlv([("00", "A000000727"), ("01", inner), ("02", "QRIBFTTA")])
    payload = encode_tlv([("00", "01"), ("38", template), ("53", "704")])

    top = parse_tlv(payload)
    nested = parse_tlv(top["38"])
    beneficiary = parse_tlv(nested["01"])

    assert nested["00"] == "A000000727"
    assert nested["02"] == "QRIBFTTA"
    assert beneficiary == {"00": "970436", "01": ACCOUNT}
    assert encode_tlv(top.items()) == payload


def test_value_of_99_characters_is_the_maximum() -> None:
    assert parse_tlv(encode_object("62", "x" * 99)) == {"62": "x" * 99}
    with pytest.raises(TlvError):
        encode_object("62", "x" * 100)


@pytest.mark.parametrize("object_id", ["0", "000", "ab", "0a", "-1", "٠١", "１２", ""])
def test_encode_rejects_ids_that_are_not_two_ascii_digits(object_id: str) -> None:
    with pytest.raises(TlvError):
        encode_object(object_id, "x")


def test_encode_rejects_empty_value() -> None:
    # EMVCo 4.4.1.2: length "01" to "99"
    with pytest.raises(TlvError):
        encode_object("00", "")


def test_encode_rejects_duplicate_ids() -> None:
    with pytest.raises(TlvError):
        encode_tlv([("00", "01"), ("00", "02")])


@pytest.mark.parametrize(
    "payload",
    [
        "",  # nothing to parse
        "00",  # header cut short
        "000",  # header cut short
        "0002",  # length present, value missing
        "000201" + "01",  # trailing header fragment
        "000201" + "010",  # trailing header fragment
        "00020",  # value shorter than its length
        "0004" + "ab",  # length past the end
        "00ab01",  # non-numeric length
        "a002" + "01",  # non-numeric id
        "0000",  # zero length (EMVCo 4.4.1.2)
        "00-201",  # sign is not a digit
        "00 201",  # whitespace is not a digit
        "٠٠٠٢٠١",  # non-ASCII digits
        "000201" + "000201",  # duplicate id at the same level (VQ-15)
        "0002" + "01" + "5802VN" + "0002" + "02",  # duplicate id later in the payload
    ],
)
def test_malformed_payloads_raise_tlv_error(payload: str) -> None:
    with pytest.raises(TlvError):
        parse_tlv(payload)


def test_duplicate_ids_in_different_levels_are_allowed() -> None:
    # VQ-15 applies per level: sub-ID 00 inside a template is not the root ID 00
    template = encode_tlv([("00", "A000000727")])
    payload = encode_tlv([("00", "01"), ("38", template)])

    assert parse_tlv(payload)["00"] == "01"
    assert parse_tlv(parse_tlv(payload)["38"])["00"] == "A000000727"


def test_error_messages_never_echo_payload_content() -> None:
    # Privacy: tag 38 values carry account numbers
    payload = "38" + "13" + ACCOUNT[:-1]  # declared length 13, only 12 characters present

    with pytest.raises(TlvError) as info:
        parse_tlv(payload)

    assert ACCOUNT[:-1] not in str(info.value)
    assert ACCOUNT[:6] not in str(info.value)


def test_error_message_for_duplicate_never_echoes_values() -> None:
    payload = encode_object("54", "55000") + encode_object("54", "99999")

    with pytest.raises(TlvError) as info:
        parse_tlv(payload)

    assert "55000" not in str(info.value)
    assert "99999" not in str(info.value)


def test_tlv_error_is_a_value_error() -> None:
    # T-10 maps TlvError to invalid_qr; callers may also catch ValueError
    assert issubclass(TlvError, ValueError)
