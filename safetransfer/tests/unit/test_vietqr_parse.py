"""VietQR payload -> NormalizedRecipient (T-10, K02; rules in docs/vietqr-spec-notes.md).

MVP scope (D-042, D-043): only `QRIBFTTA`, only the 10 sourced banks. Structure errors raise
InvalidQrError (`invalid_qr`), an unlisted BIN raises UnknownBankError (`unknown_bank`), an
unusable account number raises InvalidRecipientError (`invalid_recipient`). Synthetic data only.
"""

import logging
from collections.abc import Callable

import pytest

from fraudweave.common.banks import UnknownBankError
from fraudweave.common.contracts import NormalizedRecipient
from fraudweave.common.normalize import InvalidRecipientError, normalize_manual_recipient
from fraudweave.common.vietqr.crc import append_crc, crc16_ccitt_false, crc_matches
from fraudweave.common.vietqr.parse import InvalidQrError, parse_vietqr
from fraudweave.common.vietqr.tlv import encode_object, encode_tlv

GUID = "A000000727"
ACCOUNT = "9990000000001"

Objects = list[tuple[str, str]]


def template(
    *,
    guid: str | None = GUID,
    bank_bin: str = "970436",
    account: str = ACCOUNT,
    service: str | None = "QRIBFTTA",
) -> str:
    items: Objects = []
    if guid is not None:
        items.append(("00", guid))
    items.append(("01", encode_tlv([("00", bank_bin), ("01", account)])))
    if service is not None:
        items.append(("02", service))
    return encode_tlv(items)


def objects(**template_args: str | None) -> Objects:
    return [
        ("00", "01"),
        ("01", "11"),
        ("38", template(**template_args)),
        ("53", "704"),
        ("58", "VN"),
    ]


def payload(objs: Objects) -> str:
    return append_crc(encode_tlv(objs))


def replace(objs: Objects, object_id: str, value: str) -> Objects:
    return [(i, value if i == object_id else v) for i, v in objs]


def without(objs: Objects, object_id: str) -> Objects:
    return [(i, v) for i, v in objs if i != object_id]


def corrupt_crc(text: str) -> str:
    return text[:-1] + ("0" if text[-1] != "0" else "1")


def parse(objs: Objects, hmac_key: bytes) -> NormalizedRecipient:
    return parse_vietqr(payload(objs), hmac_key)


# --- valid payloads ------------------------------------------------------------------------


def test_static_qr_without_amount(hmac_key: bytes) -> None:
    recipient = parse(objects(), hmac_key)

    assert recipient.bank_bin == "970436"
    assert recipient.bank_short == "VCB"
    assert recipient.account_masked == "*********0001"
    assert recipient.recipient_key.startswith("rk_")
    assert recipient.kind == "account"
    assert recipient.source == "vietqr"
    assert recipient.qr_amount is None
    assert recipient.qr_memo is None


def test_dynamic_qr_with_amount_and_memo(hmac_key: bytes) -> None:
    # VQ-03, VQ-09, VQ-11
    objs = replace(objects(), "01", "12") + [
        ("54", "55000"),
        ("62", encode_tlv([("08", "Banh mi")])),
    ]

    recipient = parse(objs, hmac_key)

    assert recipient.qr_amount == 55000
    assert recipient.qr_memo == "Banh mi"


def test_qr_and_manual_input_give_the_same_recipient_key(hmac_key: bytes) -> None:
    qr = parse(objects(), hmac_key)
    manual = normalize_manual_recipient("VCB", ACCOUNT, hmac_key)

    assert qr.recipient_key == manual.recipient_key
    assert qr.model_copy(update={"source": "manual"}) == manual


@pytest.mark.parametrize(
    ("bank_bin", "short_name"),
    [("970415", "ICB"), ("970422", "MB"), ("970423", "TPB"), ("970403", "STB")],
)
def test_other_supported_banks(bank_bin: str, short_name: str, hmac_key: bytes) -> None:
    recipient = parse(objects(bank_bin=bank_bin), hmac_key)

    assert (recipient.bank_bin, recipient.bank_short) == (bank_bin, short_name)


def test_vietnamese_memo_length_counts_characters_and_crc_uses_utf8(hmac_key: bytes) -> None:
    # VQ-01, VQ-Q7: "Chuyển tiền" is 11 characters but 13 UTF-8 bytes
    memo = "Chuyển tiền"
    objs = objects() + [("62", encode_tlv([("08", memo)]))]

    assert parse(objs, hmac_key).qr_memo == memo


def test_other_templates_and_unknown_tags_are_ignored(hmac_key: bytes) -> None:
    # VQ-Q1: only tag 38 with the NAPAS GUID is read; templates 26-51 and other tags are skipped
    other_template = encode_tlv([("00", "A000000999"), ("01", "whatever")])
    objs = objects()
    objs = objs[:3] + [("26", other_template), ("59", "SYNTHETIC"), ("60", "HANOI")] + objs[3:]

    assert parse(objs, hmac_key).bank_bin == "970436"


def test_extra_sub_ids_inside_tag_38_are_ignored(hmac_key: bytes) -> None:
    items = [
        ("00", GUID),
        ("01", encode_tlv([("00", "970436"), ("01", ACCOUNT)])),
        ("02", "QRIBFTTA"),
    ]
    objs = replace(objects(), "38", encode_tlv([*items, ("03", "extra")]))

    assert parse(objs, hmac_key).recipient_key.startswith("rk_")


def test_tag_62_without_purpose_has_no_memo(hmac_key: bytes) -> None:
    objs = objects() + [("62", encode_tlv([("05", "ORDER1")]))]

    assert parse(objs, hmac_key).qr_memo is None


@pytest.mark.parametrize(
    "amount", ["1", "55000", "9999999999999", "0055000"]
)  # D-047: leading zeros ok
def test_valid_amounts(amount: str, hmac_key: bytes) -> None:
    # VQ-09 / D-043: ASCII digits, positive integer VND, at most 13 characters
    assert parse(objects() + [("54", amount)], hmac_key).qr_amount == int(amount)


def test_lowercase_crc_hex_is_accepted_without_altering_the_payload(hmac_key: bytes) -> None:
    # VQ-12, VQ-Q6, D-042: pick an account whose CRC contains a letter so lowering changes it
    candidates = (f"99900000{i:05d}" for i in range(500))
    text = next(p for p in (payload(objects(account=a)) for a in candidates) if p[-4:].isupper())
    lowered = text[:-4] + text[-4:].lower()

    assert lowered != text
    assert parse_vietqr(lowered, hmac_key) == parse_vietqr(text, hmac_key)


def test_account_written_with_separators_is_normalised(hmac_key: bytes) -> None:
    # VQ-Q3: the account goes through the T-08 normaliser
    recipient = parse(objects(account="9990 0000.0000-1"), hmac_key)

    assert recipient.recipient_key == parse(objects(), hmac_key).recipient_key


# --- invalid_qr: structure ---------------------------------------------------------------


@pytest.mark.parametrize("text", ["", "hello", "0", "00", "000201", "00020", "0002010", "\n"])
def test_garbage_and_truncated_payloads(text: str, hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse_vietqr(text, hmac_key)


def test_wrong_crc_value(hmac_key: bytes) -> None:
    # VQ-12
    with pytest.raises(InvalidQrError):
        parse_vietqr(corrupt_crc(payload(objects())), hmac_key)


def test_changed_body_with_old_crc(hmac_key: bytes) -> None:
    good = payload(objects())
    tampered = good.replace("970436", "970415", 1)

    assert tampered != good
    with pytest.raises(InvalidQrError):
        parse_vietqr(tampered, hmac_key)


def test_missing_crc_object(hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse_vietqr(encode_tlv(objects()), hmac_key)


def test_data_after_the_crc(hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse_vietqr(payload(objects()) + encode_object("59", "X"), hmac_key)


def test_crc_must_be_the_last_object_even_if_the_last_eight_characters_look_like_one(
    hmac_key: bytes,
) -> None:
    # T-09 review: crc_matches only looks at the last 8 characters, so tag 63 must be checked here
    objs = objects() + [("59", "ab6304" + "0000")]
    text = encode_tlv(objs)
    covered = text[:-4]
    forged = covered + f"{crc16_ccitt_false(covered.encode()):04X}"

    assert crc_matches(forged)  # the CRC itself is valid ...
    with pytest.raises(InvalidQrError):  # ... but there is no tag 63 object
        parse_vietqr(forged, hmac_key)


def _with_valid_crc(covered: str) -> str:
    return covered + f"{crc16_ccitt_false(covered.encode()):04X}"


def test_tag_63_longer_than_four_characters_is_rejected(hmac_key: bytes) -> None:
    # T-10 review: "6308" + "6304" + CRC has a valid trailing CRC but tag 63 is 8 characters long
    forged = _with_valid_crc(encode_tlv(objects()) + "6308" + "6304")

    assert crc_matches(forged)
    with pytest.raises(InvalidQrError):
        parse_vietqr(forged, hmac_key)


def test_tag_63_cannot_swallow_other_objects_to_dodge_their_checks(hmac_key: bytes) -> None:
    # The bad amount "5.0" (and currency/country) would be rejected at the root, but a long tag 63
    # that ends with "6304" + CRC hides them. It must be invalid_qr, not a recipient with no amount.
    head = encode_tlv(objects()[:3])
    swallowed = encode_tlv([("53", "704"), ("58", "VN"), ("54", "5.0")]) + "6304"
    forged = _with_valid_crc(head + "63" + f"{len(swallowed) + 4:02d}" + swallowed)

    assert crc_matches(forged)
    with pytest.raises(InvalidQrError):
        parse_vietqr(forged, hmac_key)


def test_crc_value_must_have_four_characters(hmac_key: bytes) -> None:
    text = encode_tlv(objects()) + "6303ABC"

    with pytest.raises(InvalidQrError):
        parse_vietqr(text, hmac_key)


@pytest.mark.parametrize("wrap", [lambda p: p + "\n", lambda p: " " + p, lambda p: p + " "])
def test_payload_is_never_trimmed(wrap: Callable[[str], str], hmac_key: bytes) -> None:
    # D-042: the payload is not altered before parsing or CRC
    with pytest.raises(InvalidQrError):
        parse_vietqr(wrap(payload(objects())), hmac_key)


def test_duplicate_root_id(hmac_key: bytes) -> None:
    # VQ-15, VQ-Q2
    objs = objects() + [("58", "VN")]

    with pytest.raises(InvalidQrError):
        parse_vietqr(append_crc("".join(encode_object(i, v) for i, v in objs)), hmac_key)


def test_length_counted_in_bytes_is_rejected(hmac_key: bytes) -> None:
    # VQ-Q7: no byte-counting fallback. "08" declares 13 but "Chuyển tiền" has 11 characters.
    memo = "Chuyển tiền"
    bad_inner = "0813" + memo
    objs = objects() + [("62", bad_inner)]

    with pytest.raises(InvalidQrError):
        parse(objs, hmac_key)


# --- invalid_qr: required objects (VQ-02, VQ-03, VQ-08, VQ-10) ----------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: without(o, "00"),
        lambda o: replace(o, "00", "02"),
        lambda o: [o[1], o[0], *o[2:]],  # 00 is not first
        lambda o: without(o, "01"),
        lambda o: replace(o, "01", "13"),
        lambda o: replace(o, "01", "1"),
        lambda o: replace(o, "53", "840"),
        lambda o: replace(o, "58", "US"),
    ],
    ids=[
        "no-00",
        "00-not-01",
        "00-not-first",
        "no-01",
        "01-bad",
        "01-short",
        "53-not-704",
        "58-not-VN",
    ],
)
def test_wrong_core_objects(mutate: Callable[[Objects], Objects], hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse(mutate(objects()), hmac_key)


def test_missing_currency_and_country_are_allowed(hmac_key: bytes) -> None:
    # VQ-08, VQ-10 only constrain the value when the object is present
    objs = without(without(objects(), "53"), "58")

    assert parse(objs, hmac_key).bank_bin == "970436"


# --- invalid_qr: tag 38 (VQ-04..VQ-07, VQ-Q1, VQ-Q5) -------------------------------------


def test_missing_tag_38(hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse(without(objects(), "38"), hmac_key)


def test_napas_template_in_another_tag_is_not_accepted(hmac_key: bytes) -> None:
    # VQ-Q1: tag 38 only; a NAPAS-looking template in tag 26 must not be read
    objs = [("26", v) if i == "38" else (i, v) for i, v in objects()]

    with pytest.raises(InvalidQrError):
        parse(objs, hmac_key)


@pytest.mark.parametrize("guid", [None, "A000000999", "a000000727", "A00000072"])
def test_missing_or_wrong_guid(guid: str | None, hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse(objects(guid=guid), hmac_key)


@pytest.mark.parametrize("service", [None, "QRIBFTTC", "QRPUSH", "qribftta", "QRIBFTTA ", "X"])
def test_missing_or_unsupported_service_code(service: str | None, hmac_key: bytes) -> None:
    # VQ-07, VQ-Q5, D-042/D-043: never default a missing code; anything but QRIBFTTA is invalid_qr
    with pytest.raises(InvalidQrError):
        parse(objects(service=service), hmac_key)


def test_missing_beneficiary(hmac_key: bytes) -> None:
    objs = replace(objects(), "38", encode_tlv([("00", GUID), ("02", "QRIBFTTA")]))

    with pytest.raises(InvalidQrError):
        parse(objs, hmac_key)


@pytest.mark.parametrize(
    "beneficiary",
    [
        encode_tlv([("01", ACCOUNT)]),  # no BIN
        encode_tlv([("00", "970436")]),  # no account
        "0006970436" + "01",  # truncated header
        "zz",  # not TLV
    ],
)
def test_incomplete_or_malformed_beneficiary(beneficiary: str, hmac_key: bytes) -> None:
    objs = replace(
        objects(), "38", encode_tlv([("00", GUID), ("01", beneficiary), ("02", "QRIBFTTA")])
    )

    with pytest.raises(InvalidQrError):
        parse(objs, hmac_key)


def test_duplicate_sub_ids_in_tag_38(hmac_key: bytes) -> None:
    # VQ-15, VQ-Q2
    inner = encode_tlv([("00", "970436"), ("01", ACCOUNT)])
    dup_service = encode_object("00", GUID) + encode_object("01", inner)
    dup_service += encode_object("02", "QRIBFTTA") + encode_object("02", "QRIBFTTA")

    with pytest.raises(InvalidQrError):
        parse(replace(objects(), "38", dup_service), hmac_key)


def test_duplicate_ids_in_the_beneficiary(hmac_key: bytes) -> None:
    inner = (
        encode_object("00", "970436") + encode_object("01", ACCOUNT) + encode_object("01", ACCOUNT)
    )
    value = encode_tlv([("00", GUID), ("01", inner), ("02", "QRIBFTTA")])

    with pytest.raises(InvalidQrError):
        parse(replace(objects(), "38", value), hmac_key)


# --- invalid_qr: amount and memo (VQ-09, VQ-11, D-043) --------------------------------


@pytest.mark.parametrize(
    "amount",
    ["55.000", "55,000", "0", "00", "000", "abc", "-5", "+5", "55000.", ".5", " 5", "5 ", "1" * 14]
    + ["٥٥", "５５", "1e3", "0x10"],
)
def test_amount_must_be_a_positive_integer_of_ascii_digits(amount: str, hmac_key: bytes) -> None:
    with pytest.raises(InvalidQrError):
        parse(objects() + [("54", amount)], hmac_key)


def test_malformed_additional_data(hmac_key: bytes) -> None:
    for bad in ("08", "0805ab", "xx05hello"):
        with pytest.raises(InvalidQrError):
            parse(objects() + [("62", bad)], hmac_key)


def test_duplicate_purpose_in_additional_data(hmac_key: bytes) -> None:
    value = encode_object("08", "a") + encode_object("08", "b")

    with pytest.raises(InvalidQrError):
        parse(objects() + [("62", value)], hmac_key)


# --- unknown_bank and invalid_recipient --------------------------------------------------


@pytest.mark.parametrize("bank_bin", ["970466", "970499", "000000", "97043", "9704366", "97043a"])
def test_bin_outside_the_table(bank_bin: str, hmac_key: bytes) -> None:
    # VQ-Q3, D-104(C): 970466 is in the snapshot but unsupported, 970499 is absent; never by prefix
    with pytest.raises(UnknownBankError):
        parse(objects(bank_bin=bank_bin), hmac_key)


@pytest.mark.parametrize("account", ["12AB", "12345", "1" * 20, "9990000000O01", "+84999000001"])
def test_unusable_account_number(account: str, hmac_key: bytes) -> None:
    with pytest.raises(InvalidRecipientError):
        parse(objects(account=account), hmac_key)


def test_structure_errors_come_before_bank_and_account_errors(hmac_key: bytes) -> None:
    bad_crc = corrupt_crc(payload(objects(bank_bin="970466", account="12AB")))

    with pytest.raises(InvalidQrError):
        parse_vietqr(bad_crc, hmac_key)


def test_unknown_bank_comes_before_account_check(hmac_key: bytes) -> None:
    with pytest.raises(UnknownBankError):
        parse(objects(bank_bin="970466", account="12AB"), hmac_key)


def test_the_three_error_types_are_distinct_value_errors() -> None:
    for error in (InvalidQrError, UnknownBankError, InvalidRecipientError):
        assert issubclass(error, ValueError)
    assert not issubclass(UnknownBankError, InvalidQrError)
    assert not issubclass(InvalidRecipientError, InvalidQrError)
    assert not issubclass(InvalidQrError, UnknownBankError)


# --- privacy -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "build",
    [
        lambda: corrupt_crc(payload(objects())),
        lambda: payload(objects(service="QRIBFTTC")),
        lambda: payload(objects(bank_bin="970466")),
        lambda: payload(objects(account="12AB")),
        lambda: payload(objects() + [("54", "5.5")]),
    ],
)
def test_errors_never_echo_payload_content_and_nothing_is_logged(
    build: Callable[[], str], hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    text = build()

    with caplog.at_level(logging.DEBUG), pytest.raises(ValueError) as info:
        parse_vietqr(text, hmac_key)

    message = str(info.value)
    assert ACCOUNT not in message
    assert text not in message
    assert "12AB" not in message
    assert caplog.records == []


def test_result_never_contains_the_raw_account(hmac_key: bytes) -> None:
    recipient = parse(objects(), hmac_key)

    assert ACCOUNT not in recipient.model_dump_json()
    assert ACCOUNT not in repr(recipient)
