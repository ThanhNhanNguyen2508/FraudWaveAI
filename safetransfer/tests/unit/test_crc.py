"""CRC-16/CCITT-FALSE for VietQR payloads (docs/vietqr-spec-notes.md VQ-12, VQ-13, VQ-Q6, VQ-Q7)."""

from collections.abc import Callable

import pytest

from fraudweave.common.vietqr.crc import append_crc, crc16_ccitt_false, crc_matches


def _reference_crc(data: bytes) -> int:
    """Bitwise CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF), independent of the implementation."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def test_standard_check_value_of_123456789() -> None:
    # VQ-13
    assert crc16_ccitt_false(b"123456789") == 0x29B1


@pytest.mark.parametrize(
    "data", [b"", b"A", b"000201010212", "Nguyễn Văn A".encode(), bytes(range(256))]
)
def test_matches_bitwise_reference(data: bytes) -> None:
    assert crc16_ccitt_false(data) == _reference_crc(data)


def test_append_crc_adds_id_length_and_four_uppercase_hex_chars() -> None:
    # VQ-12: the CRC covers the payload plus the literal "6304"
    body = "000201010212"

    payload = append_crc(body)

    assert payload.startswith(body + "6304")
    assert len(payload) == len(body) + 8
    suffix = payload[-4:]
    assert suffix == suffix.upper()
    assert int(suffix, 16) == crc16_ccitt_false((body + "6304").encode("utf-8"))


def test_round_trip_is_accepted() -> None:
    assert crc_matches(append_crc("0002010102115802VN"))


def test_lowercase_crc_hex_is_accepted_and_payload_is_not_altered() -> None:
    # VQ-Q6 / D-042: compare case-insensitively without touching the payload before computing.
    # Pick a body whose CRC contains a letter, so lowering it really changes the payload.
    body = next(b for b in (f"5902{i:02d}" for i in range(100)) if append_crc(b)[-4:].isupper())
    payload = append_crc(body)
    lowered = payload[:-4] + payload[-4:].lower()

    assert lowered != payload
    assert crc_matches(lowered)
    assert crc_matches(payload)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p[:5] + ("1" if p[5] != "1" else "2") + p[6:],  # body changed
        lambda p: p[:-1] + ("0" if p[-1] != "0" else "1"),  # CRC value changed
        lambda p: p + "0",  # data after the CRC
        lambda p: p[:-4],  # CRC value missing
    ],
)
def test_tampered_payload_is_rejected(mutate: Callable[[str], str]) -> None:
    payload = append_crc("0002010102115802VN")

    assert not crc_matches(mutate(payload))


@pytest.mark.parametrize(
    "payload",
    [
        "",
        "6304",
        "abc",
        "00020101026304ZZZZ",
        "00020101026304 12A",
        "5902\ud800" + "6304ABCD",  # lone surrogate cannot be encoded as UTF-8
    ],
)
def test_malformed_payloads_are_rejected_without_raising(payload: str) -> None:
    assert crc_matches(payload) is False


def test_crc_is_computed_over_utf8_bytes_of_the_original_payload() -> None:
    # VQ-Q7: characters count for Length, but the CRC works on UTF-8 bytes
    body = "5910Nguyễn A"

    payload = append_crc(body)

    assert crc_matches(payload)
    assert int(payload[-4:], 16) == _reference_crc((body + "6304").encode("utf-8"))
    assert int(payload[-4:], 16) != _reference_crc((body + "6304").encode("latin-1", "replace"))


def test_crc_does_not_normalise_unicode() -> None:
    composed = "5902" + chr(0x00E9)  # precomposed e-acute
    decomposed = "5902" + "e" + chr(0x0301)  # e + combining acute

    assert append_crc(composed)[-4:] != append_crc(decomposed)[-4:]
