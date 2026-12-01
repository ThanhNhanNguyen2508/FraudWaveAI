"""CRC-16/CCITT-FALSE for EMVCo / VietQR payloads (docs/vietqr-spec-notes.md VQ-12, VQ-13).

Polynomial 0x1021, initial value 0xFFFF, no reflection. The CRC covers every character of the
payload up to and including the CRC object's own ID and length (`6304`), and is written as four
hex digits. It is computed over the UTF-8 bytes of the original payload (D-043).
"""

import binascii
import re

CRC_HEADER = "6304"  # ID "63" + length "04"
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}")


def crc16_ccitt_false(data: bytes) -> int:
    # binascii.crc_hqx is CRC-CCITT with a start value; 0xFFFF makes it the "FALSE" variant.
    return binascii.crc_hqx(data, 0xFFFF)


def append_crc(body: str) -> str:
    """Append the CRC object (`6304` + four uppercase hex digits) to a payload body."""
    covered = body + CRC_HEADER
    return f"{covered}{crc16_ccitt_false(covered.encode('utf-8')):04X}"


def crc_matches(payload: str) -> bool:
    """True if the payload ends with a valid CRC object.

    The CRC hex digits are compared case-insensitively (D-042, a deliberate leniency: EMVCo
    4.7.3.2 requires uppercase), but the payload is never altered before the CRC is computed.
    Never raises: text that cannot be encoded as UTF-8 (lone surrogates) simply does not match.

    Only the last 8 characters are inspected, so a caller must also check with `parse_tlv` that
    tag 63 really is the last object (a `6304` inside another value could otherwise pass).
    """
    if payload[-8:-4] != CRC_HEADER or not _HEX4.fullmatch(payload[-4:]):
        return False
    try:
        covered = payload[:-4].encode("utf-8")
    except UnicodeEncodeError:
        return False
    return int(payload[-4:], 16) == crc16_ccitt_false(covered)
