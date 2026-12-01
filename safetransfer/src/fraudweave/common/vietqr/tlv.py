"""EMVCo TLV parser and encoder (docs/vietqr-spec-notes.md VQ-01, VQ-15, VQ-Q2, VQ-Q6, VQ-Q7).

An object is a two-digit ID, a two-digit length (01-99) and a value. The length counts
characters, not UTF-8 bytes, and there is no byte-counting fallback (D-043). An ID may occur only
once per level (VQ-15). Error messages never include payload values, because tag 38 carries
account numbers.
"""

from collections.abc import Iterable

MAX_VALUE_LENGTH = 99
_DIGITS = frozenset("0123456789")  # ASCII only: str.isdigit() would accept other scripts


class TlvError(ValueError):
    """The payload is not well-formed TLV (T-10 maps this to `invalid_qr`)."""


def _is_two_ascii_digits(text: str) -> bool:
    return len(text) == 2 and all(ch in _DIGITS for ch in text)


def parse_tlv(payload: str) -> dict[str, str]:
    """Parse one level of TLV into an ordered {id: value} mapping.

    Raises TlvError on an empty payload, a truncated header, a non-numeric ID or length, a zero
    length, a value running past the end, or a duplicated ID. Nested templates are parsed by
    calling this again on the value.
    """
    if not payload:
        raise TlvError("empty payload")
    objects: dict[str, str] = {}
    pos = 0
    while pos < len(payload):
        if len(payload) - pos < 4:
            raise TlvError(f"truncated header at offset {pos}")
        object_id, length_text = payload[pos : pos + 2], payload[pos + 2 : pos + 4]
        if not _is_two_ascii_digits(object_id):
            raise TlvError(f"invalid ID at offset {pos}")
        if not _is_two_ascii_digits(length_text):
            raise TlvError(f"invalid length for ID {object_id}")
        length = int(length_text)
        if length == 0:
            raise TlvError(f"zero length for ID {object_id}")
        end = pos + 4 + length
        if end > len(payload):
            raise TlvError(f"value of ID {object_id} runs past the end")
        if object_id in objects:
            raise TlvError(f"duplicate ID {object_id}")
        objects[object_id] = payload[pos + 4 : end]
        pos = end
    return objects


def encode_object(object_id: str, value: str) -> str:
    if not _is_two_ascii_digits(object_id):
        raise TlvError("ID must be two ASCII digits")
    if not 1 <= len(value) <= MAX_VALUE_LENGTH:
        raise TlvError(f"value of ID {object_id} must be 1-{MAX_VALUE_LENGTH} characters")
    return f"{object_id}{len(value):02d}{value}"


def encode_tlv(objects: Iterable[tuple[str, str]]) -> str:
    """Encode (id, value) pairs in the given order; a repeated ID is an error (VQ-15)."""
    seen: set[str] = set()
    parts: list[str] = []
    for object_id, value in objects:
        if object_id in seen:
            raise TlvError(f"duplicate ID {object_id}")
        seen.add(object_id)
        parts.append(encode_object(object_id, value))
    return "".join(parts)
