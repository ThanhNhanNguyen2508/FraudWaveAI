"""Text normalisation used for exact alias matching (SPEC 4.1, D-020, D-027)."""

import pytest

from fraudweave.common.text import normalize_text


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("EVN-demo", "evn-demo"),
        ("  EVN-DEMO ", "evn-demo"),
        ("evn   demo", "evn demo"),
        ("Điện lực Demo", "dien luc demo"),
        ("đường", "duong"),
        ("ĐẠI HỌC", "dai hoc"),
        ("Nguyễn\tVăn\nA", "nguyen van a"),
        ("e\u0301", "e"),  # decomposed accent
        ("\u00e9", "e"),  # composed accent
        ("", ""),
        ("   ", ""),
    ],
)
def test_normalize_text(raw: str, expected: str) -> None:
    assert normalize_text(raw) == expected


def test_normalisation_is_idempotent() -> None:
    once = normalize_text("  Điện   LỰC Demo ")

    assert normalize_text(once) == once


def test_normalisation_is_not_fuzzy() -> None:
    # D-020: a missing letter must stay different
    assert normalize_text("EVN-dem") != normalize_text("EVN-demo")
