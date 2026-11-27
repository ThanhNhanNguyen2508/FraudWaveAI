"""Text normalisation for exact alias matching (SPEC 4.1, D-020, D-027).

Lowercase, strip Vietnamese diacritics (including d-stroke), trim and collapse whitespace.
It never does fuzzy matching: two strings match only if they are equal after this step.
"""

import unicodedata


def normalize_text(value: str) -> str:
    """Return the canonical form used to compare aliases."""
    decomposed = unicodedata.normalize("NFD", value.casefold())
    without_marks = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return " ".join(without_marks.replace("đ", "d").split())
