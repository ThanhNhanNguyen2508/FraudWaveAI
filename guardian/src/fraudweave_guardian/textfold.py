"""Fold Vietnamese text for keyword search while keeping a map back to the original positions.

Same folding as `fraudweave.common.text.normalize_text` (casefold, strip diacritics, d-stroke to
d) but without collapsing whitespace, so a match in the folded text points at the same characters
in the original message.
"""

import re
import unicodedata
from functools import lru_cache


def fold_char(ch: str) -> str:
    decomposed = unicodedata.normalize("NFD", ch.casefold())
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn").replace("đ", "d")


def fold(text: str) -> tuple[str, list[int]]:
    """Return (folded text, index map): folded[i] came from text[index_map[i]]."""
    out: list[str] = []
    index_map: list[int] = []
    for i, ch in enumerate(text):
        folded = fold_char(ch)
        if ch.isspace():
            folded = " "
        out.append(folded)
        index_map.extend([i] * len(folded))
    return "".join(out), index_map


def fold_plain(text: str) -> str:
    """Folded text with whitespace collapsed (equals `normalize_text`)."""
    return " ".join(fold(text)[0].split())


@lru_cache(maxsize=512)
def keyword_pattern(keyword: str) -> re.Pattern[str]:
    """Whole-word match of an already folded keyword; inner spaces match any whitespace run."""
    body = r"\s+".join(re.escape(part) for part in keyword.split())
    return re.compile(rf"(?<![a-z0-9]){body}(?![a-z0-9])")
