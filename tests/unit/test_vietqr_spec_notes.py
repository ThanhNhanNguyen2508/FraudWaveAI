"""docs/vietqr-spec-notes.md stays traceable: every parse rule and BIN row has a source."""

import re
from pathlib import Path

import pytest

NOTES = Path(__file__).resolve().parents[2] / "docs" / "vietqr-spec-notes.md"
LABELS = {"PRIMARY", "SECONDARY", "LOCAL"}
RULE_ROW = re.compile(r"^\| (VQ-\d{2}) \| (.+?) \| (\w+) \| <(https://[^>]+)> \|$", re.M)
BIN_ROW = re.compile(r"^\| [^|]+ \| (\d{6}) \| [^|]+ / [^|]+ \|$", re.M)


@pytest.fixture(scope="module")
def text() -> str:
    return NOTES.read_text(encoding="utf-8")


def test_rule_ids_are_unique_and_sequential(text: str) -> None:
    ids = [m.group(1) for m in RULE_ROW.finditer(text)]

    assert ids == [f"VQ-{i:02d}" for i in range(1, len(ids) + 1)]
    assert len(ids) >= 12


def test_every_rule_row_has_a_label_and_https_source(text: str) -> None:
    rule_lines = [line for line in text.splitlines() if re.match(r"\| VQ-\d{2} ", line)]
    parsed = RULE_ROW.findall(text)

    assert len(parsed) == len(rule_lines), "a VQ row is missing its label or source_url"
    assert {label for _, _, label, _ in parsed} <= LABELS


def test_core_parse_rules_are_present(text: str) -> None:
    rules = " ".join(rule for _, rule, _, _ in RULE_ROW.findall(text))

    for token in ("A000000727", "QRIBFTTA", "QRIBFTTC", "`704`", "`VN`", "`6304`", "0x29B1"):
        assert token in rules, token


def test_bin_rows_are_six_digits_and_unique(text: str) -> None:
    bins = BIN_ROW.findall(text)

    assert len(bins) >= 10
    assert len(set(bins)) == len(bins)
    # VQ-14: a BIN is 6 digits; acceptance comes from bank_aliases.json, not a prefix.
    assert all(re.fullmatch(r"\d{6}", b) for b in bins)


def test_bin_section_cites_the_sbv_list(text: str) -> None:
    assert (
        "https://sbv.gov.vn/vi/w/bank-identification-numbers"
        in text.split("## Bank BIN sources")[1]
    )


def test_sources_marked_not_read_are_never_cited_as_source_url(text: str) -> None:
    not_read_lines = [line for line in text.splitlines() if "not read" in line]
    not_read_urls = {
        url for line in not_read_lines for url in re.findall(r"<(https://[^>]+)>", line)
    }
    cited = {url for _, _, _, url in RULE_ROW.findall(text)}

    assert not_read_urls
    assert not (not_read_urls & cited)


def test_parser_questions_are_sequential_and_filled(text: str) -> None:
    rows = re.findall(r"^\| (VQ-Q\d) \| [^|]+ \| ([^|]+) \| ([^|]+) \|$", text, flags=re.M)

    assert [q for q, _, _ in rows] == [f"VQ-Q{i}" for i in range(1, len(rows) + 1)]
    assert len(rows) >= 6
    assert all(status.strip() and behaviour.strip() for _, status, behaviour in rows)


def test_mvp_scope_is_account_transfer_only(text: str) -> None:
    # D-042: QRIBFTTA only, 10 sourced banks, no prefix rule, never green on unsupported QR.
    scope = text.split("## MVP scope and parser policy")[1].split("## Parser questions")[0]

    assert "`QRIBFTTA`" in scope
    assert "out of scope" in scope
    assert "**never** produces a green verdict" in scope
    assert "`acct:` namespace" in scope


def test_every_parser_question_is_decided(text: str) -> None:
    # T-07a acceptance: T-10 must not start with an undecided parser rule.
    rows = re.findall(r"^\| (VQ-Q\d) \| [^|]+ \| ([^|]+) \| [^|]+ \|$", text, flags=re.M)

    assert rows
    assert all(status.strip().startswith("Decided") for _, status in rows), rows
