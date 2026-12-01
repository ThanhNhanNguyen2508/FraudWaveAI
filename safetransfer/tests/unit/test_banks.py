"""Bank table: BIN <-> short name <-> aliases (T-07, K01; sources in docs/vietqr-spec-notes.md)."""

import re
from pathlib import Path

import pytest

from fraudweave.common.banks import (
    Bank,
    BankTable,
    UnknownBankError,
    bank_by_bin,
    load_bank_table,
    resolve_bank,
)
from fraudweave.common.text import normalize_text

NOTES = Path(__file__).resolve().parents[2] / "docs" / "vietqr-spec-notes.md"
# Table rows of "Banks checked in both sources": | name | BIN | CODE / shortName |
NOTES_ROW = re.compile(r"^\| [^|]+ \| (\d{6}) \| (\S+) / (\S+) \|$", re.M)

SUPPORTED = {
    "970436": "VCB",
    "970415": "ICB",
    "970418": "BIDV",
    "970405": "VBA",
    "970407": "TCB",
    "970422": "MB",
    "970416": "ACB",
    "970432": "VPB",
    "970403": "STB",
    "970423": "TPB",
}


@pytest.mark.parametrize(
    "value", ["VCB", "Vietcombank", "970436", " vcb ", "VIETCOMBANK", "vietcombank"]
)
def test_names_aliases_and_bin_resolve_to_the_same_bank(value: str) -> None:
    bank = resolve_bank(value)

    assert bank.bank_bin == "970436"
    assert bank.short_name == "VCB"


@pytest.mark.parametrize(
    ("value", "bank_bin"),
    [
        ("ICB", "970415"),
        ("VietinBank", "970415"),
        ("Vietinbank", "970415"),
        ("BIDV", "970418"),
        ("Agribank", "970405"),
        ("VBA", "970405"),
        ("Techcombank", "970407"),
        ("MB", "970422"),
        ("MBBank", "970422"),
        ("ACB", "970416"),
        ("VPBank", "970432"),
        ("VP Bank", "970432"),
        ("Sacombank", "970403"),
        ("TPBank", "970423"),
        ("TienPhongBank", "970423"),
    ],
)
def test_sourced_aliases_resolve(value: str, bank_bin: str) -> None:
    assert resolve_bank(value).bank_bin == bank_bin


def test_exactly_the_ten_sourced_banks_are_supported() -> None:
    # D-042: only the 10 BINs with a source row in docs/vietqr-spec-notes.md
    table = load_bank_table()

    assert {b.bank_bin: b.short_name for b in table.banks} == SUPPORTED


@pytest.mark.parametrize(
    "value",
    [
        "546034",  # CAKE: in the VietQR.IO list but not supported yet (D-042)
        "970400",  # SAIGONBANK: in the SBV list but not supported yet
        "970436x",
        "97043",
        "9704366",
        "SHB",
        "SHBVN",
        "ICBC",
        "MBV",
        "BIDC",
        "VAB",
        "VIETBANK",
        "CBB",
        "Vietcombank Neo",
        "EVN",
        "",
        "   ",
    ],
)
def test_unknown_or_unsupported_banks_raise(value: str) -> None:
    with pytest.raises(UnknownBankError):
        resolve_bank(value)


def test_no_fuzzy_or_prefix_matching() -> None:
    # D-020 applies to banks too
    for value in ["Vietcom", "Vietcombank VN", "VC", "Viet", "TP", "9704"]:
        with pytest.raises(UnknownBankError):
            resolve_bank(value)


def test_confusable_pairs_never_cross() -> None:
    assert resolve_bank("ICB").bank_bin != _bin_or_none("ICBC")
    assert resolve_bank("MB").bank_bin != _bin_or_none("MBV")
    assert resolve_bank("BIDV").bank_bin != _bin_or_none("BIDC")
    assert resolve_bank("VPB").bank_bin != _bin_or_none("VAB")


def _bin_or_none(value: str) -> str | None:
    try:
        return resolve_bank(value).bank_bin
    except UnknownBankError:
        return None


@pytest.mark.parametrize("bank_bin", sorted(SUPPORTED))
def test_bank_by_bin_accepts_only_listed_bins(bank_bin: str) -> None:
    assert bank_by_bin(bank_bin).short_name == SUPPORTED[bank_bin]


@pytest.mark.parametrize("value", ["546034", "970400", "VCB", "97043", "9704360", "٩٧٠٤٣٦", ""])
def test_bank_by_bin_rejects_everything_else(value: str) -> None:
    # D-042: BIN acceptance comes from the table, never from a 9704 prefix
    with pytest.raises(UnknownBankError):
        bank_by_bin(value)


def test_bank_is_immutable() -> None:
    bank = resolve_bank("VCB")

    with pytest.raises(AttributeError):
        bank.bank_bin = "970000"  # type: ignore[misc]


def test_error_does_not_echo_input() -> None:
    with pytest.raises(UnknownBankError) as info:
        resolve_bank("some-secret-looking-text-0071001234567")

    assert "0071001234567" not in str(info.value)


def test_table_matches_the_source_notes() -> None:
    notes = NOTES.read_text(encoding="utf-8")
    rows = NOTES_ROW.findall(notes)
    table = load_bank_table()

    assert len(rows) == len(table.banks) == 10
    for bank_bin, code, short_name in rows:
        bank = table.by_bin(bank_bin)
        assert bank.short_name == code
        assert normalize_text(short_name) in table.alias_keys(bank_bin)


def test_json_has_sources_and_every_bin_is_unique() -> None:
    table = load_bank_table()

    assert table.sources.get("bin")
    assert table.sources.get("alias")
    assert len({b.bank_bin for b in table.banks}) == len(table.banks)


# --- table validation (BankTable.from_records) --------------------------------------------


def _record(**overrides: object) -> dict[str, object]:
    return {
        "bank_bin": "970436",
        "short_name": "VCB",
        "name": "Vietcombank",
        "aliases": ["VCB"],
        **overrides,
    }


def test_from_records_builds_a_working_table() -> None:
    table = BankTable.from_records([_record()])

    assert table.resolve("vcb") == Bank(bank_bin="970436", short_name="VCB", name="Vietcombank")


def test_duplicate_alias_across_banks_is_rejected() -> None:
    other = _record(bank_bin="970415", short_name="ICB", name="VietinBank", aliases=["ICB", "vcb"])

    with pytest.raises(ValueError, match="duplicate alias"):
        BankTable.from_records([_record(), other])


def test_duplicate_alias_after_normalisation_is_rejected() -> None:
    other = _record(
        bank_bin="970415", short_name="ICB", name="VietinBank", aliases=["ICB", " Vcb "]
    )

    with pytest.raises(ValueError, match="duplicate alias"):
        BankTable.from_records([_record(), other])


def test_duplicate_bin_is_rejected() -> None:
    other = _record(short_name="XXX", name="Other", aliases=["XXX"])

    with pytest.raises(ValueError, match="duplicate BIN"):
        BankTable.from_records([_record(), other])


def test_alias_equal_to_another_banks_bin_is_rejected() -> None:
    other = _record(
        bank_bin="970415", short_name="ICB", name="VietinBank", aliases=["ICB", "970436"]
    )

    with pytest.raises(ValueError, match="duplicate alias"):
        BankTable.from_records([_record(), other])


@pytest.mark.parametrize("bad_bin", ["97043", "9704366", "97043a", "", "٩٧٠٤٣٦"])
def test_invalid_bin_format_is_rejected(bad_bin: str) -> None:
    with pytest.raises(ValueError, match="BIN"):
        BankTable.from_records([_record(bank_bin=bad_bin)])


def test_aliases_must_be_a_list_of_strings() -> None:
    # a bare string would otherwise be iterated per character and act like fuzzy matching
    for bad in ("Vietcombank", ["VCB", 5], None):
        with pytest.raises(ValueError, match="aliases"):
            BankTable.from_records([_record(aliases=bad)])


def test_by_bin_ignores_aliases_that_look_like_a_bin() -> None:
    # D-042: a BIN is accepted only from the BIN column
    other = _record(bank_bin="970415", short_name="ICB", name="VietinBank", aliases=["123456"])
    table = BankTable.from_records([_record(), other])

    with pytest.raises(UnknownBankError):
        table.by_bin("123456")


def test_loaded_table_cannot_be_modified() -> None:
    table = load_bank_table()

    with pytest.raises(TypeError):
        table.sources["extra"] = "x"  # type: ignore[index]
    assert isinstance(table.banks, tuple)


def test_empty_alias_is_rejected() -> None:
    with pytest.raises(ValueError, match="alias"):
        BankTable.from_records([_record(aliases=["VCB", "  "])])
