"""Bank table: BIN <-> short name <-> aliases (T-07, K01; sources in docs/vietqr-spec-notes.md)."""

import re
import unicodedata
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


def test_the_ten_original_banks_are_still_supported_with_the_same_short_names() -> None:
    # D-104(C): the table grew, but the 10 BINs of D-042 must keep BIN and short name
    accepted = {b.bank_bin: b.short_name for b in load_bank_table().banks}

    assert {bank_bin: accepted[bank_bin] for bank_bin in SUPPORTED} == SUPPORTED


@pytest.mark.parametrize(
    "value",
    [
        "970466",  # KEB Hana HCM: in the snapshot, decode_supported=false (D-104(C))
        "970499",  # absent from the snapshot
        "970436x",
        "97043",
        "9704366",
        "KEBHANAHCM",
        "ICBC",  # snapshot entry without transfer/lookup capability
        "BIDC",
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
    assert resolve_bank("MB").bank_bin == "970422"
    assert resolve_bank("MBV").bank_bin == "970414"
    assert resolve_bank("BIDV").bank_bin != _bin_or_none("BIDC")
    assert resolve_bank("VPB").bank_bin == "970432"
    assert resolve_bank("VAB").bank_bin == "970427"
    assert resolve_bank("SHB").bank_bin == "970443"
    assert resolve_bank("SHBVN").bank_bin == "970424"


def _bin_or_none(value: str) -> str | None:
    try:
        return resolve_bank(value).bank_bin
    except UnknownBankError:
        return None


@pytest.mark.parametrize("bank_bin", sorted(SUPPORTED))
def test_bank_by_bin_accepts_only_listed_bins(bank_bin: str) -> None:
    assert bank_by_bin(bank_bin).short_name == SUPPORTED[bank_bin]


@pytest.mark.parametrize("value", ["970466", "970499", "VCB", "97043", "9704360", "٩٧٠٤٣٦", ""])
def test_bank_by_bin_rejects_everything_else(value: str) -> None:
    # D-104(C): BIN acceptance comes from the accepted set, never from a 9704 prefix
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

    assert len(rows) == 10  # the 10 MVP banks keep their SBV/VietQR.IO cross-check rows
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

    assert table.resolve("vcb") == Bank(
        bank_bin="970436", short_name="VCB", name="Vietcombank", code="VCB"
    )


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


# --- snapshot, capabilities and validation (T-39, D-104(C)) --------------------------------


def _full_record(**overrides: object) -> dict[str, object]:
    return {
        **_record(),
        "code": "VCB",
        "institution_type": "bank",
        "decode_supported": True,
        "transfer_supported": True,
        "lookup_supported": True,
        "verification": "spec-only",
        "bin_source": "sbv-primary",
        **overrides,
    }


def test_snapshot_metadata_is_recorded() -> None:
    table = load_bank_table()
    snapshot = table.snapshot

    assert snapshot["source_url"] == "https://api.vietqr.io/v2/banks"
    assert snapshot["retrieved_at"] == "2026-12-02"
    assert snapshot["entries"] == 76 == len(table.all_institutions)
    # pinned: changing the data file without re-taking the snapshot must fail here
    assert snapshot["raw_sha256"] == (
        "7f905bc2da19a8848bd805646e74c64fee8531314f68ce2476fcccb977dd6596"
    )
    assert snapshot["version"] == "vietqr-2026-12-02"


def test_every_record_has_typed_flags_and_unique_codes() -> None:
    institutions = load_bank_table().all_institutions

    assert len({b.code for b in institutions}) == len(institutions)
    for bank in institutions:
        assert isinstance(bank.decode_supported, bool)
        assert isinstance(bank.transfer_supported, bool)
        assert isinstance(bank.lookup_supported, bool)
        assert bank.institution_type in {"bank", "e_wallet", "foreign_bank_branch", "other"}
        assert bank.verification == "spec-only"  # nothing is real-world tested by us
        # D-104(C) acceptance rule
        assert bank.decode_supported == (bank.transfer_supported or bank.lookup_supported)


def test_accepted_banks_are_the_decode_supported_subset() -> None:
    table = load_bank_table()

    assert table.banks == tuple(b for b in table.all_institutions if b.decode_supported)


def test_bvb_is_baoviet_and_never_vccb() -> None:
    assert resolve_bank("BVB").bank_bin == "970438"
    assert resolve_bank("BaoVietBank").bank_bin == "970438"
    for value in ("VCCB", "BVBank", "VietCapitalBank", "970454"):
        assert resolve_bank(value).bank_bin == "970454"


def test_new_banks_resolve_by_vietqr_code() -> None:
    for code, bank_bin in [("HDB", "970437"), ("MSB", "970426"), ("VIB", "970441")]:
        assert resolve_bank(code).bank_bin == bank_bin
    assert resolve_bank("Vikki").bank_bin == "970406"


def test_unsupported_entries_stay_out_of_the_accepted_list_but_are_exposed() -> None:
    table = load_bank_table()
    unsupported = {b.bank_bin for b in table.all_institutions if not b.decode_supported}

    assert "970466" in unsupported
    assert unsupported.isdisjoint({b.bank_bin for b in table.banks})
    for bank_bin in unsupported:
        with pytest.raises(UnknownBankError):
            bank_by_bin(bank_bin)


def test_duplicate_code_is_rejected() -> None:
    other = _full_record(bank_bin="970415", short_name="ICB", name="X", aliases=[])

    with pytest.raises(ValueError, match="duplicate code"):
        BankTable.from_records([_full_record(), other])


@pytest.mark.parametrize(
    "overrides",
    [
        {"decode_supported": 1},
        {"transfer_supported": None},
        {"lookup_supported": "true"},
        {"institution_type": "casino"},
        {"verification": "trust-me"},
        {"bin_source": "rumour"},
        {"code": ""},
    ],
)
def test_invalid_capability_fields_are_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        BankTable.from_records([_full_record(**overrides)])


def test_missing_flag_is_rejected_once_capabilities_are_declared() -> None:
    record = _full_record()
    del record["lookup_supported"]

    with pytest.raises(ValueError, match="lookup_supported"):
        BankTable.from_records([record])


def test_rejected_entries_get_no_keys_but_are_exposed() -> None:
    rejected = _full_record(
        bank_bin="970415", code="XXX", short_name="XXX", aliases=["ext"], decode_supported=False
    )
    table = BankTable.from_records([_full_record(), rejected])

    assert len(table.all_institutions) == 2
    assert table.banks == (table.resolve("VCB"),)
    for value in ("XXX", "ext", "970415"):
        with pytest.raises(UnknownBankError):
            table.resolve(value)


def test_accepted_alias_cannot_equal_a_rejected_entrys_bin_or_code() -> None:
    rejected = _full_record(
        bank_bin="970415", code="XXX", short_name="XXX", aliases=[], decode_supported=False
    )
    for alias in ("970415", "xxx"):
        accepted = _full_record(aliases=[alias])
        with pytest.raises(ValueError, match="duplicate alias"):
            BankTable.from_records([accepted, rejected])
        with pytest.raises(ValueError, match="duplicate alias"):  # order does not matter
            BankTable.from_records([rejected, accepted])


def test_rejected_entries_collide_among_themselves_too() -> None:
    first = _full_record(code="AAA", short_name="AAA", aliases=["same"], decode_supported=False)
    second = _full_record(
        bank_bin="970415", code="BBB", short_name="BBB", aliases=["SAME"], decode_supported=False
    )

    with pytest.raises(ValueError, match="duplicate alias"):
        BankTable.from_records([first, second])


def test_rejected_entry_alias_is_checked_against_accepted_aliases() -> None:
    rejected = _full_record(
        bank_bin="970415", code="XXX", short_name="XXX", aliases=["vcb"], decode_supported=False
    )

    with pytest.raises(ValueError, match="duplicate alias"):
        BankTable.from_records([_full_record(), rejected])


def test_strict_mode_requires_the_full_v2_shape() -> None:
    legacy = _record()

    assert BankTable.from_records([legacy]).banks  # old tests may still use the legacy shape
    with pytest.raises(ValueError, match="institution_type|decode_supported|code"):
        BankTable.from_records([legacy], strict=True)
    full = _full_record()
    del full["decode_supported"]
    with pytest.raises(ValueError):
        BankTable.from_records([full], strict=True)


def test_every_record_of_the_real_file_has_the_full_shape() -> None:
    import json
    from importlib import resources

    text = resources.files("fraudweave.common").joinpath("data", "bank_aliases.json")
    records = json.loads(text.read_text("utf-8"))["banks"]
    required = {
        "bank_bin", "short_name", "name", "aliases", "code", "institution_type",
        "decode_supported", "transfer_supported", "lookup_supported", "verification",
        "bin_source",
    }  # fmt: skip

    assert len(records) == 76
    assert all(required <= record.keys() for record in records)


def test_bin_provenance_is_sbv_for_the_original_ten_and_vietqr_otherwise() -> None:
    sbv = {b.bank_bin for b in load_bank_table().all_institutions if b.bin_source == "sbv-primary"}

    assert sbv == set(SUPPORTED)
    assert "SBV" in load_bank_table().sources["bin"]
    assert "VietQR" in load_bank_table().sources["bin"]


def _documented_type(name: str) -> str:
    # The rule written in docs/vietqr-spec-notes.md, on the VietQR `name`.
    text = unicodedata.normalize("NFC", name).lower()
    if any(
        k in text
        for k in ("ví điện tử", "dịch vụ số", "dịch vụ tài chính số", "di động trực tuyến")
    ):
        return "e_wallet"
    if "chi nhánh" in text:
        return "foreign_bank_branch"
    if text.startswith(("ngân hàng", "tmcp")):
        return "bank"
    return "other"


def test_institution_type_follows_the_documented_rule_except_the_original_ten() -> None:
    for bank in load_bank_table().all_institutions:
        if bank.bank_bin in SUPPORTED:
            assert bank.institution_type == "bank"  # typed by hand: short MVP names
        else:
            assert bank.institution_type == _documented_type(bank.name), bank.code
    assert {
        b.institution_type for b in load_bank_table().all_institutions if b.code == "KBank"
    } == {"bank"}  # known limitation: operates as a foreign branch
