"""T-44: what goes into the BTC TestKit. No database: the pipeline answers are stand-ins."""

import csv
import io
import re
import runpy
import zipfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from fraudweave.eval import testkit

ROOT = Path(__file__).resolve().parents[2]
builder = runpy.run_path(str(ROOT / "scripts" / "build_btc_testkit.py"))
CASES = [
    c
    for c in testkit.load_cases(ROOT / "contracts" / "fixtures" / "btc_testkit" / "cases.json")
    if c.real_record_id is None
]


def _answers() -> dict[str, testkit.Observed]:
    return {
        c.case_id: testkit.Observed(
            "manual",
            c.data_scope,
            c.intended_verdict,
            c.intended_reasons,
            "label",
            ("why",),
            (),
            "",
        )
        for c in CASES
    }


def _kit() -> bytes:
    entries = builder["build_entries"](
        CASES,
        _answers(),
        site_url="https://example.invalid/web",
        include_real=False,
        omitted=["T-01"],
        scenarios=None,
    )
    return builder["_fixed_zip"](entries)


@pytest.fixture(scope="module")
def kit() -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(_kit()))


def test_the_same_inputs_give_the_same_bytes() -> None:
    assert _kit() == _kit()


def test_the_kit_holds_the_documents_and_only_synthetic_qr_images(kit) -> None:
    names = {n.removeprefix("FraudWave_BTC_TestKit/") for n in kit.namelist()}

    for required in (
        "README_FIRST.pdf",
        "TEST_CASES.xlsx",
        "expected_results.csv",
        "DATA_PROVENANCE.md",
        "06_DISCORD_GUARDIAN/README.md",
        "07_CAMERA_QR/print_sheet.pdf",
    ):
        assert required in names
    qr = {Path(n).stem for n in names if n.endswith(".png")}
    assert qr == {c.case_id for c in CASES if set(c.input_kinds) != {"manual"}}
    assert not any(n.endswith((".zip", ".env", ".json")) for n in names)


def test_the_csv_has_every_column_and_only_the_synthetic_account_range(kit) -> None:
    text = kit.read("FraudWave_BTC_TestKit/expected_results.csv").decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text)))

    assert len(rows) == len(CASES) and tuple(rows[0]) == builder["COLUMNS"]
    numbers = re.findall(r"(?<![\w.])\d{9,19}(?![\w.])", text)
    assert numbers and all(n.startswith("999000") for n in numbers)


def test_no_text_in_the_kit_looks_like_a_secret(kit) -> None:
    pattern = re.compile(
        rb"(FW_[A-Z_]{3,}=|Bearer |api[_-]?key|password\s*[=:]|[0-9a-f]{64})", re.I
    )
    texts = [n for n in kit.namelist() if n.endswith((".md", ".csv"))]

    assert texts and not [n for n in texts if pattern.search(kit.read(n))]


@pytest.mark.parametrize(
    "change",
    [
        {"account_no": "9991000000001"},
        {"account_no": "0123456789"},
        {"data_scope": "real", "real_record_id": "T34-065", "account_no": None},
        {"data_scope": "real", "account_no": "0123456789"},
    ],
)
def test_a_case_can_never_carry_a_real_account_or_make_a_real_qr(change) -> None:
    data = CASES[0].model_dump() | change

    with pytest.raises(ValidationError):
        testkit.TestKitCase.model_validate(data)
