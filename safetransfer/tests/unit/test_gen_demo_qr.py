"""scripts/gen_demo_qr.py (T-11): demo codes are synthetic, parse, and are written as PNG files.

Decoding the images back is T-12's job (OpenCV); here only the payloads and the files are checked.
"""

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

from fraudweave.common.banks import resolve_bank
from fraudweave.common.hashing import recipient_key
from fraudweave.common.vietqr.parse import parse_vietqr

ROOT = Path(__file__).resolve().parents[2]
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_demo_qr", ROOT / "scripts" / "gen_demo_qr.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SCRIPT = _load_script()
DemoQr = SCRIPT.DemoQr
DEMOS = SCRIPT.DEMO_QRS


def test_demo_names_are_unique_and_accounts_are_synthetic() -> None:
    assert len({d.name for d in DEMOS}) == len(DEMOS)
    assert all(d.account_no.startswith("999000") for d in DEMOS)


@pytest.mark.parametrize("demo", DEMOS, ids=[d.name for d in DEMOS])
def test_every_demo_payload_parses_to_its_own_recipient(demo: DemoQr, hmac_key: bytes) -> None:
    recipient = parse_vietqr(demo.payload(), hmac_key)

    assert recipient.bank_bin == demo.bank_bin
    assert recipient.recipient_key == recipient_key(demo.bank_bin, demo.account_no, hmac_key)
    assert recipient.qr_amount == demo.amount
    assert recipient.qr_memo == demo.memo


def test_demo_accounts_are_the_ones_the_golden_fixtures_use() -> None:
    golden_dir = ROOT / "contracts" / "fixtures" / "transfer"
    recipients = [
        json.loads(p.read_text(encoding="utf-8"))["request"]["recipient"]
        for p in golden_dir.glob("*.json")
    ]
    golden = {(resolve_bank(r["bank"]).bank_bin, r["account_no"]) for r in recipients}

    # Same (bank, account) pair, not just the account: another bank is another recipient_key.
    assert {(d.bank_bin, d.account_no) for d in DEMOS} <= golden


def test_main_writes_one_png_per_demo(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "nested" / "demo_qr"

    assert SCRIPT.main(["--out", str(out)]) == 0

    files = sorted(out.glob("*.png"))
    assert [f.stem for f in files] == sorted(d.name for d in DEMOS)
    assert all(f.read_bytes().startswith(PNG_SIGNATURE) for f in files)
    assert all(f.stat().st_size > 200 for f in files)
    printed = capsys.readouterr().out
    assert all(d.account_no not in printed for d in DEMOS)  # only file names are printed


def test_an_account_outside_the_synthetic_range_is_refused(tmp_path: Path) -> None:
    real_looking = SCRIPT.DemoQr("oops", "970436", "0071001234567")

    with pytest.raises(ValueError, match="synthetic"):
        SCRIPT.write_images(tmp_path, [real_looking])

    assert list(tmp_path.glob("*.png")) == []
