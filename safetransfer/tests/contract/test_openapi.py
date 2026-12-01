"""openapi.json is generated from the Pydantic models and must not drift."""

import json
import subprocess
import sys
from pathlib import Path

from fraudweave.api.main import create_app

ROOT = Path(__file__).resolve().parents[2]
OPENAPI = ROOT / "contracts" / "openapi.json"
SCRIPT = ROOT / "scripts" / "export_openapi.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False
    )


def test_committed_openapi_matches_generated_schema() -> None:
    committed = json.loads(OPENAPI.read_text(encoding="utf-8"))

    assert committed == create_app().openapi()


def test_export_check_mode_passes_when_up_to_date() -> None:
    result = _run("--check")

    assert result.returncode == 0, result.stdout + result.stderr


def test_export_check_mode_fails_on_stale_file_without_overwriting(tmp_path: Path) -> None:
    stale = tmp_path / "openapi.json"
    stale.write_text("{}", encoding="utf-8")

    result = _run("--check", "--output", str(stale))

    assert result.returncode == 1
    assert stale.read_text(encoding="utf-8") == "{}"


def test_export_writes_identical_bytes_twice(tmp_path: Path) -> None:
    out = tmp_path / "openapi.json"

    assert _run("--output", str(out)).returncode == 0
    assert b"\r\n" not in out.read_bytes()
    first = out.read_bytes()
    assert _run("--output", str(out)).returncode == 0

    assert out.read_bytes() == first
    assert first == OPENAPI.read_bytes()


def test_schema_exposes_contract_models_and_error_envelope() -> None:
    schemas = create_app().openapi()["components"]["schemas"]

    for name in ("TransferRiskRequest", "TransferRiskResponse", "ErrorResponse"):
        assert name in schemas
