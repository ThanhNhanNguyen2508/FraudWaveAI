"""scripts/run_eval.py printing path (T-33): no database needed."""

import importlib.util
import io
import sys
import types
from pathlib import Path

import pytest

from fraudweave.eval import SYNTHETIC_WARNING

ROOT = Path(__file__).resolve().parents[2]


def _load_script() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("run_eval", ROOT / "scripts" / "run_eval.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_warning_prints_as_utf8_on_a_cp1252_stream(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A Windows pipe defaults to cp1252, which cannot encode the Vietnamese warning.
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    monkeypatch.delenv("FW_TEST_DATABASE_URL", raising=False)

    code = _load_script().main(["--out", str(tmp_path)])

    stream.flush()
    assert code == 2  # stops before the database check, after printing the warning
    assert raw.getvalue().startswith(SYNTHETIC_WARNING.encode("utf-8"))


def test_a_stream_without_reconfigure_does_not_crash(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out, err = io.StringIO(), io.StringIO()  # StringIO has no reconfigure()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.delenv("FW_TEST_DATABASE_URL", raising=False)

    assert _load_script().main(["--out", str(tmp_path)]) == 2
    assert out.getvalue().startswith(SYNTHETIC_WARNING)
