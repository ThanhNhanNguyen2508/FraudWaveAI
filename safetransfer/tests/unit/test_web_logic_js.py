"""Runs the page's pure-logic tests (tests/js) with Node's built-in test runner (T-42).

Skipped when `node` is not installed: the product itself never needs Node, only this check does.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_web_logic_passes_its_node_tests() -> None:
    result = subprocess.run(
        [NODE, "--test", str(ROOT / "tests" / "js" / "web_logic.test.mjs")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        cwd=ROOT,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "fail 0" in result.stdout
