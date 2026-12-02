"""The eval runner on Postgres, with a fabricated two-case set (never the real eval cases).

Checks the runner's mechanics before the freeze day: seeding, HTTP path, outcome parsing,
the empty-database guard. The fabricated 0.2 set runs on the live 0.3 policy, so these tests pass
`allow_policy_mismatch` (the T-41 bypass). Skipped without FW_TEST_DATABASE_URL.
"""

import importlib.util
from pathlib import Path

import pytest

from fraudweave.eval.runner import EvalDatabaseError, check_database, run_eval

_spec = importlib.util.spec_from_file_location(
    "eval_freeze_helpers", Path(__file__).resolve().parents[1] / "unit" / "test_eval_freeze.py"
)
_helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_helpers)
_make_set = _helpers._make_set


def test_the_runner_scores_a_fabricated_frozen_set(clean_db, tmp_path: Path) -> None:
    result = run_eval(clean_db, _make_set(tmp_path), allow_policy_mismatch=True)

    assert result.unexpected == {}
    assert {k: v.error_code for k, v in result.observed.items()} == {
        "EV-001": "invalid_recipient",
        "EV-002": "invalid_recipient",
    }


def test_a_200_case_goes_through_the_http_path(clean_db, tmp_path: Path) -> None:
    """One fabricated valid case: the 200 branch and the per-response policy_version check."""
    import json

    eval_dir = _make_set(tmp_path)
    cases = json.loads((eval_dir / "cases.json").read_text("utf-8"))
    cases["cases"][1]["request"]["recipient"]["account_no"] = "9990001009999"  # never seeded
    (eval_dir / "cases.json").write_text(json.dumps(cases), "utf-8")
    (eval_dir / "FREEZE.json").unlink()
    _helpers._write_freeze(eval_dir)

    result = run_eval(clean_db, eval_dir, allow_policy_mismatch=True)

    assert result.unexpected == {}
    assert result.observed["EV-002"].http_status == 200
    assert result.observed["EV-002"].verdict is not None


def test_a_database_with_data_is_refused(seeded_db) -> None:
    with pytest.raises(EvalDatabaseError, match="empty"):
        check_database(seeded_db)
