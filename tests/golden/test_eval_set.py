"""T-24 acceptance: the frozen eval set over HTTP on an isolated Postgres test database.

Targets (SPEC s3): accuracy >= 95% and zero false green. Skipped until the set is frozen
(labels adjudicated by TV3, FREEZE.json + D-069), so the policy never runs on unfrozen labels.
Every number here is synthetic, not real-world performance.
"""

import pytest

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.dataset import EVAL_DIR
from fraudweave.eval.scoring import TARGET_ACCURACY, render_report, score

pytestmark = pytest.mark.skipif(
    not (EVAL_DIR / "FREEZE.json").is_file(),
    reason="eval set not frozen yet (labels pending adjudication, T-24 freeze gate)",
)


def test_eval_set_meets_the_targets(clean_db) -> None:
    from fraudweave.eval.runner import run_eval

    result = run_eval(clean_db)
    graded = score(result.eval_set.labels, result.eval_set.design, result.observed)
    report = render_report(
        graded,
        policy_version=result.eval_set.freeze.policy_version,
        evaluation_instant=result.eval_set.freeze.evaluation_instant.isoformat(),
        drift=result.drift,
        label_revision=result.eval_set.label_revision,
        label_corrections=len(result.eval_set.label_changes),
    )
    print(report)  # visible with -s; starts with the synthetic warning

    assert report.startswith(f"> {SYNTHETIC_WARNING}")
    assert result.unexpected == {}
    assert graded.false_green == []
    assert graded.accuracy.value is not None and graded.accuracy.value >= TARGET_ACCURACY
