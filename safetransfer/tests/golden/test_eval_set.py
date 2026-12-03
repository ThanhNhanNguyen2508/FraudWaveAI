"""The frozen 0.2 eval set after T-41: refused by the guard, and the intended 0.2 -> live drift.

T-24/T-33 froze 165 synthetic cases on `st-policy-0.2` (baseline kept in eval_history/r2-d071/).
The live policy is now `st-policy-0.4`, so the 0.2 runner refuses to score the set. The drift test
runs the same 165 cases through the same HTTP path with the guard bypassed (test only, explicit
parameter) and asserts the set of changed cases is exactly the one SPEC s4b.6 intends. Every number
is synthetic, not real-world performance. Skipped without FW_TEST_DATABASE_URL.
"""

import pytest

from fraudweave.eval.dataset import EVAL_DIR, FreezeError
from fraudweave.eval.runner import run_eval
from fraudweave.eval.scoring import score

pytestmark = pytest.mark.skipif(
    not (EVAL_DIR / "FREEZE.json").is_file(),
    reason="eval set not frozen yet (labels pending adjudication, T-24 freeze gate)",
)

# SPEC s4b.6, D-110: history makes the two former greens amber, the two former greys amber; the
# three 422s are gone because T-39 added banks (not because of the policy).
INTENDED_DRIFT = {
    "EV-017": ("green", "amber"),
    "EV-157": ("green", "amber"),
    "EV-076": ("grey", "amber"),
    "EV-088": ("grey", "amber"),
}
NO_LONGER_422 = {"EV-113", "EV-114", "EV-121"}


def test_the_0_2_runner_refuses_the_set_under_the_live_policy(clean_db) -> None:
    with pytest.raises(FreezeError, match="frozen for st-policy-0.2"):
        run_eval(clean_db)


def test_the_0_2_to_current_drift_is_exactly_the_intended_set(clean_db) -> None:
    result = run_eval(clean_db, allow_policy_mismatch=True)

    assert result.unexpected == {}
    changed = {
        case_id: (result.eval_set.labels[case_id].expected, outcome)
        for case_id, outcome in result.observed.items()
        if outcome.key() != result.eval_set.labels[case_id].expected.key()
        or sorted(outcome.reason_codes)
        != sorted(result.eval_set.labels[case_id].expected.reason_codes)
        or sorted(outcome.contradiction_codes)
        != sorted(result.eval_set.labels[case_id].expected.contradiction_codes)
    }

    verdict_changes = {
        case_id: (before.verdict, after.verdict)
        for case_id, (before, after) in changed.items()
        if case_id not in NO_LONGER_422
    }
    assert verdict_changes == INTENDED_DRIFT
    for case_id in ("EV-017", "EV-157", "EV-076", "EV-088"):
        _, after = changed[case_id]
        assert "historical_fraud_report" in after.reason_codes, case_id
    for case_id in NO_LONGER_422:
        before, after = changed[case_id]
        assert before.http_status == 422 and after.http_status == 200, case_id
    assert set(changed) == set(INTENDED_DRIFT) | NO_LONGER_422

    graded = score(result.eval_set.labels, result.eval_set.design, result.observed)
    # the only green that disappeared is the two historical ones; no new green appeared
    new_greens = [
        i
        for i, o in result.observed.items()
        if o.verdict == "green" and result.eval_set.labels[i].expected.verdict != "green"
    ]
    assert new_greens == []
    assert set(graded.false_green) == set(), graded.false_green
