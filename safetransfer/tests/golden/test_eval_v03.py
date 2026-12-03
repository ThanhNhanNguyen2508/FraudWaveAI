"""T-42: the frozen supplemental eval (revision 3, st-policy-0.4, D-118, D-120) on the live policy.

143 cases: the 118 of revision 2 (their labels are proven identical to the r2 snapshot in
tests/unit/test_eval_v03_history.py, so 143/143 means zero drift of the old cases) plus group O.

Service level; HTTP `/web` coverage is in test_registry_first.py. Every result is synthetic,
AI-assisted labels, not a held-out benchmark and not real-world accuracy. Skipped without
FW_TEST_DATABASE_URL.
"""

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.supplemental import (
    load_supplemental,
    render_supplemental_report,
    run_supplemental,
)


def test_revision_3_passes_143_of_143_with_no_false_green(clean_db) -> None:
    result = run_supplemental(clean_db)  # default load: no allow_policy_mismatch
    report = render_supplemental_report(result, "st-policy-0.4")

    assert report.startswith(f"> {SYNTHETIC_WARNING}")
    assert result.unexpected == {}
    assert result.total == 143
    assert result.mismatches == [], [(m.case_id, m.expected, m.actual) for m in result.mismatches]
    assert result.false_greens == []
    assert result.matches == 143
    assert "Provider calls:" in report

    # The provider is only asked when nothing else could decide: never with a screening id, never
    # for a case whose answer is red or amber, never when rule 4b answers from the registry.
    loaded = load_supplemental()
    for case in loaded.cases:
        expected = loaded.labels[case.id]
        calls = result.lookup_calls.get(case.id, 0)
        if case.request.get("screening_id") or expected.verdict in ("red", "amber"):
            assert calls == 0, case.id
        if expected.rule == "4b":
            assert calls == 0, case.id
    # the ambiguous-owner cases that reach rule 5b ask the provider exactly once
    for case_id in ("S3-O12", "S3-O13", "S3-O23"):
        assert result.lookup_calls.get(case_id, 0) == 1, case_id


def test_a_database_with_data_is_refused(seeded_db) -> None:
    import pytest

    from fraudweave.eval.runner import EvalDatabaseError

    with pytest.raises(EvalDatabaseError, match="empty"):
        run_supplemental(seeded_db)
