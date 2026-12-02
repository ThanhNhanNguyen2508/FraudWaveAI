"""T-41 acceptance: the frozen supplemental eval for st-policy-0.3 on Postgres (D-110, D-111).

Service level; HTTP `/web` coverage is T-42. Every result is synthetic, AI-assisted labels, not a
held-out benchmark and not real-world accuracy. Skipped without FW_TEST_DATABASE_URL.
"""

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.supplemental import render_supplemental_report, run_supplemental


def test_the_supplemental_set_matches_every_label_with_no_false_green(clean_db) -> None:
    result = run_supplemental(clean_db)
    report = render_supplemental_report(result, "st-policy-0.3")

    assert report.startswith(f"> {SYNTHETIC_WARNING}")
    assert result.unexpected == {}
    assert result.total == 118
    assert result.mismatches == [], [(m.case_id, m.expected, m.actual) for m in result.mismatches]
    assert result.false_greens == []
    assert result.matches == 118


def test_a_database_with_data_is_refused(seeded_db) -> None:
    import pytest

    from fraudweave.eval.runner import EvalDatabaseError

    with pytest.raises(EvalDatabaseError, match="empty"):
        run_supplemental(seeded_db)
