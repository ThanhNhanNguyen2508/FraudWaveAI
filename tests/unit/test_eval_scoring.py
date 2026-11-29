"""Scoring of the eval (T-24) on hand-made outcomes: no policy, no database."""

import pytest

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.dataset import DesignEntry, EvalLabel, Outcome, Vote
from fraudweave.eval.scoring import cohen_kappa, render_report, score

GREEN = Outcome(http_status=200, verdict="green", recommended_action="proceed")
RED = Outcome(
    http_status=200, verdict="red", recommended_action="cancel", contradiction_codes=["C2"]
)
GREY = Outcome(http_status=200, verdict="grey", recommended_action="verify_by_call")
BAD = Outcome(http_status=422, error_code="invalid_recipient")


def _vote(outcome: Outcome) -> Vote:
    return Vote(**outcome.model_dump(), rule="x", rationale="x", confidence="high")


def _label(case_id: str, expected: Outcome, other: Outcome | None = None) -> EvalLabel:
    second = other or expected
    return EvalLabel(
        id=case_id,
        expected=expected,
        votes={"L1": _vote(expected), "L2": _vote(second)},
        decided_by="agreement" if other is None else "TV3",
        adjudication_note=None if other is None else "TV3 chose L1",
    )


LABELS = {
    "EV-001": _label("EV-001", GREEN),
    "EV-002": _label("EV-002", RED),
    "EV-003": _label("EV-003", GREY, other=RED),
    "EV-004": _label("EV-004", BAD),
}
DESIGN = {
    "EV-001": DesignEntry(noise=[], topics=[]),
    "EV-002": DesignEntry(noise=["case"], topics=[]),
    "EV-003": DesignEntry(noise=[], topics=[]),
    "EV-004": DesignEntry(noise=["bad_length"], topics=[]),
}


def test_all_correct_passes() -> None:
    result = score(LABELS, DESIGN, {k: v.expected for k, v in LABELS.items()})

    assert result.accuracy.value == 1 and result.passes
    assert result.false_green == [] and result.false_red == []
    assert result.adjudicated == 1
    assert result.labeler_agreement.correct == 3


def test_a_green_answer_on_a_non_green_label_is_a_false_green_even_for_an_error_label() -> None:
    observed = {**{k: v.expected for k, v in LABELS.items()}, "EV-004": GREEN, "EV-003": GREEN}

    result = score(LABELS, DESIGN, observed)

    assert result.false_green == ["EV-003", "EV-004"]
    assert not result.passes  # one false green fails the target whatever the accuracy
    assert result.invalid_accuracy.value == 0 and result.noise_accuracy.value == 0.5


def test_a_missing_result_counts_as_wrong_and_red_on_grey_is_a_false_red() -> None:
    observed = {"EV-001": GREEN, "EV-002": RED, "EV-003": RED}

    result = score(LABELS, DESIGN, observed)

    assert result.wrong == ["EV-003", "EV-004"]
    assert result.false_red == ["EV-003"]
    assert result.accuracy.value == pytest.approx(0.5)


def test_codes_are_reported_but_never_change_accuracy() -> None:
    other_codes = Outcome(http_status=200, verdict="red", recommended_action="cancel")
    observed = {**{k: v.expected for k, v in LABELS.items()}, "EV-002": other_codes}

    result = score(LABELS, DESIGN, observed)

    assert result.accuracy.value == 1
    assert result.codes_match.correct == result.codes_match.total - 1


def test_cohen_kappa() -> None:
    assert cohen_kappa([("a", "a"), ("b", "b")]) == 1
    assert cohen_kappa([("a", "a"), ("a", "a")]) is None
    assert cohen_kappa([("a", "b"), ("b", "a")]) == -1


def test_the_report_starts_with_the_synthetic_warning() -> None:
    result = score(LABELS, DESIGN, {k: v.expected for k, v in LABELS.items()})

    report = render_report(
        result,
        policy_version="st-policy-0.2",
        evaluation_instant="2026-12-01",
        label_revision=2,
        label_corrections=1,
    )

    assert report.splitlines()[0] == f"> {SYNTHETIC_WARNING}"
    assert "PASS" in report and "AI labelers" in report
    # one L1/L2 disagreement (EV-003) and one post-freeze correction are reported separately
    assert "1 initial labeler disagreement(s) decided" in report
    assert "1 post-freeze label correction(s) (labels revision 2)" in report


def test_an_agreement_label_must_match_both_votes() -> None:
    with pytest.raises(ValueError):
        EvalLabel(
            id="EV-001",
            expected=GREEN,
            votes={"L1": _vote(GREEN), "L2": _vote(RED)},
            decided_by="agreement",
        )
