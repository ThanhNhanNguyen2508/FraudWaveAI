"""Scoring of the eval (T-24) on hand-made outcomes: no policy, no database."""

import pytest

from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.dataset import DesignEntry, EvalLabel, Outcome, Vote
from fraudweave.eval.scoring import Rate, clopper_pearson, cohen_kappa, render_report, score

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


def test_clopper_pearson_known_values() -> None:
    low, high = clopper_pearson(0, 128)
    assert low == 0.0 and high == pytest.approx(1 - 0.025 ** (1 / 128), abs=1e-6)
    assert high == pytest.approx(0.0284, abs=1e-4)
    assert clopper_pearson(165, 165)[0] == pytest.approx(0.9779, abs=1e-4)
    assert clopper_pearson(165, 165)[1] == 1.0
    low, high = clopper_pearson(5, 10)
    assert low == pytest.approx(0.187, abs=1e-3) and high == pytest.approx(0.813, abs=1e-3)


def test_clopper_pearson_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        clopper_pearson(0, 0)
    with pytest.raises(ValueError):
        clopper_pearson(3, 2)


def test_non_green_labels_count_error_labels_too() -> None:
    result = score(LABELS, DESIGN, {k: v.expected for k, v in LABELS.items()})

    assert result.non_green_labels == 3  # red, grey and the 422 label


def test_green_with_different_reasons_is_reported_but_not_wrong() -> None:
    labelled = Outcome(
        http_status=200, verdict="green", recommended_action="proceed", reason_codes=["A"]
    )
    labels = {"EV-001": _label("EV-001", labelled)}
    other = labelled.model_copy(update={"reason_codes": ["B"]})
    extra = labelled.model_copy(update={"reason_codes": ["A", "B"]})

    result = score(labels, {"EV-001": DESIGN["EV-001"]}, {"EV-001": other})

    assert result.green_wrong_reason == ["EV-001"]
    assert result.wrong == [] and result.false_green == [] and result.passes
    same = score(labels, {"EV-001": DESIGN["EV-001"]}, {"EV-001": labelled})
    assert same.green_wrong_reason == []
    # same criterion as codes_match: extra observed reasons are fine, missing labelled ones are not
    superset = score(labels, {"EV-001": DESIGN["EV-001"]}, {"EV-001": extra})
    assert superset.green_wrong_reason == [] and superset.codes_match.correct == 1


def test_strata_count_a_case_in_every_topic_and_noise_kind() -> None:
    design = {
        **DESIGN,
        "EV-002": DesignEntry(noise=["case", "bad_length"], topics=["t1", "t2"]),
        "EV-003": DesignEntry(noise=[], topics=["t1"]),
    }
    observed = {k: v.expected for k, v in LABELS.items()}
    observed["EV-003"] = GREEN
    modes = {"EV-001": "demo", "EV-002": "demo", "EV-003": "live", "EV-004": "live"}

    result = score(LABELS, design, observed, modes=modes)

    assert result.by_mode == {"demo": Rate(2, 2), "live": Rate(1, 2)}
    assert result.by_topic == {"t1": Rate(1, 2), "t2": Rate(1, 1)}
    assert result.by_noise_kind["case"] == Rate(1, 1)
    assert result.by_noise_kind["bad_length"] == Rate(2, 2)
    assert score(LABELS, design, observed).by_mode == {}


def test_report_has_intervals_green_reasons_and_strata_tables() -> None:
    modes = {k: "demo" for k in LABELS}
    result = score(LABELS, DESIGN, {k: v.expected for k, v in LABELS.items()}, modes=modes)

    report = render_report(result, policy_version="st-policy-0.2", evaluation_instant="x")

    assert report.splitlines()[0] == f"> {SYNTHETIC_WARNING}"
    assert "Accuracy 95% CI (Clopper-Pearson)" in report
    assert "0/3 non-green labels, 95% CI upper bound" in report
    assert "Green missing a labelled reason (not counted wrong): none" in report
    assert "## Accuracy by mode" in report and "| demo | 100.0% (4/4) |" in report
    assert "| Accuracy | 100.0% (4/4) | >= 95% |" in report  # old line kept


def test_clopper_pearson_handles_large_n_quickly() -> None:
    low, high = clopper_pearson(2000, 2000)
    assert high == 1.0 and low == pytest.approx(0.025 ** (1 / 2000), rel=1e-6)
    low, high = clopper_pearson(0, 2000)
    assert low == 0.0 and high == pytest.approx(1 - 0.025 ** (1 / 2000), rel=1e-6)
    low, high = clopper_pearson(1000, 2000)
    assert 0.47 < low < 0.5 < high < 0.53


def test_report_notes_scored_cases_only_and_multi_row_strata() -> None:
    design = {**DESIGN, "EV-002": DesignEntry(noise=["case"], topics=["t1"])}
    result = score(LABELS, design, {k: v.expected for k, v in LABELS.items()})

    report = render_report(result, policy_version="st-policy-0.2", evaluation_instant="x")

    assert "False green rate (scored cases only)" in report
    assert "A case can appear in several rows." in report
