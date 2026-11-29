"""Superseded eval freezes are kept unchanged and chained to the current one (T-24, D-071).

Revision 1 (D-069) lives in contracts/fixtures/eval_history/r1-d069/. These tests prove the
snapshot is the exact revision-1 freeze and labels, and that a later freeze points back to it.
"""

import json

import pytest

from fraudweave.eval.dataset import (
    EVAL_DIR,
    EVAL_HISTORY_DIR,
    Freeze,
    LabelFile,
    check_freeze,
    sha256,
)

R1 = EVAL_HISTORY_DIR / "r1-d069"


def test_the_revision_1_snapshot_is_the_original_freeze_and_labels() -> None:
    freeze = Freeze.model_validate(json.loads((R1 / "FREEZE.json").read_text("utf-8")))
    labels = LabelFile.model_validate(json.loads((R1 / "labels.json").read_text("utf-8")))

    assert freeze.decision == "D-069" and freeze.revision == 1 and freeze.supersedes is None
    assert sha256(R1 / "labels.json") == freeze.files["labels.json"]  # unchanged since D-069
    assert labels.revision == 1 and labels.changes == []
    assert (R1 / "baseline-report.md").read_text("utf-8").startswith("# Eval baseline")


def test_a_later_freeze_chains_to_the_previous_one_and_changes_only_labels() -> None:
    current = check_freeze()
    if current.revision == 1:
        pytest.skip("the eval set is still at revision 1")
    previous = Freeze.model_validate(json.loads((R1 / "FREEZE.json").read_text("utf-8")))

    assert current.supersedes == sha256(R1 / "FREEZE.json")
    changed = {n for n in current.files if previous.files.get(n) != current.files[n]}
    assert changed == {"labels.json"}  # cases, design, seed and holders are untouched
    assert current.evaluation_instant == previous.evaluation_instant
    assert current.seed_ages_days == previous.seed_ages_days


def test_every_label_change_is_recorded_with_its_decision() -> None:
    previous = LabelFile.model_validate(json.loads((R1 / "labels.json").read_text("utf-8")))
    current = LabelFile.model_validate(json.loads((EVAL_DIR / "labels.json").read_text("utf-8")))
    before = {label.id: label.expected for label in previous.labels}
    after = {label.id: label.expected for label in current.labels}

    differing = {i for i in after if after[i] != before[i]}
    assert differing == {change.id for change in current.changes}
    for change in current.changes:
        assert change.before == before[change.id] and change.after == after[change.id]


def test_the_baseline_report_snapshot_is_unchanged() -> None:
    # recorded when the snapshot was taken (D-071); LF enforced by .gitattributes
    expected = "db5bdfbd183f9ca7b5a8454318a63941090303538c76d26c249f896afaff14f2"

    assert sha256(R1 / "baseline-report.md") == expected
