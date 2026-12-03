"""The supplemental eval keeps its superseded revisions unchanged (D-111, D-116.1, D-117, D-118).

Revision 1 lives in eval_history/v03-r1-d111/, revision 2 in eval_history/v03-r2-d117/, the live
folder is revision 3 (st-policy-0.4). These tests prove each snapshot is the original freeze, that
each revision points back to its predecessor, and exactly what changed. No database needed.
"""

import json
from pathlib import Path

from fraudweave.eval.dataset import EVAL_HISTORY_DIR, REPO_ROOT, text_sha256

R1 = EVAL_HISTORY_DIR / "v03-r1-d111"
R2 = EVAL_HISTORY_DIR / "v03-r2-d117"
LIVE = REPO_ROOT / "contracts" / "fixtures" / "eval_v03"


def _json(path: Path) -> dict:
    return json.loads(path.read_text("utf-8"))


def test_the_revision_1_snapshot_loads_and_has_no_chain_or_changes() -> None:
    freeze = _json(R1 / "FREEZE.json")
    labels = _json(R1 / "labels.json")

    assert "revision" not in freeze and "supersedes" not in freeze
    assert "changes" not in labels and len(labels["labels"]) == freeze["case_count"] == 118
    assert (R1 / "README.md").is_file()
    assert (
        text_sha256(R1 / "labels.json") == freeze["files"]["labels.json"]
    )  # unchanged since D-111


def test_the_revision_2_snapshot_is_revision_2_and_chains_to_revision_1() -> None:
    r2 = _json(R2 / "FREEZE.json")
    r1 = _json(R1 / "FREEZE.json")

    assert r2["revision"] == 2 and "D-116" in r2["decisions"]
    assert r2["supersedes"] == text_sha256(R1 / "FREEZE.json")
    differing = {n for n in r2["files"] if r1["files"].get(n) != r2["files"][n]}
    assert differing == {"labels.json"}  # cases, world and design are untouched
    assert r2["evaluation_instant"] == r1["evaluation_instant"]
    assert r2["policy_version"] == r1["policy_version"] == "st-policy-0.3"


def test_the_only_changed_expectation_r1_to_r2_is_s3_f07_and_it_is_recorded() -> None:
    old = _json(R1 / "labels.json")
    new = _json(R2 / "labels.json")
    before = {label["id"]: label for label in old["labels"]}
    after = {label["id"]: label for label in new["labels"]}

    assert set(after) == set(before)
    # revision 2 adds only revision, changes and provenance at the top level
    assert set(new) - set(old) <= {"revision", "changes"}
    top = {k for k in old if k != "labels" and old[k] != new.get(k)}
    assert top <= {"revision", "changes", "provenance"}
    differing = {i for i in after if after[i]["expected"] != before[i]["expected"]}
    recorded = {change["id"] for change in new["changes"]}
    assert differing == recorded == {"S3-F07"}
    # every other label object is identical in full (tickets, rationale and all)
    assert {i for i in after if i != "S3-F07" and after[i] != before[i]} == set()
    for change in new["changes"]:
        assert change["before"] == before[change["id"]]["expected"]
        assert change["after"] == after[change["id"]]["expected"]
        assert change["decision"].startswith("D-116")


# --- revision 2 -> revision 3 (st-policy-0.4, D-118, D-120) -----------------------------------

NEW_IDS = [f"S3-O{n:02d}" for n in range(1, 26)]


def test_the_revision_2_snapshot_hashes_match_its_files() -> None:
    freeze = _json(R2 / "FREEZE.json")

    assert sorted(freeze["files"]) == ["cases.json", "design.json", "labels.json", "world.json"]
    for name, digest in freeze["files"].items():
        assert text_sha256(R2 / name) == digest, name


def test_the_live_freeze_is_revision_3_and_chains_to_the_revision_2_snapshot() -> None:
    live = _json(LIVE / "FREEZE.json")
    snapshot = _json(R2 / "FREEZE.json")

    assert live["revision"] == 3
    assert live["policy_version"] == "st-policy-0.4"
    assert live["supersedes"] == text_sha256(R2 / "FREEZE.json")
    assert live["case_count"] == 143 and snapshot["case_count"] == 118
    assert live["evaluation_instant"] == snapshot["evaluation_instant"]


def test_revision_3_extends_cases_design_and_world_without_touching_the_old_content() -> None:
    old_cases = _json(R2 / "cases.json")["cases"]
    new_cases = _json(LIVE / "cases.json")["cases"]
    old_design = _json(R2 / "design.json")
    new_design = _json(LIVE / "design.json")

    assert new_cases[: len(old_cases)] == old_cases
    assert [c["id"] for c in new_cases[len(old_cases) :]] == NEW_IDS
    assert new_design[: len(old_design)] == old_design
    assert [d["id"] for d in new_design[len(old_design) :]] == NEW_IDS

    old_world = _json(R2 / "world.json")
    new_world = _json(LIVE / "world.json")
    assert new_world["orgs"][: len(old_world["orgs"])] == old_world["orgs"]
    added = {
        org["org_id"] if "org_id" in org else org.get("id")
        for org in new_world["orgs"][len(old_world["orgs"]) :]
    }
    assert {"rt_amb_a", "rt_amb_b"} <= added
    for key in ("groups", "name_inquiry_mock", "banks_supported", "evaluation_instant"):
        assert new_world[key] == old_world[key], key


def test_the_118_old_labels_are_identical_in_revision_3_so_old_cases_do_not_drift() -> None:
    """With 143/143 on the live policy (Postgres test) this means zero drift of the old cases."""
    old = {label["id"]: label for label in _json(R2 / "labels.json")["labels"]}
    new_file = _json(LIVE / "labels.json")
    new = {label["id"]: label for label in new_file["labels"]}

    assert len(old) == 118 and len(new) == 143
    assert {i for i in old if new.get(i) != old[i]} == set()
    assert sorted(set(new) - set(old)) == NEW_IDS
    assert new_file["policy_version"] == "st-policy-0.4" and new_file["revision"] == 3
    # the revision 2 change record is kept
    assert [c["id"] for c in new_file["changes"]] == ["S3-F07"]


def test_the_additions_list_names_exactly_the_25_group_o_cases() -> None:
    additions = _json(LIVE / "labels.json")["additions"]

    assert len(additions) == 1 and additions[0]["revision"] == 3
    assert additions[0]["ids"] == NEW_IDS
    assert "D-118" in additions[0]["decision"] and "D-120" in additions[0]["decision"]


def test_s3_o21_records_the_tv3_adjudication_d_120() -> None:
    labels = {label["id"]: label for label in _json(LIVE / "labels.json")["labels"]}

    assert "D-120" in labels["S3-O21"]["adjudication"]
