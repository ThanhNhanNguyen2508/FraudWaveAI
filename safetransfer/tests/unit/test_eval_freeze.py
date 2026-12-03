"""The freeze of the eval set detects every change (T-24). Built on a throwaway folder, no DB."""

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fraudweave.eval.dataset import (
    EVAL_DIR,
    FREEZE_FILE,
    REPO_ROOT,
    FreezeError,
    check_freeze,
    external_drift,
    freeze_record,
    load_eval_set,
)

INSTANT = datetime(2026, 12, 1, tzinfo=UTC)
VOTE = {
    "http_status": 422,
    "error_code": "invalid_recipient",
    "rule": "0",
    "rationale": "letters",
    "confidence": "high",
}


def _make_set(root: Path) -> Path:
    """A two-case eval folder with the real seed and holders, labels and a valid freeze."""
    eval_dir = root / "eval"
    shutil.copytree(EVAL_DIR / "seed", eval_dir / "seed")
    shutil.copy(EVAL_DIR / "holders.json", eval_dir / "holders.json")
    cases = [
        {
            "id": f"EV-00{n}",
            "description": "fabricated",
            "synthetic": True,
            "request": {
                "recipient": {"bank": "VCB", "account_no": f"12AB{n}"},
                "amount_band": "1m_10m",
                "mode": "demo",
            },
        }
        for n in (1, 2)
    ]
    (eval_dir / "cases.json").write_text(
        json.dumps({"synthetic": True, "policy_version": "st-policy-0.2", "cases": cases}), "utf-8"
    )
    design = {c["id"]: {"noise": [], "topics": []} for c in cases}
    (eval_dir / "design.json").write_text(json.dumps({"note": "t", "cases": design}), "utf-8")
    labels = [
        {
            "id": c["id"],
            "expected": {"http_status": 422, "error_code": "invalid_recipient"},
            "votes": {"L1": VOTE, "L2": VOTE},
            "decided_by": "agreement",
        }
        for c in cases
    ]
    (eval_dir / "labels.json").write_text(
        json.dumps({"policy_version": "st-policy-0.2", "labeling": "t", "labels": labels}), "utf-8"
    )
    _write_freeze(eval_dir)
    return eval_dir


def _write_freeze(eval_dir: Path, **overrides) -> None:
    record = freeze_record(
        eval_dir,
        decision="D-069",
        evaluation_instant=INSTANT,
        spec_revision="test",
        spec_files={"SPEC.md": "0" * 64},
        product_revision="test",
        frozen_at="2026-11-30",
    )
    data = json.loads(record.model_dump_json())
    data.update(overrides)
    (eval_dir / FREEZE_FILE).write_text(json.dumps(data), "utf-8")


def test_a_fresh_freeze_loads(tmp_path: Path) -> None:
    eval_set = load_eval_set(_make_set(tmp_path))

    assert len(eval_set.cases) == 2 and eval_set.freeze.seed_ages_days["aged_200d"] == 200


def test_one_changed_byte_is_detected(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)
    path = eval_dir / "labels.json"
    path.write_bytes(path.read_bytes().replace(b'"t"', b'"u"', 1))

    with pytest.raises(FreezeError, match="changed"):
        check_freeze(eval_dir)


@pytest.mark.parametrize("name", ["seed/current/extra.json", "seed/current/FREEZE.json"])
def test_an_added_file_is_detected(tmp_path: Path, name: str) -> None:
    eval_dir = _make_set(tmp_path)
    (eval_dir / name).write_text("{}", "utf-8")

    with pytest.raises(FreezeError, match="differ"):
        check_freeze(eval_dir)


def test_a_missing_file_is_detected(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)
    (eval_dir / "seed" / "aged_45d" / "evidence.json").unlink()

    with pytest.raises(FreezeError, match="differ"):
        check_freeze(eval_dir)


def test_a_wrong_digest_or_a_backslash_key_is_detected(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)
    files = json.loads((eval_dir / FREEZE_FILE).read_text("utf-8"))["files"]

    _write_freeze(eval_dir, files={**files, "holders.json": "0" * 64})
    with pytest.raises(FreezeError, match="changed"):
        check_freeze(eval_dir)

    renamed = {k.replace("/", "\\"): v for k, v in files.items()}
    _write_freeze(eval_dir, files=renamed)
    with pytest.raises(FreezeError, match="differ"):
        check_freeze(eval_dir)


def test_seed_ages_must_match_the_seed_batches(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)

    _write_freeze(eval_dir, seed_ages_days={"current": 0, "aged_45d": 45})
    with pytest.raises(FreezeError, match="seed"):
        check_freeze(eval_dir)


def test_a_missing_design_entry_is_refused(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)
    (eval_dir / "design.json").write_text(
        json.dumps({"note": "t", "cases": {"EV-001": {"noise": [], "topics": []}}}), "utf-8"
    )
    _write_freeze(eval_dir)

    with pytest.raises(ValueError, match="design"):
        load_eval_set(eval_dir)


def test_a_freeze_needs_a_decision_id_and_files(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)

    _write_freeze(eval_dir, decision="soon")
    with pytest.raises(ValueError):
        check_freeze(eval_dir)


def test_a_changed_bank_table_is_reported_as_drift_not_hidden(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)
    freeze = check_freeze(eval_dir)

    assert external_drift(freeze) == []
    changed = freeze.model_copy(
        update={
            "external_files": {
                **freeze.external_files,
                **{name: "0" * 64 for name in freeze.external_files},
            }
        }
    )
    assert external_drift(changed) == sorted(freeze.external_files)


def test_an_unfrozen_set_is_refused_before_any_database_access(tmp_path: Path) -> None:
    from sqlalchemy import create_engine

    from fraudweave.eval.runner import run_eval

    eval_dir = _make_set(tmp_path)
    (eval_dir / FREEZE_FILE).unlink()
    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/never_used_test")

    with pytest.raises(FreezeError, match="not frozen"):
        check_freeze(eval_dir)
    with pytest.raises(FreezeError):
        run_eval(engine, eval_dir)


def test_a_different_running_policy_is_refused_before_any_database_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import create_engine

    from fraudweave.eval import runner

    monkeypatch.setattr(runner, "POLICY_VERSION", "st-policy-9.9")
    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/never_used_test")

    with pytest.raises(FreezeError, match="st-policy-9.9"):
        runner.run_eval(engine, _make_set(tmp_path))


def test_the_live_policy_is_newer_than_the_0_2_eval_so_the_runner_refuses_it(
    tmp_path: Path,
) -> None:
    """T-41/T-42: the frozen 0.2 set must not be scored against the live policy by accident."""
    from sqlalchemy import create_engine

    from fraudweave.eval.runner import run_eval
    from fraudweave.safetransfer.policy import POLICY_VERSION

    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/never_used_test")

    assert POLICY_VERSION == "st-policy-0.4"
    with pytest.raises(FreezeError, match="frozen for st-policy-0.2"):
        run_eval(engine, _make_set(tmp_path))
    with pytest.raises(FreezeError, match="frozen for st-policy-0.2"):
        run_eval(engine)  # the real 0.2 set, default arguments


def test_a_crlf_checkout_of_the_bank_table_is_not_drift(tmp_path: Path) -> None:
    freeze = check_freeze(_make_set(tmp_path))
    repo = tmp_path / "repo"
    for name in freeze.external_files:
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        lf = (REPO_ROOT / name).read_bytes().replace(b"\r\n", b"\n")
        target.write_bytes(lf.replace(b"\n", b"\r\n"))

    assert external_drift(freeze, repo) == []


def test_a_later_revision_must_name_a_kept_previous_freeze(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)

    with pytest.raises(ValueError):
        _write_freeze(eval_dir, revision=2)  # no supersedes
        check_freeze(eval_dir)
    _write_freeze(eval_dir, revision=2, supersedes="0" * 64)
    with pytest.raises(FreezeError, match="eval_history"):
        check_freeze(eval_dir, history_dir=tmp_path / "no_history")


def test_labels_and_freeze_must_be_the_same_revision(tmp_path: Path) -> None:
    eval_dir = _make_set(tmp_path)
    history = tmp_path / "history" / "r1"
    history.mkdir(parents=True)
    (history / FREEZE_FILE).write_bytes((eval_dir / FREEZE_FILE).read_bytes())
    previous = check_freeze(eval_dir)
    import hashlib

    digest = hashlib.sha256((history / FREEZE_FILE).read_bytes()).hexdigest()
    _write_freeze(eval_dir, revision=2, supersedes=digest)

    assert check_freeze(eval_dir, history_dir=tmp_path / "history").supersedes == digest
    assert previous.revision == 1
    with pytest.raises(FreezeError, match="labels are revision 1"):
        load_eval_set(eval_dir, history_dir=tmp_path / "history")


@pytest.mark.parametrize(
    "argv",
    [
        ["--revision", "1", "--supersedes", "x/FREEZE.json"],
        ["--revision", "2"],
        ["--revision", "2", "--supersedes", "contracts/fixtures/eval/FREEZE.json"],
    ],
    ids=["supersedes_on_r1", "r2_without_supersedes", "supersedes_outside_history"],
)
def test_the_freeze_script_refuses_a_broken_revision_chain(argv, capsys) -> None:
    import importlib.util

    script = REPO_ROOT / "scripts" / "freeze_eval.py"
    spec = importlib.util.spec_from_file_location("freeze_eval", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    common = [
        "--decision",
        "D-099",
        "--instant",
        "2026-12-01T00:00:00+07:00",
        "--spec-revision",
        "x",
        "--spec-file",
        "SPEC.md=" + "0" * 64,
        "--product-revision",
        "x",
    ]

    assert module.main(common + argv) == 2  # refused before any file is touched
