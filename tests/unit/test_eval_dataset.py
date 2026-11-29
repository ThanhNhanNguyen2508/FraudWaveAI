"""The T-24 eval set: inputs, synthetic data, freeze and the runner's guards (no database).

Nothing here runs the policy or the service: labels are only ever compared by
tests/golden/test_eval_set.py, after the set is frozen.
"""

import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine

from fraudweave.common.golden import SYNTHETIC_ACCOUNT_PREFIX, load_golden_cases
from fraudweave.common.normalize import InvalidRecipientError, normalize_account_number
from fraudweave.common.text import normalize_text
from fraudweave.common.vietqr.parse import parse_vietqr
from fraudweave.eval import SYNTHETIC_WARNING
from fraudweave.eval.dataset import (
    EVAL_DIR,
    MIN_CASES,
    MIN_NOISE_SHARE,
    SEED_AGES_DAYS,
    check_freeze,
    frozen_files,
    load_cases,
    load_design,
    load_eval_set,
)
from fraudweave.eval.runner import EvalDatabaseError, check_database
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.storage.seed import load_seed

ROOT = Path(__file__).resolve().parents[2]
CASES = load_cases()
DESIGN = load_design()
FROZEN = (EVAL_DIR / "FREEZE.json").is_file()


def test_the_set_has_enough_unique_cases() -> None:
    ids = [case.id for case in CASES]
    requests = [json.dumps(c.request.model_dump(mode="json"), sort_keys=True) for c in CASES]

    assert len(CASES) >= MIN_CASES
    assert ids == [f"EV-{n:03d}" for n in range(1, len(CASES) + 1)]
    assert len(set(requests)) == len(requests)


def test_every_case_has_design_tags_and_enough_carry_input_noise() -> None:
    noisy = [case_id for case_id, entry in DESIGN.items() if entry.noise]

    assert set(DESIGN) == {case.id for case in CASES}
    assert len(noisy) / len(CASES) >= MIN_NOISE_SHARE  # D-027


def test_cases_do_not_repeat_the_golden_requests() -> None:
    golden = {
        json.dumps(g.request.model_dump(mode="json"), sort_keys=True)
        for g in load_golden_cases(ROOT / "contracts" / "fixtures" / "transfer")
    }

    assert not golden & {
        json.dumps(c.request.model_dump(mode="json"), sort_keys=True) for c in CASES
    }


def test_every_account_that_can_be_read_is_synthetic() -> None:
    key = b"x" * 32
    for case in CASES:
        recipient = case.request.recipient
        if recipient.vietqr_payload:
            try:
                parse_vietqr(recipient.vietqr_payload, key)
            except ValueError:
                continue  # a broken code on purpose
            assert SYNTHETIC_ACCOUNT_PREFIX in recipient.vietqr_payload, case.id
        if recipient.account_no:
            try:
                digits = normalize_account_number(recipient.account_no)
            except InvalidRecipientError:
                continue  # an invalid number on purpose
            assert digits.startswith(SYNTHETIC_ACCOUNT_PREFIX), case.id


def test_seed_batches_load_and_only_the_current_batch_has_orgs_and_groups() -> None:
    batches = sorted(p.name for p in (EVAL_DIR / "seed").iterdir())

    assert batches == sorted(SEED_AGES_DAYS)
    for batch in SEED_AGES_DAYS:
        bundle = load_seed(EVAL_DIR / "seed" / batch)  # validates: synthetic range, status
        if batch != "current":
            assert bundle.orgs == [] and bundle.groups == []


def test_org_names_and_aliases_do_not_collide_after_normalisation() -> None:
    orgs = load_seed(EVAL_DIR / "seed" / "current").orgs
    owner: dict[str, str] = {}
    for org in orgs:
        for text in {normalize_text(t) for t in (org.name, *org.aliases)}:
            assert owner.setdefault(text, org.org_id) == org.org_id, text


def test_the_name_inquiry_file_is_valid_and_synthetic() -> None:
    NameInquiryMock.from_file(EVAL_DIR / "holders.json", b"x" * 32)  # raises on a bad record
    data = json.loads((EVAL_DIR / "holders.json").read_text("utf-8"))

    assert data["synthetic"] is True
    assert all(h["account_no"].startswith(SYNTHETIC_ACCOUNT_PREFIX) for h in data["holders"])


@pytest.mark.skipif(
    not FROZEN, reason="eval set not frozen yet (labels pending adjudication, T-24 freeze gate)"
)
def test_the_frozen_set_is_unchanged_and_complete() -> None:
    freeze = check_freeze()
    eval_set = load_eval_set()

    assert sorted(freeze.files) == frozen_files(EVAL_DIR)
    assert freeze.policy_version == "st-policy-0.2"  # D-067
    assert set(eval_set.labels) == {case.id for case in CASES}


def test_the_runner_refuses_a_database_that_is_not_a_test_database() -> None:
    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/fraudweave")

    with pytest.raises(EvalDatabaseError):
        check_database(engine)


def test_the_eval_package_never_writes_files() -> None:
    package = ROOT / "src" / "fraudweave" / "eval"
    for path in package.glob("*.py"):
        source = path.read_text("utf-8")
        for call in ("write_text", "write_bytes", '"w"', "'w'", "mkdir", "unlink"):
            assert call not in source, f"{path.name} contains {call}"


def test_the_script_prints_the_synthetic_warning_first(monkeypatch, capsys) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("run_eval", ROOT / "scripts" / "run_eval.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.delenv("FW_TEST_DATABASE_URL", raising=False)

    code = module.main([])

    assert code == 2
    assert capsys.readouterr().out.splitlines()[0] == SYNTHETIC_WARNING


def test_eval_files_use_lf_line_endings_like_the_repository_stores_them() -> None:
    crlf = [p.name for p in EVAL_DIR.rglob("*") if p.is_file() and b"\r" in p.read_bytes()]

    assert crlf == []  # .gitattributes: contracts/**/*.json eol=lf, so hashes stay stable
