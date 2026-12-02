"""T-34-A1: `scripts/dataset_validate.py`, the read-only DB check, and the real staging handoff.

The real handoff is read only when FW_DATASET_STAGING points at it (never in CI, D-073(2)).
"""

import importlib.util
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from fraudweave.dataset.handoff import load_handoff
from fraudweave.dataset.validate import db_collisions, validate_handoff
from fraudweave.storage.models import Org, OrgOfficialAccount

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "dataset_validate.py"


def _script():
    spec = importlib.util.spec_from_file_location("dataset_validate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(capsys, monkeypatch, *args: str) -> tuple[int, str]:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    code = _script().main(list(args))
    return code, capsys.readouterr().out


def test_script_reports_counts_and_ids_only(synthetic_handoff, capsys, monkeypatch) -> None:
    code, out = _run(capsys, monkeypatch, "--staging", str(synthetic_handoff))
    assert code == 0, out
    assert "eligible: 3" in out
    assert "unsupported BIN (1): S-04" in out
    assert "invalid account format (1): S-05" in out
    assert "eligible needing a source exception (1): S-03" in out
    assert "WARNING" not in out  # every known account of each org is eligible
    records = json.loads((synthetic_handoff / "recipient_accounts.json").read_text("utf-8"))
    for r in records:
        assert r["account_number"] not in out and r["qr_payload"] not in out
    assert str(synthetic_handoff) not in out and "example.invalid" not in out


def test_script_reads_staging_from_env(synthetic_handoff, capsys, monkeypatch) -> None:
    monkeypatch.setenv("FW_DATASET_STAGING", str(synthetic_handoff))
    code, out = _run(capsys, monkeypatch)
    assert code == 0 and "records: 6" in out


def test_script_fails_on_tampering(synthetic_handoff, capsys, monkeypatch) -> None:
    (synthetic_handoff / "organizations.json").write_text("[]", encoding="utf-8")
    code, out = _run(capsys, monkeypatch, "--staging", str(synthetic_handoff))
    assert code == 1 and "SHA-256 mismatch" in out


def test_script_fails_on_unacceptable_approval(
    synthetic_handoff, tmp_path, capsys, monkeypatch
) -> None:
    approval = tmp_path / "approval.json"
    approval.write_text(
        json.dumps(
            {
                "dataset_version": "synthetic-test",
                "approved_by": "TV3",
                "approved_at": "2026-11-30",
                "records": [{"record_id": "S-06"}, {"record_id": "S-03"}],
            }
        ),
        encoding="utf-8",
    )
    code, out = _run(
        capsys, monkeypatch, "--staging", str(synthetic_handoff), "--approval", str(approval)
    )
    assert code == 1
    assert "not eligible (reviewable class + all checks): S-06" in out
    assert "needs source_exception_accepted: S-03" in out


def test_db_check_is_read_only_and_finds_collisions(
    seeded_db: Engine, tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    content = handoff_content
    content["organizations.json"][1]["aliases"] = ["EVN demo"]  # alias of the seed org evn_demo
    content["recipient_accounts.json"][0]["account_number"] = "9990000000001"  # seed EVN account
    content["recipient_accounts.json"][0]["qr_payload"] = "unused"
    handoff = load_handoff(handoff_writer(tmp_path / "h", content))
    with Session(seeded_db) as session:
        before = (
            session.scalar(select(func.count()).select_from(Org)),
            session.scalar(select(func.count()).select_from(OrgOfficialAccount)),
        )
        issues, evidence_rows = db_collisions(session, handoff, hmac_key)
        session.rollback()
    assert any("evn_demo, org_b" in i for i in issues)
    assert "S-01: already a org official account in the database" in issues
    assert evidence_rows == 0
    with Session(seeded_db) as session:
        after = (
            session.scalar(select(func.count()).select_from(Org)),
            session.scalar(select(func.count()).select_from(OrgOfficialAccount)),
        )
    assert before == after


def test_db_check_transaction_refuses_writes(
    seeded_db: Engine, synthetic_handoff, hmac_key
) -> None:
    from sqlalchemy.exc import DBAPIError

    with Session(seeded_db) as session:
        db_collisions(session, load_handoff(synthetic_handoff), hmac_key)
        with pytest.raises(DBAPIError, match="read-only"):
            session.execute(Org.__table__.delete())
        session.rollback()


# Expected numbers of the frozen v1.1 handoff (D-073(3)-(4)); counts only, no account data.
REAL_V11 = {
    "records": 73,
    "orgs": 46,
    "aliases": 165,
    "bank_identities": 20,
    "standard": 40,
    "restricted": 32,
    "excluded": 1,
    "invalid_account": 1,
    # T-39 (D-104(C), D-105): the 9 records whose BINs were outside the 10 MVP banks are now in
    # the accepted bank table, so they pass every technical check (TV3 and agent runs, 02/12).
    "unsupported_bin": 0,
    "qr_image_mismatch": 0,
    "qr_key_parity": 72,
    "eligible": 71,  # D-073(5) corrected: standard + restricted that pass all checks
    "eligible_needing_source_exception": 34,  # + T34-061, T34-062 (auctioneer documents)
}

# Formerly unsupported-BIN records (before T-39); eligible now, still need TV3 approval.
FORMERLY_UNSUPPORTED_BIN = [
    "T34-033",
    "T34-037",
    "T34-040",
    "T34-041",
    "T34-044",
    "T34-049",
    "T34-050",
    "T34-061",
    "T34-062",
]


@pytest.mark.skipif(
    not os.environ.get("FW_DATASET_STAGING"), reason="FW_DATASET_STAGING is not set"
)
def test_real_staging_handoff_v11(hmac_key) -> None:
    handoff = load_handoff(Path(os.environ["FW_DATASET_STAGING"]))
    if handoff.manifest.dataset_version != "1.1-handoff":
        pytest.skip("expected numbers are for dataset 1.1-handoff")
    from fraudweave.storage.seed import load_seed

    seed = [
        (o.org_id, o.name, o.aliases)
        for o in load_seed(Path(__file__).resolve().parents[2] / "data" / "seed").orgs
    ]
    report = validate_handoff(handoff, hmac_key, seed)
    assert report.ok, report.issues
    counts = report.counts()
    assert {k: counts[k] for k in REAL_V11} == REAL_V11
    assert report.ids(lambda c: not c.account_format_ok) == ["T34-072"]
    assert report.ids(lambda c: not c.bin_supported) == []
    assert report.ids(lambda c: not c.reviewable) == ["T34-053"]
    assert report.ids(lambda c: c.reviewable and not c.technical_ok) == ["T34-072"]
    eligible = set(report.ids(lambda c: c.eligible))
    assert {"T34-069", "T34-071"} <= eligible  # restricted, now reviewable
    assert set(FORMERLY_UNSUPPORTED_BIN) <= eligible
    # Every known account of v1.1 is now eligible, so activating all eligible records leaves no
    # known-but-inactive account behind (no D-073(6) warning). Until TV3 approves and imports
    # dien_luc_tay_ninh's 5 newly eligible accounts (T34-033/037/040/041/044), its imported org
    # is closed-world over the approved accounts only (D-105(4)): see the T-39 supplement.
    assert report.warnings == ()


def test_db_error_prints_no_parameters(synthetic_handoff, capsys, monkeypatch) -> None:
    from sqlalchemy.exc import OperationalError

    module = _script()

    def failing(*_args):
        raise OperationalError("SELECT ... IN (%(k)s)", {"k": "rk_secret_value"}, Exception("x"))

    monkeypatch.setattr(module, "_check_db", failing)
    monkeypatch.setenv("FW_HMAC_KEY", "k" * 40)
    code = module.main(["--staging", str(synthetic_handoff), "--check-db"])
    out = capsys.readouterr().out
    assert code == 1
    assert "ERROR database unavailable (OperationalError)" in out
    assert "rk_secret_value" not in out


def test_check_db_without_configuration_prints_a_short_error(
    synthetic_handoff, capsys, monkeypatch
) -> None:
    monkeypatch.delenv("FW_HMAC_KEY", raising=False)
    code, out = _run(capsys, monkeypatch, "--staging", str(synthetic_handoff), "--check-db")
    assert code == 1 and "ERROR FW_HMAC_KEY is missing" in out

    monkeypatch.setenv("FW_HMAC_KEY", "k" * 40)
    code, out = _run(capsys, monkeypatch, "--staging", str(synthetic_handoff), "--check-db")
    assert code == 1 and "ERROR DATABASE_URL is missing or invalid" in out
