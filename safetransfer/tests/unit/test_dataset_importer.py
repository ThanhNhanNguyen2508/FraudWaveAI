"""T-34-A3: registry importer (synthetic data only; D-073, D-074).

Plan tests need no database. Apply and verdict tests need FW_TEST_DATABASE_URL (Postgres).
Accounts use the 999100 range: the importer refuses the reserved seed range 999000.
"""

from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from fraudweave.common.banks import UnknownBankError, load_bank_table, resolve_bank
from fraudweave.dataset.approval import parse_approval
from fraudweave.dataset.handoff import load_handoff
from fraudweave.dataset.importer import (
    ImportConflictError,
    ImportRefusedError,
    _representative_source,
    apply_plan,
    build_import_plan,
)
from fraudweave.dataset.validate import validate_handoff
from fraudweave.storage.models import Org, OrgOfficialAccount

APPROVED_AT = "2026-11-30"
SEED = [("evn_demo", "EVN-demo", ["EVN demo", "Dien luc demo"])]


def _approval(*records: dict) -> object:
    return parse_approval(
        {
            "dataset_version": "synthetic-test",
            "approved_by": "TV3",
            "approved_at": APPROVED_AT,
            "records": list(records),
        }
    )


ALL_ELIGIBLE = (
    {"record_id": "S-01"},
    {"record_id": "S-02"},
    {"record_id": "S-03", "source_exception_accepted": True},
)


@pytest.fixture
def importable(tmp_path, importable_handoff_content, handoff_writer):
    return load_handoff(handoff_writer(tmp_path / "h", importable_handoff_content))


def _plan(handoff, hmac_key, *records):
    report = validate_handoff(handoff, hmac_key, SEED)
    return build_import_plan(handoff, report, _approval(*records), hmac_key)


class TestPlan:
    def test_plan_holds_only_approved_records_and_their_orgs(self, importable, hmac_key) -> None:
        plan = _plan(importable, hmac_key, *ALL_ELIGIBLE)
        assert [o.org_id for o in plan.orgs] == ["org_a", "org_b"]  # org_c, org_d: nothing approved
        assert [a.record_id for a in plan.accounts] == ["S-01", "S-02", "S-03"]
        assert all(o.verified_at == date(2026, 11, 30) for o in plan.orgs)
        assert all(a.recipient_key.startswith("rk_") for a in plan.accounts)
        assert plan.warnings == ()

    def test_restricted_record_is_imported_when_approved(self, importable, hmac_key) -> None:
        plan = _plan(importable, hmac_key, {"record_id": "S-02"})
        assert [a.record_id for a in plan.accounts] == ["S-02"]

    def test_org_row_maps_profile_fields(self, importable, hmac_key) -> None:
        org_a = _plan(importable, hmac_key, *ALL_ELIGIBLE).orgs[0]
        assert (org_a.name, org_a.aliases) == ("Synthetic Org A", ("Org A",))
        assert org_a.source_url == "https://org-a.example.invalid/donate"

    def test_representative_source_prefers_official_then_smallest_id(self) -> None:
        mirror = SimpleNamespace(
            record_id="T-1", source_type="official_document_mirror", source_url="m"
        )
        official_b = SimpleNamespace(record_id="T-3", source_type="official_web", source_url="b")
        official_a = SimpleNamespace(
            record_id="T-2", source_type="official_organization_website", source_url="a"
        )
        assert _representative_source([mirror, official_b, official_a]) == "a"
        assert _representative_source([mirror]) == "m"

    def test_partial_approval_warns_about_closed_world(self, importable, hmac_key) -> None:
        plan = _plan(importable, hmac_key, {"record_id": "S-01"})
        assert any("org_a" in w and "S-02" in w for w in plan.warnings)

    @pytest.mark.parametrize("record_id", ["S-04", "S-05", "S-06", "S-99"])
    def test_unacceptable_approval_is_refused(self, importable, hmac_key, record_id) -> None:
        with pytest.raises(ImportRefusedError, match="approval is not acceptable"):
            _plan(importable, hmac_key, {"record_id": record_id})

    def test_mirror_without_exception_is_refused(self, importable, hmac_key) -> None:
        with pytest.raises(ImportRefusedError, match="source_exception_accepted: S-03"):
            _plan(importable, hmac_key, {"record_id": "S-03"})

    def test_empty_approval_is_refused(self, importable, hmac_key) -> None:
        report = validate_handoff(importable, hmac_key, SEED)
        empty = parse_approval({"dataset_version": "synthetic-test", "records": []})
        with pytest.raises(ImportRefusedError, match="nothing is approved"):
            build_import_plan(importable, report, empty, hmac_key)

    def test_handoff_with_issues_is_refused(
        self, tmp_path, importable_handoff_content, handoff_writer, hmac_key
    ) -> None:
        importable_handoff_content["organizations.json"][1]["aliases"] = ["Org A"]
        handoff = load_handoff(handoff_writer(tmp_path / "x", importable_handoff_content))
        with pytest.raises(ImportRefusedError, match="integrity issue"):
            _plan(handoff, hmac_key, {"record_id": "S-01"})

    def test_reserved_synthetic_range_is_refused(self, synthetic_handoff: Path, hmac_key) -> None:
        handoff = load_handoff(synthetic_handoff)  # accounts in 999000
        with pytest.raises(ImportRefusedError, match="synthetic seed range"):
            _plan(handoff, hmac_key, {"record_id": "S-01"})

    def test_plan_repr_has_no_key_masked_number_or_url(self, importable, hmac_key) -> None:
        text = repr(_plan(importable, hmac_key, *ALL_ELIGIBLE))
        assert "rk_" not in text and "example.invalid" not in text and "*" not in text


# --- Postgres ---------------------------------------------------------------------------------


def _counts(engine: Engine) -> tuple[int, int]:
    with Session(engine) as session:
        return (
            session.scalar(select(func.count()).select_from(Org)),
            session.scalar(select(func.count()).select_from(OrgOfficialAccount)),
        )


def _apply(engine: Engine, plan, *, write: bool):
    with Session(engine) as session:
        try:
            result = apply_plan(session, plan, write=write)
            if write:
                session.commit()
            return result
        finally:
            session.rollback()


def test_apply_writes_real_rows_and_is_idempotent(seeded_db, importable, hmac_key) -> None:
    plan = _plan(importable, hmac_key, *ALL_ELIGIBLE)
    before = _counts(seeded_db)
    dry = _apply(seeded_db, plan, write=False)
    assert (dry.orgs_created, dry.accounts_created, dry.written) == (2, 3, False)
    assert _counts(seeded_db) == before  # dry run wrote nothing

    first = _apply(seeded_db, plan, write=True)
    assert (first.orgs_created, first.accounts_created, first.written) == (2, 3, True)
    assert _counts(seeded_db) == (before[0] + 2, before[1] + 3)
    with Session(seeded_db) as session:
        org = session.get(Org, "org_a")
        assert not org.is_synthetic and org.domains == [] and org.never_asks == []
        assert org.verified_at == date(2026, 11, 30)

    again = _apply(seeded_db, plan, write=True)
    assert (again.orgs_created, again.orgs_unchanged) == (0, 2)
    assert (again.accounts_created, again.accounts_unchanged) == (0, 3)
    assert _counts(seeded_db) == (before[0] + 2, before[1] + 3)


def test_conflict_writes_nothing(seeded_db, importable, hmac_key) -> None:
    plan = _plan(importable, hmac_key, *ALL_ELIGIBLE)
    _apply(seeded_db, plan, write=True)
    with Session(seeded_db) as session, session.begin():
        session.get(Org, "org_b").name = "Changed by hand"
    before = _counts(seeded_db)
    with pytest.raises(ImportConflictError, match="org_b: a different org"):
        _apply(seeded_db, plan, write=True)
    assert _counts(seeded_db) == before


def test_alias_used_by_a_seed_org_is_a_conflict(
    seeded_db, tmp_path, importable_handoff_content, handoff_writer, hmac_key
) -> None:
    importable_handoff_content["organizations.json"][0]["aliases"] = ["EVN demo"]
    handoff = load_handoff(handoff_writer(tmp_path / "x", importable_handoff_content))
    report = validate_handoff(handoff, hmac_key)  # without the seed list: the DB must catch it
    plan = build_import_plan(handoff, report, _approval({"record_id": "S-01"}), hmac_key)
    before = _counts(seeded_db)
    with pytest.raises(ImportConflictError, match="already used by evn_demo"):
        _apply(seeded_db, plan, write=True)
    assert _counts(seeded_db) == before


def test_account_official_for_another_org_is_a_conflict(seeded_db, importable, hmac_key) -> None:
    plan = _plan(importable, hmac_key, {"record_id": "S-01"})
    with Session(seeded_db) as session, session.begin():
        session.add(
            OrgOfficialAccount(
                org_id="evn_demo",
                recipient_key=plan.accounts[0].recipient_key,
                account_masked=plan.accounts[0].account_masked,
            )
        )
    with pytest.raises(ImportConflictError, match="official for another org"):
        _apply(seeded_db, plan, write=True)
    with Session(seeded_db) as session:
        assert session.get(Org, "org_a") is None


def _check(client, account: str, claim: str, mode: str = "demo", bank: str = "VCB") -> dict:
    body = {
        "recipient": {"bank": bank, "account_no": account},
        "amount_band": "1m_10m",
        "claim_context": {"claimed_org_raw": claim, "source": "user_declared"},
        "mode": mode,
    }
    response = client.post("/v1/transfer-risk", json=body)
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("mode", ["demo", "live"])
def test_imported_account_verdicts_follow_policy_02(
    client, seeded_db, importable, hmac_key, mode
) -> None:
    _apply(seeded_db, _plan(importable, hmac_key, {"record_id": "S-01"}), write=True)
    approved = _check(client, "9991003000001", "Org A", mode)
    assert approved["verdict"] == "green"
    # Closed-world (D-073(6)): an account not imported for a claimed, activated org is red C2,
    # in demo and in live alike (real orgs are visible in both modes, D-073(7)).
    other = _check(client, "9991003000099", "Org A", mode)
    assert other["verdict"] == "red"
    assert "C2" in {c["code"] for c in other["contradictions"]}


def test_unapproved_record_is_not_an_official_match(
    client, seeded_db, importable, hmac_key
) -> None:
    # S-02 (restricted, eligible) is left out of the approval: it is red C2, never green.
    _apply(seeded_db, _plan(importable, hmac_key, {"record_id": "S-01"}), write=True)
    # Same bank as the handoff (BIDV), so a wrongly imported S-02 would be green here.
    assert _check(client, "9991003000002", "Synthetic Org A", bank="BIDV")["verdict"] == "red"


def test_org_without_approved_account_is_not_in_the_registry(
    client, seeded_db, importable, hmac_key
) -> None:
    # Only S-01 (org_a) is approved, so org_b (S-03, ACB 970416, supported) is never imported:
    # its claim does not resolve and its own fixture account gets amber org_not_in_registry.
    _apply(seeded_db, _plan(importable, hmac_key, {"record_id": "S-01"}), write=True)
    with Session(seeded_db) as session:
        assert session.get(Org, "org_b") is None
        assert session.get(Org, "org_c") is None
    result = _check(client, "0999100300003", "Synthetic Org B", bank="ACB")
    assert result["verdict"] == "amber"
    assert "org_not_in_registry" in result["reason_codes"]


def test_unsupported_bank_is_422_before_any_verdict(
    client, seeded_db, importable, hmac_key
) -> None:
    # S-04 uses KEB Hana HCM (970466): in the snapshot but decode_supported=false (D-104(C)), so
    # no verdict and the closed-world C2 can never apply to such an account.
    with pytest.raises(UnknownBankError):  # guard: the chosen bank must stay unsupported
        resolve_bank("KEBHANAHCM")
    assert any(
        b.bank_bin == "970466" and not b.decode_supported
        for b in load_bank_table().all_institutions
    )
    _apply(seeded_db, _plan(importable, hmac_key, {"record_id": "S-01"}), write=True)
    body = {
        "recipient": {"bank": "KEBHANAHCM", "account_no": "9991003000004"},
        "amount_band": "1m_10m",
        "claim_context": {"claimed_org_raw": "Org C", "source": "user_declared"},
        "mode": "demo",
    }
    response = client.post("/v1/transfer-risk", json=body)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "unknown_bank"
    assert "verdict" not in response.json()


# --- scripts/dataset_import.py (no database needed) ------------------------------------------


def _import_script():
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "scripts" / "dataset_import.py"
    spec = importlib.util.spec_from_file_location("dataset_import", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_approval(tmp_path: Path, *records: dict) -> Path:
    import json

    path = tmp_path / "approval.json"
    path.write_text(
        json.dumps(
            {
                "dataset_version": "synthetic-test",
                "approved_by": "TV3",
                "approved_at": APPROVED_AT,
                "records": list(records),
            }
        ),
        encoding="utf-8",
    )
    return path


def test_import_script_refuses_unacceptable_approval(
    tmp_path, importable_handoff_content, handoff_writer, capsys, monkeypatch
) -> None:
    root = handoff_writer(tmp_path / "h", importable_handoff_content)
    monkeypatch.setenv("FW_HMAC_KEY", "k" * 40)
    approval = _write_approval(tmp_path, {"record_id": "S-04"})
    code = _import_script().main(["--staging", str(root), "--approval", str(approval), "--apply"])
    out = capsys.readouterr().out
    assert code == 1 and out.startswith("REFUSED approval is not acceptable")


def test_import_script_without_database_writes_nothing_and_leaks_nothing(
    tmp_path, importable_handoff_content, handoff_writer, capsys, monkeypatch
) -> None:
    root = handoff_writer(tmp_path / "h", importable_handoff_content)
    monkeypatch.setenv("FW_HMAC_KEY", "k" * 40)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    approval = _write_approval(tmp_path, *ALL_ELIGIBLE)
    code = _import_script().main(["--staging", str(root), "--approval", str(approval)])
    out = capsys.readouterr().out
    assert code == 1
    assert "plan 2 org(s), 3 account(s)" in out
    assert "ERROR DATABASE_URL is missing or invalid" in out
    for record in importable_handoff_content["recipient_accounts.json"]:
        assert record["account_number"] not in out
    assert "rk_" not in out and "example.invalid" not in out


def test_import_script_needs_the_hmac_key(
    tmp_path, importable_handoff_content, handoff_writer, capsys, monkeypatch
) -> None:
    root = handoff_writer(tmp_path / "h", importable_handoff_content)
    monkeypatch.delenv("FW_HMAC_KEY", raising=False)
    approval = _write_approval(tmp_path, {"record_id": "S-01"})
    code = _import_script().main(["--staging", str(root), "--approval", str(approval)])
    assert code == 1 and "ERROR FW_HMAC_KEY" in capsys.readouterr().out


def test_group_fund_account_is_a_conflict(seeded_db, importable, hmac_key) -> None:
    from fraudweave.storage.models import Group, GroupFundAccount

    plan = _plan(importable, hmac_key, {"record_id": "S-01"})
    with Session(seeded_db) as session, session.begin():
        guild_hash = session.scalars(select(Group.guild_hash)).first()
        session.add(
            GroupFundAccount(
                guild_hash=guild_hash,
                recipient_key=plan.accounts[0].recipient_key,
                account_masked=plan.accounts[0].account_masked,
            )
        )
    before = _counts(seeded_db)
    with pytest.raises(ImportConflictError, match="declared group fund account"):
        _apply(seeded_db, plan, write=True)
    assert _counts(seeded_db) == before


def test_org_id_of_a_synthetic_org_is_a_conflict(
    seeded_db, tmp_path, importable_handoff_content, handoff_writer, hmac_key
) -> None:
    content = importable_handoff_content
    content["organizations.json"][0]["org_id"] = "evn_demo"  # aliases "Org A" do not touch the seed
    for record in content["recipient_accounts.json"]:
        if record["org_id"] == "org_a":
            record["org_id"] = "evn_demo"
    content["organizations.json"][2]["parent_org_id"] = "evn_demo"
    handoff = load_handoff(handoff_writer(tmp_path / "x", content))
    report = validate_handoff(handoff, hmac_key)  # without the seed list: the DB must catch it
    plan = build_import_plan(handoff, report, _approval({"record_id": "S-01"}), hmac_key)
    before = _counts(seeded_db)
    with pytest.raises(ImportConflictError, match="evn_demo: a different org with this id"):
        _apply(seeded_db, plan, write=True)
    assert _counts(seeded_db) == before


def test_new_account_for_an_unchanged_org(seeded_db, importable, hmac_key) -> None:
    _apply(seeded_db, _plan(importable, hmac_key, {"record_id": "S-01"}), write=True)
    second = _apply(
        seeded_db,
        _plan(importable, hmac_key, {"record_id": "S-01"}, {"record_id": "S-02"}),
        write=True,
    )
    assert (second.orgs_created, second.orgs_unchanged) == (0, 1)
    assert (second.accounts_created, second.accounts_unchanged) == (1, 1)
