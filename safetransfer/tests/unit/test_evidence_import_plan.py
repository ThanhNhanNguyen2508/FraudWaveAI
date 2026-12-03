"""T-43: public-warning evidence importer, plan stage and CLI (synthetic data, no database).

Database behaviour (apply, conflicts, verdicts, provenance columns) is in
tests/golden/test_evidence_import.py. Accounts use the 999100 range; the importer refuses 999000.
"""

import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conftest import warning_approval, warning_record, write_warning_staging
from fraudweave.common.hashing import HMAC_KEY_ENV
from fraudweave.dataset.handoff import DatasetError
from fraudweave.dataset.importer import ImportRefusedError
from fraudweave.dataset.public_warnings import (
    SCAM_TYPE_MAP,
    build_warning_plan,
    load_warning_approval,
    load_warning_dataset,
)
from fraudweave.evidence.lifecycle import HISTORY_WINDOW, VERIFIED_TTL

NOW = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
MIDNIGHT = datetime(2026, 12, 10, tzinfo=UTC)  # lets expires_at land exactly on a boundary
A1, A2, A3 = "9991000000001", "9991000000002", "9991000000003"
SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "evidence_import.py"


def _load(tmp_path: Path, records: list[dict[str, object]]):
    return load_warning_dataset(write_warning_staging(tmp_path / "s", records))


def _plan(tmp_path, records, hmac_key, *ids, now=NOW):
    dataset = _load(tmp_path, records)
    return build_warning_plan(
        dataset, load_warning_approval(dataset, warning_approval(*ids)), hmac_key, now
    )


class TestLoader:
    def test_a_valid_staging_directory_loads(self, tmp_path) -> None:
        dataset = _load(tmp_path, [warning_record("W-1", A1)])
        assert [r.record_id for r in dataset.records] == ["W-1"]
        assert "9991000000001" not in repr(dataset) and "9991000000001" not in repr(
            dataset.records[0]
        )

    def test_a_changed_file_is_refused(self, tmp_path) -> None:
        root = write_warning_staging(tmp_path / "s", [warning_record("W-1", A1)])
        (root / "README.md").write_bytes(b"tampered\n")
        with pytest.raises(DatasetError, match="SHA-256 mismatch"):
            load_warning_dataset(root)

    def test_an_unlisted_file_is_refused_without_naming_it(self, tmp_path) -> None:
        root = write_warning_staging(tmp_path / "s", [warning_record("W-1", A1)])
        (root / f"{A1}.txt").write_bytes(b"x")
        with pytest.raises(DatasetError, match="1 file") as info:
            load_warning_dataset(root)
        assert A1 not in str(info.value)

    def test_an_unknown_field_and_a_bad_value_never_echo_the_input(self, tmp_path) -> None:
        bad = warning_record("W-1", A1, surprise=A1)
        with pytest.raises(DatasetError, match="schema") as info:
            _load(tmp_path, [bad])
        assert A1 not in str(info.value)

    @pytest.mark.parametrize(
        "override",
        [
            {"group": "G1"},
            {"published_on": "01/11/2026"},
            {"published_on": 20261101},
            {"import_target": "everything"},
            {"approval_status": "approved"},
            {"bank_resolved": "yes"},
            {"source_urls": "https://example.invalid/x"},
        ],
    )
    def test_the_schema_is_strict(self, tmp_path, override) -> None:
        with pytest.raises(DatasetError, match="schema"):
            _load(tmp_path, [warning_record("W-1", A1, **override)])

    def test_the_manifest_must_match_the_records(self, tmp_path) -> None:
        root = write_warning_staging(tmp_path / "s", [warning_record("W-1", A1)])
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        manifest["record_count"] = 2
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        with pytest.raises(DatasetError, match="record_count"):
            load_warning_dataset(root)

    def test_a_dataset_version_longer_than_the_column_is_refused(self, tmp_path) -> None:
        root = write_warning_staging(tmp_path / "s", [warning_record("W-1", A1)], version="v" * 65)
        with pytest.raises(DatasetError, match="dataset_version"):
            load_warning_dataset(root)
        assert load_warning_dataset(
            write_warning_staging(tmp_path / "ok", [warning_record("W-1", A1)], version="v" * 64)
        )

    def test_a_duplicate_record_id_is_refused(self, tmp_path) -> None:
        with pytest.raises(DatasetError, match="twice"):
            _load(tmp_path, [warning_record("W-1", A1), warning_record("W-1", A2)])

    def test_an_approval_for_another_version_is_refused(self, tmp_path) -> None:
        dataset = _load(tmp_path, [warning_record("W-1", A1)])
        with pytest.raises(DatasetError, match="different dataset version"):
            load_warning_approval(dataset, warning_approval("W-1", version="other"))


class TestRefusals:
    def test_nothing_approved(self, tmp_path, hmac_key) -> None:
        with pytest.raises(ImportRefusedError, match="nothing is approved"):
            _plan(tmp_path, [warning_record("W-1", A1)], hmac_key)

    def test_an_unknown_record_id_refuses_the_batch(self, tmp_path, hmac_key) -> None:
        with pytest.raises(ImportRefusedError, match="not in the dataset"):
            _plan(tmp_path, [warning_record("W-1", A1)], hmac_key, "W-1", "W-404")

    def test_a_staging_only_record_refuses_the_whole_batch(self, tmp_path, hmac_key) -> None:
        records = [
            warning_record("W-1", A1),
            warning_record("W-9", A2, group="F09", import_target="staging_only"),
        ]
        with pytest.raises(ImportRefusedError, match="W-9") as info:
            _plan(tmp_path, records, hmac_key, "W-1", "W-9")
        assert A2 not in str(info.value)

    def test_an_f09_record_is_refused_even_when_marked_for_evidence(
        self, tmp_path, hmac_key
    ) -> None:
        records = [warning_record("W-1", A1), warning_record("W-9", A2, group="F09")]
        with pytest.raises(ImportRefusedError, match="W-9") as info:
            _plan(tmp_path, records, hmac_key, "W-1", "W-9")
        assert A2 not in str(info.value)

    @pytest.mark.parametrize("override", [{"bank_resolved": False}, {"account_valid": False}])
    def test_a_record_the_dataset_could_not_resolve_refuses_the_batch(
        self, tmp_path, hmac_key, override
    ) -> None:
        records = [warning_record("W-1", A1), warning_record("W-2", A2, **override)]
        with pytest.raises(ImportRefusedError, match="W-2") as info:
            _plan(tmp_path, records, hmac_key, "W-1", "W-2")
        assert A2 not in str(info.value)

    def test_an_unresolved_record_that_is_not_approved_does_not_matter(
        self, tmp_path, hmac_key
    ) -> None:
        records = [warning_record("W-1", A1), warning_record("W-2", A2, account_valid=False)]
        assert len(_plan(tmp_path, records, hmac_key, "W-1").rows) == 1

    def test_the_synthetic_seed_range_is_refused(self, tmp_path, hmac_key) -> None:
        with pytest.raises(ImportRefusedError, match="synthetic seed range"):
            _plan(tmp_path, [warning_record("W-1", "9990000000001")], hmac_key, "W-1")

    @pytest.mark.parametrize(
        "url",
        [
            "http://example.invalid/x",
            "https://example.invalid/x?token=1",
            "https://example.invalid/x#frag",
            "https://user:pw@example.invalid/x",
            "ftp://example.invalid/x",
        ],
    )
    def test_an_unacceptable_source_url_is_refused_without_echo(
        self, tmp_path, hmac_key, url
    ) -> None:
        with pytest.raises(ImportRefusedError, match="https link") as info:
            _plan(tmp_path, [warning_record("W-1", A1, source_urls=[url])], hmac_key, "W-1")
        assert url not in str(info.value)

    def test_a_missing_url_is_refused(self, tmp_path, hmac_key) -> None:
        with pytest.raises(ImportRefusedError, match="https link"):
            _plan(tmp_path, [warning_record("W-1", A1, source_urls=[])], hmac_key, "W-1")

    def test_a_publication_date_in_the_future_is_refused(self, tmp_path, hmac_key) -> None:
        records = [warning_record("W-1", A1, published_on="2026-12-11")]
        with pytest.raises(ImportRefusedError, match="future"):
            _plan(tmp_path, records, hmac_key, "W-1")

    def test_today_is_not_the_future(self, tmp_path, hmac_key) -> None:
        records = [warning_record("W-1", A1, published_on="2026-12-10")]
        assert len(_plan(tmp_path, records, hmac_key, "W-1").rows) == 1

    def test_an_unknown_scam_category_is_refused(self, tmp_path, hmac_key) -> None:
        records = [warning_record("W-1", A1, scam_category_candidate="brand_new_scam")]
        with pytest.raises(ImportRefusedError, match="no mapping"):
            _plan(tmp_path, records, hmac_key, "W-1")

    @pytest.mark.parametrize(
        "override",
        [{"bank_bin": "000000"}, {"account_number": "12"}, {"account_number": "ab123456"}],
    )
    def test_an_unusable_bank_or_account_is_refused_without_echo(
        self, tmp_path, hmac_key, override
    ) -> None:
        with pytest.raises(ImportRefusedError, match="not usable") as info:
            _plan(tmp_path, [warning_record("W-1", A1, **override)], hmac_key, "W-1")
        assert "ab123456" not in str(info.value)


class TestMapping:
    def test_the_six_categories_map_as_decided(self) -> None:
        assert dict(SCAM_TYPE_MAP) == {
            "charity_impersonation": "fake_fundraising",
            "investment_fraud": "investment",
            "purchase_deposit_fraud": "other",
            "online_shopping_fraud": "other",
            "service_payment_fraud": "other",
            "online_prize_fraud": "other",
        }

    @pytest.mark.parametrize(("category", "scam_type"), sorted(SCAM_TYPE_MAP.items()))
    def test_each_category_reaches_the_plan(self, tmp_path, hmac_key, category, scam_type) -> None:
        records = [warning_record("W-1", A1, scam_category_candidate=category)]
        assert _plan(tmp_path, records, hmac_key, "W-1").rows[0].scam_type == scam_type


class TestPlan:
    def test_only_approved_records_are_planned_and_the_rest_are_counted(
        self, tmp_path, hmac_key
    ) -> None:
        records = [warning_record("W-1", A1), warning_record("W-2", A2), warning_record("W-3", A3)]
        plan = _plan(tmp_path, records, hmac_key, "W-1", "W-3")
        assert [r.dataset_record_id for r in plan.rows] == ["W-1", "W-3"]
        assert plan.unapproved == 1 and plan.merged == 0

    def test_a_row_carries_the_decided_values(self, tmp_path, hmac_key) -> None:
        plan = _plan(tmp_path, [warning_record("W-1", A1)], hmac_key, "W-1")
        row = plan.rows[0]
        day = datetime(2026, 11, 1, tzinfo=UTC)
        assert (row.first_seen, row.last_seen) == (day, day)
        assert row.expires_at == day + VERIFIED_TTL
        assert (
            row.dataset_id == "warnings-synthetic-test" and row.authority == "Synthetic Authority"
        )
        assert row.recipient_key.startswith("rk_") and row.account_masked.endswith("0001")
        assert A1 not in repr(row) and "example.invalid" not in repr(row)

    def test_records_of_the_same_account_and_type_merge_deterministically(
        self, tmp_path, hmac_key
    ) -> None:
        records = [
            warning_record("W-3", A1, published_on="2026-11-20", authority="Late"),
            warning_record("W-1", A1, published_on="2026-11-01", authority="Early"),
            warning_record("W-2", A1, published_on="2026-11-20", authority="Tie"),
        ]
        plan = _plan(tmp_path, records, hmac_key, "W-1", "W-2", "W-3")
        (row,) = plan.rows
        assert row.first_seen == datetime(2026, 11, 1, tzinfo=UTC)
        assert row.last_seen == datetime(2026, 11, 20, tzinfo=UTC)
        assert row.expires_at == datetime(2026, 11, 20, tzinfo=UTC) + VERIFIED_TTL
        assert row.dataset_record_id == "W-2" and row.authority == "Tie"  # smallest id on a tie
        assert row.merged_record_ids == ("W-1", "W-2", "W-3") and plan.merged == 2

    def test_the_plan_does_not_depend_on_the_order_of_the_records(self, tmp_path, hmac_key) -> None:
        records = [warning_record(f"W-{i}", A1, published_on=f"2026-11-{i:02d}") for i in (5, 3, 9)]
        forward = _plan(tmp_path / "a", records, hmac_key, "W-5", "W-3", "W-9")
        backward = _plan(tmp_path / "b", records[::-1], hmac_key, "W-9", "W-3", "W-5")
        assert forward.rows == backward.rows

    def test_a_different_scam_type_or_account_is_a_different_row(self, tmp_path, hmac_key) -> None:
        records = [
            warning_record("W-1", A1),
            warning_record("W-2", A1, scam_category_candidate="charity_impersonation"),
            warning_record("W-3", A2),
        ]
        plan = _plan(tmp_path, records, hmac_key, "W-1", "W-2", "W-3")
        assert len(plan.rows) == 3 and plan.merged == 0

    def test_two_categories_that_map_to_other_merge(self, tmp_path, hmac_key) -> None:
        records = [
            warning_record("W-1", A1, scam_category_candidate="online_shopping_fraud"),
            warning_record("W-2", A1, scam_category_candidate="online_prize_fraud"),
        ]
        plan = _plan(tmp_path, records, hmac_key, "W-1", "W-2")
        assert len(plan.rows) == 1 and plan.merged == 1


class TestBuckets:
    """`now` is exactly midnight UTC, the same instant as expires_at (published midnight + TTL),
    so both boundaries are hit exactly and a `>` / `>=` mix-up changes a count."""

    @staticmethod
    def _counts(tmp_path, hmac_key, expires_at: datetime) -> dict[str, int]:
        assert expires_at.hour == 0 and expires_at.minute == 0
        published = (expires_at - VERIFIED_TTL).date().isoformat()
        records = [warning_record("W-1", A1, published_on=published)]
        return _plan(tmp_path, records, hmac_key, "W-1", now=MIDNIGHT).bucket_counts()

    def test_expiring_after_now_is_active(self, tmp_path, hmac_key) -> None:
        counts = self._counts(tmp_path, hmac_key, MIDNIGHT + timedelta(days=1))
        assert counts == {"active": 1, "historical": 0, "beyond_window": 0}

    def test_expiring_exactly_now_is_historical(self, tmp_path, hmac_key) -> None:
        counts = self._counts(tmp_path, hmac_key, MIDNIGHT)
        assert counts == {"active": 0, "historical": 1, "beyond_window": 0}

    def test_the_window_boundary(self, tmp_path, hmac_key) -> None:
        inside = self._counts(
            tmp_path / "i", hmac_key, MIDNIGHT - HISTORY_WINDOW + timedelta(days=1)
        )
        edge = self._counts(tmp_path / "e", hmac_key, MIDNIGHT - HISTORY_WINDOW)
        assert inside == {"active": 0, "historical": 1, "beyond_window": 0}
        assert edge == {"active": 0, "historical": 0, "beyond_window": 1}


def _script():
    spec = importlib.util.spec_from_file_location("evidence_import", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(capsys, *args: str) -> tuple[int, str]:
    code = _script().main(list(args))
    return code, capsys.readouterr().out


class TestScript:
    @pytest.fixture
    def staged(self, tmp_path):
        root = write_warning_staging(
            tmp_path / "s",
            [warning_record("W-1", A1), warning_record("W-9", A2, import_target="staging_only")],
        )
        approval = tmp_path / "approval.json"
        approval.write_text(json.dumps(warning_approval("W-1")), encoding="utf-8")
        return root, approval

    def test_missing_configuration_exits_2_and_names_the_variables(
        self, staged, capsys, monkeypatch
    ) -> None:
        monkeypatch.delenv("DATABASE_URL", raising=False)
        monkeypatch.delenv(HMAC_KEY_ENV, raising=False)
        code, out = _run(capsys, "--staging", str(staged[0]), "--approval", str(staged[1]))
        assert code == 2 and "DATABASE_URL" in out and HMAC_KEY_ENV in out

    def test_a_merged_row_is_listed_by_record_ids_only(
        self, tmp_path, capsys, monkeypatch, hmac_key
    ) -> None:
        monkeypatch.setenv("DATABASE_URL", "postgresql://user:pw@127.0.0.1:1/none")
        monkeypatch.setenv(HMAC_KEY_ENV, hmac_key.decode())
        root = write_warning_staging(
            tmp_path / "m",
            [
                warning_record("W-1", A1, published_on="2026-10-01"),
                warning_record("W-2", A1, published_on="2026-11-01"),
                warning_record("W-3", A2),
            ],
        )
        approval = tmp_path / "m.json"
        approval.write_text(json.dumps(warning_approval("W-1", "W-2", "W-3")), encoding="utf-8")
        _, out = _run(capsys, "--staging", str(root), "--approval", str(approval))
        assert "merged: W-2 <- W-1\n" in out and "W-3 <-" not in out
        for secret in (A1, A2, "example.invalid", str(tmp_path)):
            assert secret not in out

    def test_a_refused_batch_exits_1_and_prints_no_account_or_url(
        self, staged, tmp_path, capsys, monkeypatch, hmac_key
    ) -> None:
        monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@localhost:1/none")
        monkeypatch.setenv(HMAC_KEY_ENV, hmac_key.decode())
        approval = tmp_path / "bad.json"
        approval.write_text(json.dumps(warning_approval("W-1", "W-9")), encoding="utf-8")
        code, out = _run(capsys, "--staging", str(staged[0]), "--approval", str(approval))
        assert code == 1 and out.startswith("REFUSED") and "W-9" in out
        for secret in (A1, A2, "example.invalid", str(tmp_path)):
            assert secret not in out

    def test_tampered_staging_exits_1(self, staged, capsys, monkeypatch, hmac_key) -> None:
        monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@localhost:1/none")
        monkeypatch.setenv(HMAC_KEY_ENV, hmac_key.decode())
        (staged[0] / "README.md").write_bytes(b"tampered")
        code, out = _run(capsys, "--staging", str(staged[0]), "--approval", str(staged[1]))
        assert code == 1 and "SHA-256 mismatch" in out and str(staged[0]) not in out

    def test_an_unreachable_database_exits_1_naming_only_the_error_type(
        self, staged, capsys, monkeypatch, hmac_key
    ) -> None:
        monkeypatch.setenv("DATABASE_URL", "postgresql://user:secretpw@127.0.0.1:1/none")
        monkeypatch.setenv(HMAC_KEY_ENV, hmac_key.decode())
        code, out = _run(capsys, "--staging", str(staged[0]), "--approval", str(staged[1]))
        assert code == 1 and "database unavailable" in out
        for secret in (A1, "secretpw", "example.invalid", str(staged[0])):
            assert secret not in out
