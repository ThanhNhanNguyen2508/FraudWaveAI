"""T-43: public-warning importer on real Postgres (apply, conflicts, provenance, verdicts).

Skipped without FW_TEST_DATABASE_URL. Accounts are on the non-synthetic test range `999100`.
`now` is fixed at 2026-12-10 so the active / historical / beyond-window cases do not drift.
The last class pins what `evidence/ingestion.py` does to an imported row (audit T1-T6, D-123
R1-R3): an authority warning is never replaced by an API report, a moderator can start a new
moderator period after it expired, and rows that are not authority warnings behave as before.
"""

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from conftest import warning_approval, warning_record, write_warning_staging
from fraudweave.api.errors import ApiError
from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import (
    EvidenceCreateRequest,
    IndicatorInput,
    RecipientInput,
    TransferRiskRequest,
)
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import mask_account
from fraudweave.dataset.importer import ImportConflictError
from fraudweave.dataset.public_warnings import (
    WarningPlan,
    apply_warning_plan,
    build_warning_plan,
    load_warning_approval,
    load_warning_dataset,
)
from fraudweave.evidence.ingestion import EvidenceIngestionService
from fraudweave.evidence.lifecycle import UNVERIFIED_TTL, VERIFIED_TTL
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence, Org, OrgOfficialAccount

NOW = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
ACTIVE, HISTORICAL, BEYOND, OFFICIAL = (f"99910000001{n:02d}" for n in (1, 2, 3, 4))
PUBLISHED = {  # expires_at = published + 180 days
    "W-ACTIVE": "2026-11-01",  # expires 2027-04-30
    "W-HIST": "2026-04-01",  # expired 2026-09-28, inside the 730-day window
    "W-BEYOND": "2023-01-01",  # expired 2023-06-30, past the window
    "W-OFFICIAL": "2026-11-01",
}


def _records() -> list[dict[str, object]]:
    accounts = {
        "W-ACTIVE": ACTIVE,
        "W-HIST": HISTORICAL,
        "W-BEYOND": BEYOND,
        "W-OFFICIAL": OFFICIAL,
    }
    return [warning_record(rid, accounts[rid], published_on=PUBLISHED[rid]) for rid in accounts] + [
        warning_record("W-F09", "9991000000199", group="F09", import_target="staging_only")
    ]


def _plan(tmp_path: Path, hmac_key: bytes, *ids: str) -> WarningPlan:
    dataset = load_warning_dataset(write_warning_staging(tmp_path / "s", _records()))
    approval = load_warning_approval(dataset, warning_approval(*ids))
    return build_warning_plan(dataset, approval, hmac_key, NOW)


ALL = ("W-ACTIVE", "W-HIST", "W-BEYOND", "W-OFFICIAL")


def _apply(engine: Engine, plan: WarningPlan, *, write: bool = True):
    with Session(engine) as session, session.begin():
        return apply_warning_plan(session, plan, write=write)


def _count(engine: Engine) -> int:
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(Evidence))


def _key(account: str, hmac_key: bytes) -> str:
    return recipient_key(resolve_bank("VCB").bank_bin, account, hmac_key)


def _service(engine: Engine, hmac_key: bytes) -> TransferRiskService:
    return TransferRiskService(
        make_session_factory(engine),
        hmac_key,
        NameInquiryMock({}),
        InMemoryScreeningCache(),
        clock=lambda: NOW,
    )


def _assess(engine: Engine, hmac_key: bytes, account: str):
    request = TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no=account),
        amount_band="1m_10m",
        mode="live",
    )
    return _service(engine, hmac_key).assess(request, "req-t43")


def _register_official(engine: Engine, hmac_key: bytes, account: str) -> None:
    with Session(engine) as session, session.begin():
        session.add(
            Org(
                org_id="reg-t43",
                name="Registry T43",
                aliases=[],
                domains=[],
                hotlines=[],
                never_asks=[],
                source_url="https://registry-t43.example.org/",
                verified_at=date(2026, 12, 1),
                is_synthetic=False,
            )
        )
        session.flush()
        session.add(
            OrgOfficialAccount(
                org_id="reg-t43",
                recipient_key=_key(account, hmac_key),
                account_masked=mask_account(account),
            )
        )


def _existing_row(plan: WarningPlan, **overrides: object) -> Evidence:
    row = plan.rows[0]
    values: dict[str, object] = {
        "indicator_type": "account",
        "indicator_key": row.recipient_key,
        "indicator_display": row.account_masked,
        "scam_type": row.scam_type,
        "source": "user_report",
        "status": "unverified",
        "source_url": None,
        "distinct_reporters": 1,
        "first_seen": NOW,
        "last_seen": NOW,
        "expires_at": NOW + timedelta(days=30),
        "is_synthetic": False,
    }
    values.update(overrides)
    return Evidence(**values)


class TestApply:
    def test_apply_then_rerun_is_idempotent(self, clean_db, hmac_key, tmp_path) -> None:
        plan = _plan(tmp_path, hmac_key, *ALL)

        first = _apply(clean_db, plan)
        second = _apply(clean_db, plan)

        assert (first.new, first.unchanged, first.conflict, first.written) == (4, 0, 0, True)
        assert (second.new, second.unchanged, second.conflict) == (0, 4, 0)
        assert _count(clean_db) == 4

    def test_counts_cover_unapproved_merged_and_the_three_lifetimes(
        self, clean_db, hmac_key, tmp_path
    ) -> None:
        result = _apply(clean_db, _plan(tmp_path, hmac_key, *ALL), write=False)

        assert (result.unapproved, result.merged) == (1, 0)  # W-F09 is not approved
        assert (result.active, result.historical, result.beyond_window) == (2, 1, 1)

    def test_a_dry_run_writes_nothing(self, clean_db, hmac_key, tmp_path) -> None:
        result = _apply(clean_db, _plan(tmp_path, hmac_key, *ALL), write=False)

        assert (result.new, result.written) == (4, False)
        assert _count(clean_db) == 0

    def test_provenance_columns_and_fixed_values_are_stored(
        self, clean_db, hmac_key, tmp_path
    ) -> None:
        _apply(clean_db, _plan(tmp_path, hmac_key, "W-ACTIVE"))

        with Session(clean_db) as session:
            row = session.scalars(select(Evidence)).one()
        assert (row.dataset_id, row.dataset_record_id) == ("warnings-synthetic-test", "W-ACTIVE")
        assert (row.authority, row.published_on) == ("Synthetic Authority", date(2026, 11, 1))
        assert (row.source, row.status, row.distinct_reporters) == ("public_warning", "verified", 0)
        assert row.is_synthetic is False and row.scam_type == "investment"
        assert row.indicator_key == _key(ACTIVE, hmac_key)
        assert row.first_seen == datetime(2026, 11, 1, tzinfo=UTC)
        assert row.expires_at == datetime(2026, 11, 1, tzinfo=UTC) + VERIFIED_TTL
        assert row.source_url == "https://example.invalid/notice/W-ACTIVE"
        assert row.dataset_source_url == "https://example.invalid/notice/W-ACTIVE"

    def test_an_existing_api_row_is_a_conflict_and_nothing_is_written(
        self, clean_db, hmac_key, tmp_path
    ) -> None:
        plan = _plan(tmp_path, hmac_key, *ALL)
        with Session(clean_db) as session, session.begin():
            session.add(_existing_row(plan))
        assert _count(clean_db) == 1

        with pytest.raises(ImportConflictError, match=plan.rows[0].dataset_record_id):
            _apply(clean_db, plan)

        assert _count(clean_db) == 1  # the three other rows were not written

    def test_a_retracted_row_is_a_conflict(self, clean_db, hmac_key, tmp_path) -> None:
        plan = _plan(tmp_path, hmac_key, *ALL)
        _apply(clean_db, plan)
        with Session(clean_db) as session, session.begin():
            row = session.scalars(
                select(Evidence).where(Evidence.dataset_record_id == "W-HIST")
            ).one()
            row.status = "retracted"

        with pytest.raises(ImportConflictError, match="W-HIST"):
            _apply(clean_db, plan)

        with Session(clean_db) as session:
            statuses = sorted(session.scalars(select(Evidence.status)))
        assert statuses == ["retracted", "verified", "verified", "verified"]  # nothing revived

    def test_a_rerun_after_a_report_on_the_imported_row_is_unchanged(
        self, clean_db, hmac_key, tmp_path
    ) -> None:
        plan = _plan(tmp_path, hmac_key, *ALL)
        _apply(clean_db, plan)
        service = EvidenceIngestionService(
            make_session_factory(clean_db), hmac_key, {}, clock=lambda: NOW
        )
        request = EvidenceCreateRequest(
            indicator_input=IndicatorInput(recipient=RecipientInput(bank="VCB", account_no=ACTIVE)),
            scam_type="investment",
            source="user_report",
            reporter_hash="r_" + "a" * 20,
        )
        service.ingest(request, "req-t43", "bot")  # R1: only last_seen moves, forward

        rerun = _apply(clean_db, plan)

        assert (rerun.new, rerun.unchanged, rerun.conflict) == (0, 4, 0)

    def test_a_row_from_another_record_or_date_is_a_conflict(
        self, clean_db, hmac_key, tmp_path
    ) -> None:
        plan = _plan(tmp_path, hmac_key, "W-ACTIVE")
        _apply(clean_db, plan)
        with Session(clean_db) as session, session.begin():
            session.scalars(select(Evidence)).one().dataset_record_id = "W-OTHER"

        with pytest.raises(ImportConflictError):
            _apply(clean_db, plan)


class TestVerdicts:
    @pytest.fixture
    def imported(self, clean_db, hmac_key, tmp_path) -> Engine:
        _apply(clean_db, _plan(tmp_path, hmac_key, *ALL))
        return clean_db

    def test_an_active_warning_is_red_c5_and_shows_the_public_warning(
        self, imported, hmac_key
    ) -> None:
        result = _assess(imported, hmac_key, ACTIVE)

        assert result.verdict == "red"
        assert [c.code for c in result.contradictions] == ["C5"]
        assert [e.source for e in result.evidence] == ["public_warning"]

    def test_an_expired_warning_inside_the_window_is_amber_history(
        self, imported, hmac_key
    ) -> None:
        result = _assess(imported, hmac_key, HISTORICAL)

        assert result.verdict == "amber"
        assert "historical_fraud_report" in result.reason_codes

    def test_a_warning_past_the_window_has_no_effect(self, imported, hmac_key) -> None:
        result = _assess(imported, hmac_key, BEYOND)

        assert result.verdict == "grey"
        assert "historical_fraud_report" not in result.reason_codes
        assert result.contradictions == []

    def test_an_official_account_with_an_active_warning_is_red_not_4b(
        self, imported, hmac_key
    ) -> None:
        _register_official(imported, hmac_key, OFFICIAL)

        result = _assess(imported, hmac_key, OFFICIAL)

        assert result.verdict == "red"
        assert [c.code for c in result.contradictions] == ["C5"]
        assert "registry_official_account" not in result.reason_codes

    def test_an_official_account_with_a_beyond_window_warning_is_still_4b(
        self, clean_db, hmac_key, tmp_path
    ) -> None:
        _apply(clean_db, _plan(tmp_path, hmac_key, "W-BEYOND"))
        _register_official(clean_db, hmac_key, BEYOND)

        result = _assess(clean_db, hmac_key, BEYOND)

        assert (result.verdict, result.reason_codes) == ("green", ["registry_official_account"])


class TestIngestionOnImportedRows:
    """D-123 R1-R3 on rows made by the importer, checked through the verdict where it matters."""

    GRANTS = {"bot": frozenset({"simulation", "mod_confirmed"})}
    MOD_URL = "https://moderator.example.invalid/case/1"

    @pytest.fixture
    def imported(self, clean_db, hmac_key, tmp_path) -> Engine:
        _apply(clean_db, _plan(tmp_path, hmac_key, *ALL))
        return clean_db

    @staticmethod
    def _request(
        account: str, source: str, *, reporter: str | None = None, url: str | None = None
    ) -> EvidenceCreateRequest:
        return EvidenceCreateRequest(
            indicator_input=IndicatorInput(
                recipient=RecipientInput(bank="VCB", account_no=account)
            ),
            scam_type="investment",
            source=source,  # type: ignore[arg-type]
            reporter_hash=reporter,
            source_url=url,
        )

    def _ingest(self, engine: Engine, hmac_key: bytes, request: EvidenceCreateRequest):
        service = EvidenceIngestionService(
            make_session_factory(engine), hmac_key, self.GRANTS, clock=lambda: NOW
        )
        return service.ingest(request, "req-t43", "bot")

    @staticmethod
    def _row(engine: Engine, record_id: str) -> Evidence:
        with Session(engine) as session:
            return session.scalars(
                select(Evidence).where(Evidence.dataset_record_id == record_id)
            ).one()

    @staticmethod
    def _provenance(row: Evidence) -> tuple[object, ...]:
        return (
            row.dataset_id,
            row.dataset_record_id,
            row.dataset_source_url,
            row.authority,
            row.published_on,
        )

    def test_t1_a_user_report_does_not_change_an_active_warning(self, imported, hmac_key) -> None:
        before = self._row(imported, "W-ACTIVE")

        self._ingest(imported, hmac_key, self._request(ACTIVE, "user_report", reporter="r_one"))

        after = self._row(imported, "W-ACTIVE")
        for name in ("status", "source", "source_url", "first_seen", "expires_at"):
            assert getattr(after, name) == getattr(before, name), name
        assert self._provenance(after) == self._provenance(before)
        assert after.distinct_reporters == 1 and after.last_seen == NOW  # the two things that move
        assert _assess(imported, hmac_key, ACTIVE).verdict == "red"

    def test_t2_a_moderator_confirmation_does_not_extend_or_replace_an_active_warning(
        self, imported, hmac_key
    ) -> None:
        before = self._row(imported, "W-ACTIVE")

        self._ingest(
            imported,
            hmac_key,
            self._request(ACTIVE, "mod_confirmed", reporter="r_mod", url=self.MOD_URL),
        )

        after = self._row(imported, "W-ACTIVE")
        for name in ("status", "source", "source_url", "first_seen", "expires_at"):
            assert getattr(after, name) == getattr(before, name), name
        assert self._provenance(after) == self._provenance(before)
        assert after.distinct_reporters == 1

    def test_t3_a_user_report_does_not_revive_an_expired_warning_inside_the_window(
        self, imported, hmac_key
    ) -> None:
        before = self._row(imported, "W-HIST")

        self._ingest(imported, hmac_key, self._request(HISTORICAL, "user_report", reporter="r_u"))

        after = self._row(imported, "W-HIST")
        assert (after.status, after.source) == ("verified", "public_warning")
        assert (after.expires_at, after.first_seen) == (before.expires_at, before.first_seen)
        assert self._provenance(after) == self._provenance(before)
        result = _assess(imported, hmac_key, HISTORICAL)
        assert result.verdict == "amber" and "historical_fraud_report" in result.reason_codes

    @pytest.mark.parametrize(("record", "account"), [("W-HIST", HISTORICAL), ("W-BEYOND", BEYOND)])
    def test_t4_a_moderator_confirmation_after_expiry_starts_a_moderator_period(
        self, imported, hmac_key, record, account
    ) -> None:
        old = self._row(imported, record)

        self._ingest(
            imported,
            hmac_key,
            self._request(account, "mod_confirmed", reporter="r_mod", url=self.MOD_URL),
        )

        after = self._row(imported, record)
        assert (after.status, after.source) == ("verified", "mod_confirmed")  # never public_warning
        assert after.source_url == self.MOD_URL
        assert (after.first_seen, after.expires_at) == (NOW, NOW + VERIFIED_TTL)
        assert after.verified_history_until == old.expires_at
        assert self._provenance(after) == self._provenance(old)
        result = _assess(imported, hmac_key, account)
        assert result.verdict == "red" and [c.code for c in result.contradictions] == ["C5"]
        assert [e.source for e in result.evidence] == ["mod_confirmed"]

    def test_r2_prime_a_user_report_past_the_window_restarts_as_unverified(
        self, imported, hmac_key
    ) -> None:
        old = self._row(imported, "W-BEYOND")

        self._ingest(imported, hmac_key, self._request(BEYOND, "user_report", reporter="r_u"))

        after = self._row(imported, "W-BEYOND")
        assert (after.status, after.source) == ("unverified", "user_report")
        assert (after.first_seen, after.expires_at) == (NOW, NOW + UNVERIFIED_TTL)
        assert self._provenance(after) == self._provenance(old)
        result = _assess(imported, hmac_key, BEYOND)  # not inherited as verified: rule 5 only
        assert result.verdict == "amber" and "historical_fraud_report" not in result.reason_codes

    def test_t5_a_retracted_row_is_not_changed_by_a_report(self, imported, hmac_key) -> None:
        with Session(imported) as session, session.begin():
            session.scalars(
                select(Evidence).where(Evidence.dataset_record_id == "W-ACTIVE")
            ).one().status = "retracted"

        self._ingest(imported, hmac_key, self._request(ACTIVE, "user_report"))

        after = self._row(imported, "W-ACTIVE")
        assert after.status == "retracted" and after.source == "public_warning"

    def test_t6_simulation_evidence_cannot_merge_into_an_imported_real_row(
        self, imported, hmac_key
    ) -> None:
        with pytest.raises(ApiError) as info:
            self._ingest(imported, hmac_key, self._request(ACTIVE, "simulation"))

        assert info.value.status_code == 400
        assert self._row(imported, "W-ACTIVE").source == "public_warning"

    def test_an_ordinary_moderator_row_keeps_the_old_revive_rules(self, clean_db, hmac_key) -> None:
        """Not an authority warning: an expired verified row is restarted by a weaker report."""
        account = "9991000000300"
        earlier = NOW - timedelta(days=200)  # verified 180 days -> expired 20 days ago
        EvidenceIngestionService(
            make_session_factory(clean_db), hmac_key, self.GRANTS, clock=lambda: earlier
        ).ingest(
            self._request(account, "mod_confirmed", reporter="r_mod", url=self.MOD_URL),
            "req-1",
            "bot",
        )

        self._ingest(clean_db, hmac_key, self._request(account, "user_report", reporter="r_u"))

        with Session(clean_db) as session:
            row = session.scalars(select(Evidence)).one()
        assert (row.status, row.source) == ("unverified", "user_report")
        assert (row.first_seen, row.expires_at) == (NOW, NOW + UNVERIFIED_TTL)
        assert row.verified_history_until == earlier + VERIFIED_TTL
