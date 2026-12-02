"""Read access to the Evidence Store for SafeTransfer (T-16, contract v0.1 s5.1, s6, s7).

Counting rules, all enforced here so the service cannot forget them:
- retracted evidence and evidence past `expires_at` never count;
- `mode=live` ignores every synthetic row (`is_synthetic`, which includes `simulation`), so demo
  data can never back a live verdict (T-22a, D-062); `mode=demo` counts them;
- `simulation` evidence counts as verified (demo only);
- `demo_data_used` is set when a counted row is synthetic or simulation, not merely because the
  mode is demo: a demo check that only used real rows reports False;
- the counts are rows (one per indicator and scam type), as in the contract's E_verified;
- `historical_verified` (T-41, SPEC s4b.2) counts verified rows whose verified period ended less
  than `HISTORY_WINDOW` ago, in the same scope as the active counts. Retracted, unverified and
  simulation rows are never history, and a row that is active verified now is not history. Such
  rows are not listed in `records` or the summary: those stay the active evidence only.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import get_args

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from fraudweave.common.contracts import (
    EvidenceRecord,
    EvidenceSummary,
    Indicator,
    Mode,
    ScamType,
)
from fraudweave.evidence.lifecycle import HISTORY_WINDOW
from fraudweave.storage.models import Evidence

TOP_RECORDS = 3  # contract s5.1: "top 3, display fields only"
_SCAM_TYPES = frozenset(get_args(ScamType))


@dataclass(frozen=True, slots=True)
class EvidenceLookup:
    verified: int  # E_verified (includes simulation rows in demo mode)
    unverified: int  # E_unverified
    distinct_reporters: int  # sum over counted rows: an upper bound, display only [GIẢ ĐỊNH]
    scam_types: tuple[ScamType, ...]
    last_seen: datetime | None
    records: tuple[EvidenceRecord, ...]  # at most TOP_RECORDS, verified first, newest first
    demo_data_used: bool  # a synthetic or simulation row was counted
    historical_verified: int = 0  # verified rows that expired less than 730 days ago (rule 3b)

    def summary(self) -> EvidenceSummary:
        return EvidenceSummary(
            verified=self.verified,
            unverified=self.unverified,
            distinct_reporters=self.distinct_reporters,
            scam_types=list(self.scam_types),
            last_seen=self.last_seen,
        )


def _counts_as_verified(row: Evidence) -> bool:
    return row.status in ("verified", "simulation")


def _record(row: Evidence) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=row.evidence_id,
        indicator=Indicator(
            type=row.indicator_type,  # type: ignore[arg-type]  # CHECK-constrained column
            key=row.indicator_key,
            display=row.indicator_display,
        ),
        scam_type=row.scam_type,  # type: ignore[arg-type]  # CHECK-constrained column
        source=row.source,  # type: ignore[arg-type]  # CHECK-constrained column
        status=row.status,  # type: ignore[arg-type]  # CHECK-constrained column
        source_url=row.source_url,
        distinct_reporters=row.distinct_reporters,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        expires_at=row.expires_at,
    )


def _usable_statuses(mode: Mode) -> Sequence[str]:
    statuses = ["verified", "unverified"]
    if mode == "demo":
        statuses.append("simulation")
    return statuses


def _is_demo_row(row: Evidence) -> bool:
    return row.is_synthetic or row.status == "simulation"


def _count_historical_verified(
    session: Session, recipient_key: str, *, mode: Mode, moment: datetime
) -> tuple[int, bool]:
    """(count, any synthetic) of rows whose verified period ended in `(now - window, now]`.

    The period ended at `expires_at` for a row that is still `verified`, or at
    `verified_history_until` for a row a weaker report restarted. Both bounds are half open: a row
    is history from the instant it ends, and stops being history exactly one window later.
    """
    earliest = moment - HISTORY_WINDOW
    expired_verified = and_(
        Evidence.status == "verified",
        Evidence.expires_at <= moment,
        Evidence.expires_at > earliest,
    )
    restarted = and_(
        Evidence.verified_history_until.is_not(None),
        Evidence.verified_history_until <= moment,
        Evidence.verified_history_until > earliest,
    )
    query = select(func.count(), func.count().filter(Evidence.is_synthetic)).where(
        Evidence.indicator_type == "account",
        Evidence.indicator_key == recipient_key,
        Evidence.status.not_in(("retracted", "simulation")),
        or_(expired_verified, restarted),
    )
    # A row that is verified and unexpired is active, never history (it may carry a stale
    # verified_history_until after a later verified report revived it).
    query = query.where(
        ~and_(Evidence.status == "verified", Evidence.expires_at > moment),
    )
    if mode != "demo":
        query = query.where(Evidence.is_synthetic.is_(False))
    total, synthetic = session.execute(query).one()
    return total, synthetic > 0


def lookup_account_evidence(
    session: Session,
    recipient_key: str,
    *,
    mode: Mode,
    now: datetime | None = None,
) -> EvidenceLookup:
    """Count and list the usable evidence on one account `recipient_key`."""
    moment = now or datetime.now(UTC)
    query = select(Evidence).where(
        Evidence.indicator_type == "account",
        Evidence.indicator_key == recipient_key,
        Evidence.status.in_(_usable_statuses(mode)),
        Evidence.expires_at > moment,
    )
    if mode != "demo":
        query = query.where(Evidence.is_synthetic.is_(False))
    rows = list(session.scalars(query))
    # Verified first, then newest, then id (a stable order when last_seen ties).
    rows.sort(
        key=lambda r: (not _counts_as_verified(r), -r.last_seen.timestamp(), str(r.evidence_id))
    )
    historical, historical_synthetic = _count_historical_verified(
        session, recipient_key, mode=mode, moment=moment
    )
    return EvidenceLookup(
        verified=sum(_counts_as_verified(r) for r in rows),
        unverified=sum(not _counts_as_verified(r) for r in rows),
        distinct_reporters=sum(r.distinct_reporters for r in rows),
        scam_types=tuple(sorted({r.scam_type for r in rows} & _SCAM_TYPES)),  # type: ignore[arg-type]
        last_seen=max((r.last_seen for r in rows), default=None),
        records=tuple(_record(r) for r in rows[:TOP_RECORDS]),
        # a synthetic historical row that drives rule 3b is demo data too
        demo_data_used=any(_is_demo_row(r) for r in rows) or historical_synthetic,
        historical_verified=historical,
    )
