"""Read access to the Evidence Store for SafeTransfer (T-16, contract v0.1 s5.1, s6, s7).

Counting rules, all enforced here so the service cannot forget them:
- retracted evidence and evidence past `expires_at` never count;
- `simulation` evidence counts as verified only in `mode=demo` and sets `demo_data_used`;
  in `mode=live` it is ignored (privacy rule: simulation data must not leak into live verdicts);
- the counts are rows (one per indicator and scam type), as in the contract's E_verified.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import get_args

from sqlalchemy import select
from sqlalchemy.orm import Session

from fraudweave.common.contracts import (
    EvidenceRecord,
    EvidenceSummary,
    Indicator,
    Mode,
    ScamType,
)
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
    demo_data_used: bool  # a simulation row was counted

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


def lookup_account_evidence(
    session: Session,
    recipient_key: str,
    *,
    mode: Mode,
    now: datetime | None = None,
) -> EvidenceLookup:
    """Count and list the usable evidence on one account `recipient_key`."""
    moment = now or datetime.now(UTC)
    rows = list(
        session.scalars(
            select(Evidence).where(
                Evidence.indicator_type == "account",
                Evidence.indicator_key == recipient_key,
                Evidence.status.in_(_usable_statuses(mode)),
                Evidence.expires_at > moment,
            )
        )
    )
    # Verified first, then newest, then id (a stable order when last_seen ties).
    rows.sort(
        key=lambda r: (not _counts_as_verified(r), -r.last_seen.timestamp(), str(r.evidence_id))
    )
    return EvidenceLookup(
        verified=sum(_counts_as_verified(r) for r in rows),
        unverified=sum(not _counts_as_verified(r) for r in rows),
        distinct_reporters=sum(r.distinct_reporters for r in rows),
        scam_types=tuple(sorted({r.scam_type for r in rows} & _SCAM_TYPES)),  # type: ignore[arg-type]
        last_seen=max((r.last_seen for r in rows), default=None),
        records=tuple(_record(r) for r in rows[:TOP_RECORDS]),
        demo_data_used=any(r.status == "simulation" for r in rows),
    )
