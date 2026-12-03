"""Evidence ingestion for POST /v1/evidence (T-21, K05 DRAFT-TV3, contract v0.1 s5.3, s7).

Rules, all enforced here so no router or caller can skip them:
- the caller says where evidence came from (`source`); the server sets the status (`status_for`);
- the server decides the origin (D-088): evidence is synthetic when the source is `simulation` or
  the recipient account is in the synthetic `999000` range (manual entry or VietQR); the client
  cannot declare it. `curated_feed` / `public_warning` on a synthetic account are refused;
- dedup key is `(indicator_key, scam_type)`: a repeat report merges into the existing row, but
  synthetic (simulation, seed, synthetic range) and real evidence never merge, in either
  direction (D-062, D-088); a `simulation` report only merges with a `simulation` row;
- a merge refreshes `last_seen`, counts a new distinct reporter and can only raise the status
  (unverified -> verified). `retracted` is admin-only, so a merge never revives or changes it;
- `expires_at` follows the status (verified 180 days, unverified 30 days and extended by a new
  distinct reporter, simulation never expires but is flagged);
- the caller must be allowed to send the `source` (see `_authorize`): `user_report` (unverified,
  cannot cause a red verdict) is open to every authenticated client, every other source needs an
  explicit grant, so a leaked or careless API key cannot create verified evidence;
- `source_url` is stored as given or rejected, never rewritten (see `_check_source_url`);
- only `recipient` indicators are accepted for now: the Evidence Store lookup only reads account
  keys, and phone/URL values would be stored raw because no keyed form is defined for them.
Privacy: the raw account number only lives in memory long enough to compute the key; a row keeps
the key, the masked number and a salted reporter hash.
"""

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.common.contracts import (
    EvidenceCreateRequest,
    EvidenceCreateResponse,
    EvidenceSource,
    EvidenceStatus,
    RecipientInput,
)
from fraudweave.common.normalize import InvalidRecipientError, normalize_account_number
from fraudweave.common.urls import is_acceptable_public_url
from fraudweave.common.vietqr.parse import vietqr_account_number
from fraudweave.evidence.lifecycle import HISTORY_WINDOW, expires_at
from fraudweave.safetransfer.service import (
    Clock,
    normalize_recipient,
    require_one_recipient_form,
)
from fraudweave.storage.models import Evidence, EvidenceReporter
from fraudweave.storage.seed import SYNTHETIC_ACCOUNT_PREFIX

logger = logging.getLogger(__name__)

REPORTER_HASH_RE = re.compile(r"r_[A-Za-z0-9_-]{1,62}")  # contract s5.3 "r_..."; column is 64 chars
_RANK = {"unverified": 0, "verified": 1}  # statuses a merge may raise between


def status_for(source: EvidenceSource) -> EvidenceStatus:
    """Status the server assigns for a source (glossary "Quy tắc status", K05)."""
    if source == "simulation":
        return "simulation"
    if source in ("mod_confirmed", "curated_feed"):
        return "verified"  # curated_feed is our own checked data (D-057, TV3 28/11)
    if source == "public_warning":
        return "verified"  # the source_url requirement is checked before this is called
    return "unverified"  # user_report


def _check_source_url(source: EvidenceSource, source_url: str | None) -> None:
    """Accept a plain http(s) link or reject it; messages are fixed so the URL is never echoed.

    The rules live in `common.urls.is_acceptable_public_url`.
    """
    if source_url is None:
        if source == "public_warning":
            raise ApiError(400, ErrorCode.BAD_REQUEST, "source_url is required for public_warning")
        return
    if not is_acceptable_public_url(source_url):
        raise ApiError(400, ErrorCode.BAD_REQUEST, "source_url is not an acceptable public link")


def _check_synthetic_account(recipient: RecipientInput) -> None:
    """Simulation evidence may only describe synthetic accounts, so it cannot touch a real one.

    A QR payload is refused: the account number inside it is not inspected here.
    """
    try:
        ok = bool(recipient.account_no) and normalize_account_number(
            recipient.account_no or ""
        ).startswith(SYNTHETIC_ACCOUNT_PREFIX)
    except InvalidRecipientError:
        ok = False
    if recipient.vietqr_payload or not ok:
        raise ApiError(
            400, ErrorCode.BAD_REQUEST, "Simulation evidence needs a synthetic account number"
        )


def _recipient_is_synthetic(recipient: RecipientInput) -> bool:
    """True when the recipient account is in the synthetic range (D-088).

    Call only after `normalize_recipient` succeeded, so the input is known to be valid. The raw
    account number stays in memory.
    """
    # A QR payload is parsed a second time on purpose: NormalizedRecipient never carries the raw
    # account number (only key and masked form), so the prefix can only be read from the payload.
    if recipient.vietqr_payload:
        account = vietqr_account_number(recipient.vietqr_payload)
    else:
        account = normalize_account_number(recipient.account_no or "")
    return account.startswith(SYNTHETIC_ACCOUNT_PREFIX)


def _is_official_warning(row: Evidence) -> bool:
    """A verified `public_warning` row, i.e. an imported authority warning (T-43, D-123)."""
    return row.source == "public_warning" and row.status == "verified"


def _official_warning_is_protected(
    row: Evidence, request: EvidenceCreateRequest, now: datetime
) -> bool:
    """True when a report must only touch reporters and last_seen on an official warning row.

    R1: while the warning is active, no API report changes it (also not `mod_confirmed`).
    R2: after it expired but inside the history window, a `user_report` must not revive it, or
    the history (policy rule 3b) would be replaced by a 30-day unverified row.
    Past the window a `user_report` revives as before (R2'); a `mod_confirmed` report on an
    expired row revives as before too (R3) and becomes a moderator period, never a new warning.
    """
    if row.expires_at > now:
        return True
    if request.source != "user_report":
        return False
    history_end = max(row.expires_at, row.verified_history_until or row.expires_at)
    return now < history_end + HISTORY_WINDOW


@dataclass(frozen=True, slots=True)
class IngestResult:
    response: EvidenceCreateResponse
    created: bool  # True -> HTTP 201, False -> 200 (merged)


class EvidenceIngestionService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        hmac_key: bytes,
        grants: Mapping[str, frozenset[EvidenceSource]] | None = None,
        *,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self._sessions = session_factory
        self._hmac_key = hmac_key
        self._grants = grants or {}
        self._clock = clock

    def ingest(self, request: EvidenceCreateRequest, request_id: str, client: str) -> IngestResult:
        """Add or merge evidence for the authenticated `client` (taken from the API key)."""
        # PENDING-NEED-CONFIRM-CONTRACT(K06): caller-declared source follows s5.3 draft
        recipient_input = request.indicator_input.recipient
        if recipient_input is None:
            raise ApiError(400, ErrorCode.BAD_REQUEST, "Only recipient indicators are supported")
        self._authorize(client, request.source, request_id)
        if request.reporter_hash is not None and not REPORTER_HASH_RE.fullmatch(
            request.reporter_hash
        ):
            raise ApiError(400, ErrorCode.BAD_REQUEST, "reporter_hash must look like r_...")
        _check_source_url(request.source, request.source_url)
        require_one_recipient_form(recipient_input)  # D-070: before any form is read
        if request.source == "simulation":
            _check_synthetic_account(recipient_input)
        recipient = normalize_recipient(recipient_input, self._hmac_key)
        origin_synthetic = request.source == "simulation" or _recipient_is_synthetic(
            recipient_input
        )
        if origin_synthetic and request.source in ("curated_feed", "public_warning"):
            raise ApiError(
                400,
                ErrorCode.BAD_REQUEST,
                "This evidence source cannot describe a synthetic account",
            )
        now = self._clock()
        try:
            with self._sessions() as session:
                result = self._ingest_in_session(
                    session,
                    request,
                    recipient.recipient_key,
                    recipient.account_masked,
                    now,
                    origin_synthetic,
                )
                session.commit()
        except SQLAlchemyError as exc:
            logger.error(
                "evidence ingestion storage failure %s request_id=%s",
                type(exc).__name__,
                request_id,
            )
            raise ApiError(
                503, ErrorCode.INTERNAL_ERROR, "Evidence storage is temporarily unavailable"
            ) from exc
        return result

    def _authorize(self, client: str, source: EvidenceSource, request_id: str) -> None:
        """Deny by default: only `user_report` is open; any other source needs a grant."""
        if source == "user_report" or source in self._grants.get(client, frozenset()):
            return
        # the client name comes from the API key, not the body; no account data is involved
        logger.warning(
            "evidence source denied client=%s source=%s request_id=%s", client, source, request_id
        )
        raise ApiError(403, ErrorCode.BAD_REQUEST, "This client may not send this evidence source")

    def _ingest_in_session(
        self,
        session: Session,
        request: EvidenceCreateRequest,
        key: str,
        masked: str,
        now: datetime,
        origin_synthetic: bool,
    ) -> IngestResult:
        status = status_for(request.source)
        existing = self._locked_row(session, key, request.scam_type)
        if existing is None:
            inserted = self._insert(session, request, key, masked, status, now, origin_synthetic)
            if inserted is not None:
                return IngestResult(self._respond(session, inserted, merged=False), created=True)
            # lost a race with another writer: the row exists now, so merge into it
            existing = self._locked_row(session, key, request.scam_type)
            if existing is None:  # pragma: no cover - the conflicting row was deleted meanwhile
                raise ApiError(503, ErrorCode.INTERNAL_ERROR, "Evidence storage is unavailable")
        self._merge(session, existing, request, status, now, origin_synthetic=origin_synthetic)
        return IngestResult(self._respond(session, existing, merged=True), created=False)

    @staticmethod
    def _locked_row(session: Session, key: str, scam_type: str) -> Evidence | None:
        return session.scalar(
            select(Evidence)
            .where(
                Evidence.indicator_key == key,
                Evidence.scam_type == scam_type,
            )
            .with_for_update()
        )

    @staticmethod
    def _insert(
        session: Session,
        request: EvidenceCreateRequest,
        key: str,
        masked: str,
        status: EvidenceStatus,
        now: datetime,
        origin_synthetic: bool,
    ) -> Evidence | None:
        statement = (
            pg_insert(Evidence)
            .values(
                indicator_type="account",
                indicator_key=key,
                indicator_display=masked,
                scam_type=request.scam_type,
                source=request.source,
                status=status,
                source_url=request.source_url,
                distinct_reporters=1 if request.reporter_hash is not None else 0,
                first_seen=now,
                last_seen=now,
                expires_at=expires_at(status, now),
                is_synthetic=origin_synthetic,
            )
            .on_conflict_do_nothing(constraint="uq_evidence_dedup")
            .returning(Evidence.evidence_id)
        )
        evidence_id = session.execute(statement).scalar()
        if evidence_id is None:
            return None
        if request.reporter_hash is not None:
            session.add(
                EvidenceReporter(evidence_id=evidence_id, reporter_hash=request.reporter_hash)
            )
            session.flush()
        return session.get(Evidence, evidence_id)

    @staticmethod
    def _merge(
        session: Session,
        row: Evidence,
        request: EvidenceCreateRequest,
        status: EvidenceStatus,
        now: datetime,
        *,
        origin_synthetic: bool,
    ) -> None:
        # Synthetic and real evidence are never merged, in either direction and whatever the row's
        # status (also retracted or expired rows, and the lost-race path, which all come here
        # first). Origin is the server-decided one (D-088). Live lookups ignore synthetic rows
        # (D-062), so a mix would hide a real report inside a synthetic row, or turn a synthetic
        # row real. The row is left untouched.
        if row.is_synthetic != origin_synthetic:
            raise ApiError(
                400, ErrorCode.BAD_REQUEST, "Synthetic and real evidence cannot be merged"
            )
        if row.status == "retracted":
            return  # admin-only state: a new report neither revives nor refreshes it
        if (row.status == "simulation") != (status == "simulation"):
            # Both sides synthetic is not enough: a simulation report only merges with a
            # simulation row. A seed row is synthetic but keeps a real-looking status, and
            # `_RANK` below has no simulation entry.
            raise ApiError(
                400, ErrorCode.BAD_REQUEST, "Simulation evidence cannot merge with other rows"
            )
        if _is_official_warning(row) and _official_warning_is_protected(row, request, now):
            # D-123 R1/R2: the authority's warning is never replaced, extended or downgraded by an
            # API report. Only the reporter list and last_seen move.
            EvidenceIngestionService._touch(session, row, request, now)
            return
        if row.expires_at <= now and row.status != "simulation":
            # An expired row is invisible to lookups, so a fresh report must start it again.
            # A verified period that ends here must stay visible as history (D-110): without
            # this, a low-trust report would erase the verified warning.
            if row.status == "verified":
                row.verified_history_until = max(
                    row.verified_history_until or row.expires_at, row.expires_at
                )
            session.execute(
                delete(EvidenceReporter).where(EvidenceReporter.evidence_id == row.evidence_id)
            )
            row.distinct_reporters = 0
            row.status = status
            row.source = request.source
            row.source_url = request.source_url
            row.expires_at = expires_at(status, now)
            row.first_seen = now  # a fresh start, like a new row
        new_reporter = False
        if request.reporter_hash is not None:
            known = session.get(EvidenceReporter, (row.evidence_id, request.reporter_hash))
            if known is None:
                session.add(
                    EvidenceReporter(
                        evidence_id=row.evidence_id, reporter_hash=request.reporter_hash
                    )
                )
                new_reporter = True
                row.distinct_reporters += 1
        row.last_seen = max(row.last_seen, now)
        if row.status != "simulation" and _RANK[status] > _RANK[row.status]:
            row.status = status
            row.expires_at = expires_at(status, now)
            # the raising report is the one that explains the status, so keep its provenance
            row.source = request.source
            row.source_url = request.source_url
        elif row.status == "verified" and status == "verified" and new_reporter:
            # Renew only for a confirmation from a reporter not seen before. A repeat from the
            # same reporter (or an anonymous one) may be a retry, and the contract has no
            # confirmation id to tell them apart, so it only refreshes last_seen (open question).
            row.expires_at = max(row.expires_at, expires_at("verified", now))
        elif row.status == "unverified" and new_reporter:
            row.expires_at = expires_at("unverified", now)  # contract s7: a new reporter extends
        # Fill a missing source only from a report at least as trusted as the row, so a
        # user_report cannot attach a link to evidence that a moderator verified.
        as_trusted = row.status == "simulation" or _RANK[status] >= _RANK[row.status]
        if row.source_url is None and request.source_url is not None and as_trusted:
            row.source_url = request.source_url
        session.flush()

    @staticmethod
    def _touch(
        session: Session, row: Evidence, request: EvidenceCreateRequest, now: datetime
    ) -> None:
        if request.reporter_hash is not None and (
            session.get(EvidenceReporter, (row.evidence_id, request.reporter_hash)) is None
        ):
            session.add(
                EvidenceReporter(evidence_id=row.evidence_id, reporter_hash=request.reporter_hash)
            )
            row.distinct_reporters += 1
        row.last_seen = max(row.last_seen, now)
        session.flush()

    @staticmethod
    def _respond(session: Session, row: Evidence, *, merged: bool) -> EvidenceCreateResponse:
        return EvidenceCreateResponse(
            evidence_id=row.evidence_id,
            status=row.status,  # type: ignore[arg-type]  # CHECK-constrained column
            merged=merged,
            distinct_reporters=row.distinct_reporters,
        )
