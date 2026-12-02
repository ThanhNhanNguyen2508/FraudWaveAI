"""SafeTransfer service (T-19): normalise, gather facts, run the policy, audit, build the response.

The verdict comes only from `policy.decide` (deterministic decision table). This module collects
its inputs and turns its output into the contract response; it never decides a verdict itself.
Every failure path raises an `ApiError`: an error or a timeout can never come back as green.
Request bodies (account number, QR payload, memo) are never logged; only exception types are.
"""

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.common.banks import UnknownBankError, bank_by_bin
from fraudweave.common.contracts import (
    ClaimUsed,
    Contradiction,
    NameInquiry,
    NormalizedRecipient,
    OfficialAlternative,
    RecipientInput,
    TransferRiskRequest,
    TransferRiskResponse,
)
from fraudweave.common.golden import SYNTHETIC_ACCOUNT_PREFIX
from fraudweave.common.normalize import (
    InvalidRecipientError,
    normalize_account_number,
    normalize_manual_recipient,
)
from fraudweave.common.reasons import build_contradiction
from fraudweave.common.vietqr.parse import InvalidQrError, parse_vietqr, vietqr_account_number
from fraudweave.evidence.repository import EvidenceLookup, lookup_account_evidence
from fraudweave.safetransfer.account_lookup import AccountLookup
from fraudweave.safetransfer.claim_providers import (
    ResolvedClaim,
    ScreeningLookup,
    resolve_claim,
)
from fraudweave.safetransfer.name_inquiry_mock import UNKNOWN_HOLDER, NameInquiryProvider
from fraudweave.safetransfer.policy import (
    PolicyDecision,
    PolicyInput,
    PolicyLookupStatus,
    c2_uses_group_fund_wording,
    decide,
    never_asks_transfer,
)
from fraudweave.storage.models import AuditLog

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


def require_one_recipient_form(recipient: RecipientInput) -> None:
    """D-070: refuse a VietQR payload sent together with `bank` or `account_no` (422)."""
    if recipient.vietqr_payload is not None and (
        recipient.bank is not None or recipient.account_no is not None
    ):
        raise ApiError(
            422, ErrorCode.INVALID_RECIPIENT, "Send either a VietQR payload or a bank and account"
        )


def normalize_recipient(recipient: RecipientInput, hmac_key: bytes) -> NormalizedRecipient:
    """Build the response-side recipient from exactly one form: a VietQR payload, or bank + account.

    D-070: a payload sent together with `bank` or `account_no` (any value, even an empty string)
    is refused with 422 invalid_recipient before either is read; the old "payload wins" rule let a
    check validate the QR account while the manual fields named another one. JSON null counts as
    not sent. Error messages are fixed text: they never echo the account number or the payload.
    """
    require_one_recipient_form(recipient)
    try:
        if recipient.vietqr_payload:
            return parse_vietqr(recipient.vietqr_payload, hmac_key)
        # RecipientInput guarantees bank and account_no are present when there is no payload
        return normalize_manual_recipient(
            recipient.bank or "", recipient.account_no or "", hmac_key
        )
    except InvalidQrError as exc:
        raise ApiError(422, ErrorCode.INVALID_QR, "The QR code could not be read") from exc
    except UnknownBankError as exc:
        raise ApiError(422, ErrorCode.UNKNOWN_BANK, "The bank is not supported") from exc
    except InvalidRecipientError as exc:
        raise ApiError(422, ErrorCode.INVALID_RECIPIENT, "The account number is not valid") from exc


def _raw_account_number(recipient: RecipientInput) -> str:
    """The normalised account digits of a request already accepted by `normalize_recipient`.

    Memory only: the result is handed to the lookup provider and never logged or stored.
    """
    if recipient.vietqr_payload:
        return vietqr_account_number(recipient.vietqr_payload)
    return normalize_account_number(recipient.account_no or "")


def _policy_input(
    claim: ResolvedClaim,
    lookup: EvidenceLookup,
    key: str,
    holder_type: str,
    lookup_status: PolicyLookupStatus,
) -> PolicyInput:
    org, group = claim.org, claim.group
    return PolicyInput(
        org_claim=claim.org_claim,
        org_never_asks_transfer=org is not None and never_asks_transfer(org.never_asks),
        group_claim=claim.group_claim,
        claimed_role=claim.claimed_role,
        holder_type=holder_type,  # type: ignore[arg-type]  # NameInquiry.holder_type is a Literal
        match_official=org is not None and org.has_official_account(key),
        match_declared=group is not None and group.declares_account(key),
        verified_evidence=lookup.verified,
        unverified_evidence=lookup.unverified,
        historical_verified=lookup.historical_verified,
        screening_state=claim.screening_state,
        lookup_status=lookup_status,
    )


def _contradictions(
    decision: PolicyDecision,
    policy_input: PolicyInput,
    claim: ResolvedClaim,
    lookup: EvidenceLookup,
) -> list[Contradiction]:
    subject = claim.org.name if claim.org is not None else None
    evidence_ids = [r.evidence_id for r in lookup.records if r.status in ("verified", "simulation")]
    result = []
    for code in decision.contradiction_codes:
        result.append(
            build_contradiction(
                code,
                subject=subject,
                evidence_ids=evidence_ids if code == "C5" else (),
                group_fund=code == "C2" and c2_uses_group_fund_wording(policy_input),
            )
        )
    return result


def _demo_data_used(claim: ResolvedClaim, lookup: EvidenceLookup, holder: NameInquiry) -> bool:
    """True when synthetic data actually shaped the answer (D-062), not merely `mode=demo`."""
    return (
        lookup.demo_data_used
        or (claim.org is not None and claim.org.is_synthetic)
        or (claim.group is not None and claim.group.is_synthetic)
        or holder.holder_type != "unknown"  # every holder comes from the mock today
    )


def _claim_used(claim: ResolvedClaim) -> ClaimUsed | None:
    if claim.source is None:
        return None
    return ClaimUsed(
        claimed_org_id=claim.org.org_id if claim.org is not None else None, source=claim.source
    )


def _official_alternative(claim: ResolvedClaim) -> OfficialAlternative | None:
    org = claim.org
    if org is None:
        return None  # contract s5.1: only when the claimed org is in the registry
    return OfficialAlternative(
        org_name=org.name,
        hotline=org.hotlines[0] if org.hotlines else None,
        source_url=org.source_url,
    )


class TransferRiskService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        hmac_key: bytes,
        name_inquiry: NameInquiryProvider,
        screening: ScreeningLookup,
        *,
        clock: Clock = lambda: datetime.now(UTC),
        timer: Callable[[], float] = time.perf_counter,
    ) -> None:
        self._sessions = session_factory
        self._hmac_key = hmac_key
        self._name_inquiry = name_inquiry
        self._screening = screening
        self._clock = clock
        self._timer = timer

    @staticmethod
    def _lookup_account(
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        account_lookup: AccountLookup | None,
        lookup_client: str | None,
    ) -> PolicyLookupStatus:
        """Ask the provider who holds the account, once, and keep only its status.

        No provider means `not_attempted` (the `/v1` path). A live request on the synthetic
        range never leaves the process (SPEC s4b.2). A provider that raises is `unavailable`:
        the check still gets a verdict, it just cannot reach rule 5b. The account digits and the
        holder name stay in memory; the name is dropped here and never reaches the response.
        """
        if account_lookup is None:
            return "not_attempted"
        account_no = _raw_account_number(request.recipient)
        if request.mode == "live" and account_no.startswith(SYNTHETIC_ACCOUNT_PREFIX):
            return "not_attempted"
        try:
            result = account_lookup.lookup(
                bank_by_bin(recipient.bank_bin), account_no, client=lookup_client or "unknown"
            )
        except Exception as exc:  # noqa: BLE001  (any provider failure must not change the verdict)
            logger.warning("account lookup failure %s", type(exc).__name__)
            return "unavailable"
        return result.status

    def assess(
        self,
        request: TransferRiskRequest,
        request_id: str,
        *,
        account_lookup: AccountLookup | None = None,
        lookup_client: str | None = None,
    ) -> TransferRiskResponse:
        """Return the verdict for one payee; raises ApiError for bad input or a failed lookup.

        `account_lookup` is the name-inquiry provider (T-41); the `/v1` router passes none, so it
        never reaches rule 5b. It is called before the database session opens, so a slow provider
        never holds a connection, and its failure never turns into a 5xx.
        """
        started = self._timer()
        recipient = normalize_recipient(request.recipient, self._hmac_key)
        lookup_status = self._lookup_account(request, recipient, account_lookup, lookup_client)
        now = self._clock()
        try:
            with self._sessions() as session:
                response = self._assess_in_session(
                    session, request, recipient, request_id, now, started, lookup_status
                )
                session.commit()
        except SQLAlchemyError as exc:
            # Never fall back to a verdict without the data behind it.
            logger.error(
                "transfer-risk storage failure %s request_id=%s", type(exc).__name__, request_id
            )
            raise ApiError(
                503, ErrorCode.INTERNAL_ERROR, "The check is temporarily unavailable"
            ) from exc
        return response

    def _assess_in_session(
        self,
        session: Session,
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        request_id: str,
        now: datetime,
        started: float,
        lookup_status: PolicyLookupStatus,
    ) -> TransferRiskResponse:
        claim = resolve_claim(
            session,
            claim_context=request.claim_context,
            screening_id=request.screening_id,
            screening=self._screening,
            now=now,
            mode=request.mode,
        )
        lookup = lookup_account_evidence(
            session, recipient.recipient_key, mode=request.mode, now=now
        )
        # The mock only knows synthetic accounts, so it is a demo-only source; a live verdict
        # has no holder data until a real name inquiry exists (SPEC s2) and never fires C3.
        holder = (
            self._name_inquiry.lookup(recipient.recipient_key)
            if request.mode == "demo"
            else UNKNOWN_HOLDER
        )
        policy_input = _policy_input(
            claim, lookup, recipient.recipient_key, holder.holder_type, lookup_status
        )
        decision = decide(policy_input)

        contradictions = _contradictions(decision, policy_input, claim, lookup)
        reason_codes = list(decision.reason_codes)  # screening_expired comes from the policy
        latency_ms = max(0, int((self._timer() - started) * 1000))

        response = TransferRiskResponse(
            verdict=decision.verdict,
            recommended_action=decision.recommended_action,
            recipient=recipient,
            claim_used=_claim_used(claim),
            name_inquiry=holder,
            contradictions=contradictions,
            evidence_summary=lookup.summary(),
            evidence=list(lookup.records),
            official_alternative=_official_alternative(claim),
            reason_codes=reason_codes,
            demo_data_used=_demo_data_used(claim, lookup, holder),
            policy_version=decision.policy_version,
            latency_ms=latency_ms,
        )
        self._write_audit(session, request_id, response)
        return response

    @staticmethod
    def _write_audit(session: Session, request_id: str, response: TransferRiskResponse) -> None:
        """One row per verdict: ids, key and outcome, never an account number or a memo."""
        codes = [*response.reason_codes, *(c.reason_code for c in response.contradictions)]
        session.add(
            AuditLog(
                request_id=request_id,
                recipient_key=response.recipient.recipient_key,
                verdict=response.verdict,
                reason_codes=list(dict.fromkeys(codes)),
                policy_version=response.policy_version,
                latency_ms=response.latency_ms,
            )
        )
