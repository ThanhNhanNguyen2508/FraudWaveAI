"""SafeTransfer service (T-19): normalise, gather facts, run the policy, audit, build the response.

The verdict comes only from `policy.decide` (deterministic decision table). This module collects
its inputs and turns its output into the contract response; it never decides a verdict itself.
Every failure path raises an `ApiError`: an error or a timeout can never come back as green.
Request bodies (account number, QR payload, memo) are never logged; only exception types are.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Protocol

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
    RegistryMatch,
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
from fraudweave.registry.repository import OrgRecord, find_orgs_by_official_account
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
    lookup_may_change,
    never_asks_transfer,
)
from fraudweave.storage.models import AuditLog

logger = logging.getLogger(__name__)

Clock = Callable[[], datetime]


class NetworkLookup(Protocol):
    """The knowledge graph's lead for one payee. It must not raise: no answer means no lead."""

    def lead(self, recipient_key: str, *, mode: str, case: str | None = None) -> bool: ...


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


def may_reach_rule_5b(request: TransferRiskRequest) -> bool:
    """Can this request ever reach rule 5b (no claim at all)? Only then is a lookup worth its cost.

    Any non-blank `screening_id` (valid, unknown, expired or malformed), a claimed organisation or
    a claimed role means the request is not a "no claim" case, so the lookup could not make it
    green and would only spend quota (SPEC s4c.1, Q5, D-116.1). The gate never reads the screening
    cache. A `guild_hash` alone is a group context, not a claim, so it does not stop the lookup
    (A09, D-112).
    """
    if (request.screening_id or "").strip():
        return False
    claim = request.claim_context
    if claim is None:
        return True
    if claim.claimed_role is not None:
        return False
    return not ((claim.claimed_org_id or "").strip() or (claim.claimed_org_raw or "").strip())


@dataclass(frozen=True, slots=True)
class AssessOutcome:
    """A verdict plus what the lookup said; the holder name is for the web page alone."""

    response: TransferRiskResponse
    lookup_status: PolicyLookupStatus
    holder_name: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class _Facts:
    """Everything one read session gathers; the policy input is built from it."""

    claim: ResolvedClaim
    evidence: EvidenceLookup
    holder: NameInquiry
    registry_orgs: tuple[OrgRecord, ...]


def _policy_input(facts: _Facts, key: str, lookup_status: PolicyLookupStatus) -> PolicyInput:
    claim, lookup, holder_type = facts.claim, facts.evidence, facts.holder.holder_type
    org, group = claim.org, claim.group
    count = len(facts.registry_orgs)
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
        registry_match="none" if count == 0 else "unique" if count == 1 else "ambiguous",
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


def _demo_data_used(
    claim: ResolvedClaim,
    lookup: EvidenceLookup,
    holder: NameInquiry,
    registry_org: OrgRecord | None = None,
) -> bool:
    """True when synthetic data actually shaped the answer (D-062), not merely `mode=demo`.

    `registry_org` is the single registry owner named in the response (rule 4b), if any.
    """
    return (
        lookup.demo_data_used
        or (registry_org is not None and registry_org.is_synthetic)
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


def _registry_match(orgs: tuple[OrgRecord, ...]) -> RegistryMatch | None:
    """Named only when exactly one org in scope owns the account (D-118); else nothing."""
    if len(orgs) != 1:
        return None
    return RegistryMatch(
        org_id=orgs[0].org_id, org_name=orgs[0].name, source_url=orgs[0].source_url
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
        network: NetworkLookup | None = None,
    ) -> None:
        self._sessions = session_factory
        self._hmac_key = hmac_key
        self._name_inquiry = name_inquiry
        self._screening = screening
        self._clock = clock
        self._timer = timer
        self._network = network

    def _lookup_account(
        self,
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        account_lookup: AccountLookup,
        lookup_client: str | None,
    ) -> tuple[PolicyLookupStatus, str | None]:
        """Ask the provider who holds the account, once; returns its status and the name (if ok).

        The caller has already decided a lookup is worth its cost. A provider that raises is
        `unavailable`: the check still gets a verdict, it just cannot reach rule 5b. The account
        digits and the holder name stay in memory; the name goes back only to the caller of
        `assess_with_lookup`, never into the audit row, a log line or `/v1`.
        """
        account_no = _raw_account_number(request.recipient)
        try:
            result = account_lookup.lookup(
                bank_by_bin(recipient.bank_bin), account_no, client=lookup_client or "unknown"
            )
        except Exception as exc:  # noqa: BLE001  (any provider failure must not change the verdict)
            logger.warning("account lookup failure %s", type(exc).__name__)
            return "unavailable", None
        return result.status, result.holder_name

    @staticmethod
    def _storage_unavailable(exc: SQLAlchemyError, request_id: str) -> ApiError:
        # Never fall back to a verdict without the data behind it.
        logger.error(
            "transfer-risk storage failure %s request_id=%s", type(exc).__name__, request_id
        )
        return ApiError(503, ErrorCode.INTERNAL_ERROR, "The check is temporarily unavailable")

    def _lookup_wanted(
        self,
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        now: datetime,
        request_id: str,
    ) -> bool:
        """Database-first gate (SPEC s4d.4): read once, then ask whether a lookup could matter.

        The read session closes before this returns, so no connection is held while a provider
        runs. A storage failure is the same 503 as the final read, and no provider is called.
        """
        try:
            with self._sessions() as session:
                facts = self._gather(session, request, recipient, now)
        except SQLAlchemyError as exc:
            raise self._storage_unavailable(exc, request_id) from exc
        return lookup_may_change(_policy_input(facts, recipient.recipient_key, "not_attempted"))

    def _network_lead(
        self,
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        lookup_status: PolicyLookupStatus,
        now: datetime,
        request_id: str,
        case: str | None,
    ) -> bool:
        """Ask the graph only when a lead could change the answer, with no DB session open."""
        if self._network is None:
            return False
        try:
            with self._sessions() as session:
                facts = self._gather(session, request, recipient, now)
        except SQLAlchemyError as exc:
            raise self._storage_unavailable(exc, request_id) from exc
        policy_input = _policy_input(facts, recipient.recipient_key, lookup_status)
        if decide(replace(policy_input, network_lead=True)) == decide(policy_input):
            return False
        return self._network.lead(recipient.recipient_key, mode=request.mode, case=case)

    def assess(
        self,
        request: TransferRiskRequest,
        request_id: str,
        *,
        account_lookup: AccountLookup | None = None,
        lookup_client: str | None = None,
        use_network: bool = True,
        network_case: str | None = None,
    ) -> TransferRiskResponse:
        """Return the verdict for one payee; raises ApiError for bad input or a failed lookup.

        The `/v1` router passes no provider, so it never reaches rule 5b.
        """
        return self.assess_with_lookup(
            request,
            request_id,
            account_lookup=account_lookup,
            lookup_client=lookup_client,
            use_network=use_network,
            network_case=network_case,
        ).response

    def assess_with_lookup(
        self,
        request: TransferRiskRequest,
        request_id: str,
        *,
        account_lookup: AccountLookup | None = None,
        lookup_client: str | None = None,
        use_network: bool = True,
        network_case: str | None = None,
    ) -> AssessOutcome:
        """Like `assess`, but also returns the lookup status and holder name (the web page, T-42).

        `account_lookup` is the name-inquiry provider (T-41). It is called only when the request
        can reach rule 5b and a short preflight read says the answer is still open; no database
        session is open while it runs, and its failure never turns into a 5xx.
        """
        started = self._timer()
        recipient = normalize_recipient(request.recipient, self._hmac_key)
        now = self._clock()
        lookup_status: PolicyLookupStatus = "not_attempted"
        holder_name: str | None = None
        if (
            account_lookup is not None
            and may_reach_rule_5b(request)
            # A live request on the synthetic range never leaves the process (SPEC s4b.2).
            and not (
                request.mode == "live"
                and _raw_account_number(request.recipient).startswith(SYNTHETIC_ACCOUNT_PREFIX)
            )
            and self._lookup_wanted(request, recipient, now, request_id)
        ):
            lookup_status, holder_name = self._lookup_account(
                request, recipient, account_lookup, lookup_client
            )
        lead = use_network and self._network_lead(
            request, recipient, lookup_status, now, request_id, network_case
        )
        try:
            with self._sessions() as session:
                response = self._assess_in_session(
                    session, request, recipient, request_id, now, started, lookup_status, lead
                )
                session.commit()
        except SQLAlchemyError as exc:
            raise self._storage_unavailable(exc, request_id) from exc
        return AssessOutcome(response, lookup_status, holder_name)

    def _gather(
        self,
        session: Session,
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        now: datetime,
    ) -> _Facts:
        """Read-only: claim, registry reverse lookup, evidence and holder for one payee."""
        claim = resolve_claim(
            session,
            claim_context=request.claim_context,
            screening_id=request.screening_id,
            screening=self._screening,
            now=now,
            mode=request.mode,
        )
        evidence = lookup_account_evidence(
            session, recipient.recipient_key, mode=request.mode, now=now
        )
        registry_orgs = find_orgs_by_official_account(
            session, recipient.recipient_key, include_synthetic=request.mode == "demo"
        )
        # The mock only knows synthetic accounts, so it is a demo-only source; a live verdict
        # has no holder data until a real name inquiry exists (SPEC s2) and never fires C3.
        holder = (
            self._name_inquiry.lookup(recipient.recipient_key)
            if request.mode == "demo"
            else UNKNOWN_HOLDER
        )
        return _Facts(claim, evidence, holder, registry_orgs)

    def _assess_in_session(
        self,
        session: Session,
        request: TransferRiskRequest,
        recipient: NormalizedRecipient,
        request_id: str,
        now: datetime,
        started: float,
        lookup_status: PolicyLookupStatus,
        network_lead: bool = False,
    ) -> TransferRiskResponse:
        facts = self._gather(session, request, recipient, now)
        claim, lookup, holder = facts.claim, facts.evidence, facts.holder
        policy_input = _policy_input(facts, recipient.recipient_key, lookup_status)
        if network_lead:
            policy_input = replace(policy_input, network_lead=True)
        decision = decide(policy_input)

        contradictions = _contradictions(decision, policy_input, claim, lookup)
        reason_codes = list(decision.reason_codes)  # screening_expired comes from the policy
        registry = _registry_match(facts.registry_orgs)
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
            registry_match=registry,
            reason_codes=reason_codes,
            demo_data_used=_demo_data_used(
                claim, lookup, holder, facts.registry_orgs[0] if registry is not None else None
            ),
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
