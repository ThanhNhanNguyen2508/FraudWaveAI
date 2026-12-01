"""`GuardianEngine.screen()`: Claim-Check B1-B5 for one Discord message.

B1 read the message (Claim Frame model) · B2 extract channels (fw_common) · B3 look up the claimed
org / group fund (registry) · B4 contradictions · B5 risk score and tier. Then, if there is a
claim or a warning, cache the `ClaimContext` under a new `screening_id` for SafeTransfer.

Nothing here logs or stores message text, display names, account or phone numbers.
"""

import time
from collections.abc import Callable
from datetime import UTC, datetime

from fraudweave.common.contracts import ClaimContext

from fraudweave_guardian.cache import ScreeningWriter, new_screening_id
from fraudweave_guardian.claim_frame import ClaimFramePredictor
from fraudweave_guardian.contracts import EvidenceCandidate, ScreenRequest, ScreenResponse
from fraudweave_guardian.indicators import extract
from fraudweave_guardian.policy import POLICY_VERSION, Decision, SenderInfo, decide
from fraudweave_guardian.reasons import SUMMARY_VI
from fraudweave_guardian.registry import Directory


class GuardianEngine:
    def __init__(
        self,
        predictor: ClaimFramePredictor,
        directory: Directory,
        hmac_key: bytes,
        screening: ScreeningWriter | None,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        timer: Callable[[], float] = time.perf_counter,
    ) -> None:
        self._predictor = predictor
        self._directory = directory
        self._hmac_key = hmac_key
        self._screening = screening
        self._clock = clock
        self._timer = timer

    @property
    def model_version(self) -> str:
        return self._predictor.model_version

    def screen(self, request: ScreenRequest) -> ScreenResponse:
        started = self._timer()
        text = request.message.text
        if not text.strip() and not request.message.payloads():
            return self._silent(started)
        frame = self._predictor.predict(text) if text.strip() else None
        extracted = extract(text, request.message.payloads(), self._hmac_key)
        if frame is None:  # a QR image with no text: nothing claims anything
            return self._silent(started, indicators=extracted.indicators())
        decision = decide(
            frame,
            extracted,
            self._directory,
            guild_hash=request.guild_hash,
            sender=SenderInfo(
                account_age_days=request.sender.account_age_days,
                joined_age_days=request.sender.joined_age_days,
            ),
        )
        context = self._claim_context(decision, request.guild_hash)
        screening_id = None
        # A claim alone gets an ID only when it asks for money: every "VCB: your OTP is..." message
        # would otherwise fill the cache with IDs nobody uses.
        wants_id = decision.tier > 0 or (decision.has_claim and decision.asks_money)
        if self._screening is not None and wants_id:
            screening_id = new_screening_id()
            self._screening.put(screening_id, context, self._clock())
        candidate = None
        if decision.tier >= 2 and decision.off_channel_accounts and decision.scam_type:
            candidate = EvidenceCandidate(
                indicators=decision.off_channel_accounts, scam_type=decision.scam_type
            )
        return ScreenResponse(
            screening_id=screening_id,
            tier=decision.tier,  # type: ignore[arg-type]
            risk_score=decision.risk_score,
            contradictions=decision.contradictions if decision.tier > 0 else [],
            indicators=extracted.indicators(),
            claim_context=context if wants_id else None,
            evidence_candidate=candidate,
            scam_type=decision.scam_type if decision.tier > 0 else None,
            summary_vi=SUMMARY_VI.get(decision.tier),
            model_version=self.model_version,
            policy_version=POLICY_VERSION,
            latency_ms=self._elapsed(started),
        )

    def _claim_context(self, decision: Decision, guild_hash: str) -> ClaimContext:
        return ClaimContext(
            claimed_org_id=decision.org.org_id if decision.org else None,
            claimed_org_raw=decision.claimed_org_raw,
            claimed_role=decision.claimed_role,
            guild_hash=guild_hash,
            source="discord_message",
            soft_signals=decision.soft_signals,  # type: ignore[arg-type]
        )

    def _silent(self, started: float, indicators: list | None = None) -> ScreenResponse:
        return ScreenResponse(
            tier=0,
            risk_score=0.0,
            indicators=indicators or [],
            model_version=self.model_version,
            policy_version=POLICY_VERSION,
            latency_ms=self._elapsed(started),
        )

    def _elapsed(self, started: float) -> int:
        return max(0, round((self._timer() - started) * 1000))
