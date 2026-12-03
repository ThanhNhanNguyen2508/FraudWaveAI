"""POST /v1/screen request/response (K08, TV1 owner). Shapes follow contract v0.1 s5.2.

PENDING-NEED-CONFIRM-CONTRACT(K08): proposed by TV1; TV2's bot (`discord-foundation`) already
sends exactly this request. Additive response fields (`summary_vi`, `scam_type`,
`policy_version`) are safe for TV2, whose response models ignore unknown fields (D-034).

Privacy: message text, QR payloads and display names are hidden from repr and never logged or
stored. Only `claim_context` (no message text) goes into the screening cache.
"""

from typing import Literal

from fraudweave.common.contracts import (
    ClaimContext,
    Contradiction,
    Indicator,
    RequestModel,
    ResponseModel,
    ScamType,
)
from pydantic import Field

GUILD_HASH_PATTERN = r"^g_[A-Za-z0-9_-]{1,62}$"
CHANNEL_HASH_PATTERN = r"^c_[A-Za-z0-9_-]{1,62}$"
# D-078: sender identity must be compatible with member identity; the final prefix is pending,
# so both the draft `s_` and the member form `m_` are accepted.
SENDER_HASH_PATTERN = r"^[sm]_[A-Za-z0-9_-]{1,62}$"
SCREENING_ID_PATTERN = r"^scr_[A-Za-z0-9_-]{22}$"
MAX_TEXT_CHARS = 4000  # Discord's limit with Nitro
MAX_QR_PAYLOADS = 5
MAX_QR_CHARS = 512


class ScreenMessage(RequestModel):
    text: str = Field(max_length=MAX_TEXT_CHARS, repr=False)
    edited: bool = False
    qr_payloads: list[str] = Field(default_factory=list, max_length=MAX_QR_PAYLOADS, repr=False)
    has_attachments: bool = False

    def payloads(self) -> list[str]:
        return [p for p in self.qr_payloads if 0 < len(p) <= MAX_QR_CHARS]


class ScreenSender(RequestModel):
    sender_hash: str = Field(pattern=SENDER_HASH_PATTERN)
    display_name: str | None = Field(default=None, max_length=100, repr=False)  # not used
    is_anchor: bool = False  # ignored until anchor resolution exists (D-079(1))
    account_age_days: int | None = Field(default=None, ge=0)
    joined_age_days: int | None = Field(default=None, ge=0)


class ScreenRequest(RequestModel):
    guild_hash: str = Field(pattern=GUILD_HASH_PATTERN)
    channel_hash: str = Field(pattern=CHANNEL_HASH_PATTERN)
    message: ScreenMessage
    sender: ScreenSender
    # PENDING-NEED-CONFIRM-CONTRACT(K08): optional data scope, like `mode` on transfer-risk.
    # Absent = the server's FW_GUARDIAN_MODE (unchanged behaviour). `demo` only adds synthetic
    # registry rows and groups, and its screening_id is readable only by a `demo` transfer-risk.
    mode: Literal["live", "demo"] | None = None


class EvidenceCandidate(ResponseModel):
    """A *proposal* only: never written as evidence without a moderator (D-080(3))."""

    indicators: list[str]  # recipient_key values
    scam_type: ScamType


class ScreenResponse(ResponseModel):
    screening_id: str | None = None  # null when tier = 0 and there is no claim
    tier: Literal[0, 1, 2, 3]
    risk_score: float = Field(ge=0, le=1)
    contradictions: list[Contradiction] = Field(default_factory=list)
    indicators: list[Indicator] = Field(default_factory=list)
    claim_context: ClaimContext | None = None
    evidence_candidate: EvidenceCandidate | None = None
    scam_type: ScamType | None = None
    summary_vi: str | None = None
    model_version: str
    policy_version: str
    latency_ms: int
