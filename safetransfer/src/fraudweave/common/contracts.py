"""Shared Pydantic contracts: the single source of truth for the API (contract v0.1 s4-s5).

OpenAPI and fixtures are generated from these models, never written by hand.
Enum values are English snake_case; clients map them to Vietnamese labels.
"""

from datetime import date
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

AmountBand = Literal["lt_1m", "1m_10m", "10m_50m", "gt_50m"]
Verdict = Literal["red", "amber", "grey", "green"]
RecommendedAction = Literal["cancel", "verify_by_call", "proceed"]
Mode = Literal["live", "demo"]

# Version of the integration contract these models implement; bumped only on a breaking change
# agreed by the team (contract v0.1 s10).
CONTRACT_VERSION = "0.1"

ClaimedRole = Literal[
    "org_staff", "bank_staff", "police", "teacher", "admin", "treasurer", "org_support", "other"
]
ClaimSource = Literal["discord_message", "user_declared", "transfer_memo"]
# C7-C9 are reserved: kept for Guardian (K07), unused by the SafeTransfer MVP verdict (D-039).
SoftSignal = Literal["C7", "C8", "C9"]
ContradictionCode = Literal["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9"]
SOFT_CONTRADICTIONS: frozenset[str] = frozenset({"C7", "C8", "C9"})

ScamType = Literal[
    "impersonation_org",
    "impersonation_role",
    "fake_fundraising",
    "investment",
    "job_task",
    "phishing_link",
    "loan",
    "other",
]
EvidenceSource = Literal[
    "mod_confirmed", "user_report", "public_warning", "curated_feed", "simulation"
]
EvidenceStatus = Literal["verified", "unverified", "simulation", "retracted"]


class RequestModel(BaseModel):
    """Base for models clients send: unknown fields are errors, so typos fail loudly."""

    model_config = ConfigDict(extra="forbid")


class ResponseModel(BaseModel):
    """Base for models the server returns and consumers read.

    Unknown fields are ignored so the server can add fields without breaking consumers that
    validate responses with these same models (D-034).
    """

    model_config = ConfigDict(extra="ignore")


class RecipientInput(RequestModel):
    """What clients send. Raw values are hidden from repr so they cannot reach logs."""

    bank: str | None = None  # BIN, short name or alias
    account_no: str | None = Field(default=None, repr=False)
    vietqr_payload: str | None = Field(default=None, repr=False)  # raw decoded QR string

    @model_validator(mode="after")
    def _payload_or_bank_and_account(self) -> Self:
        # The two forms are mutually exclusive (D-070): sending both is refused in normalisation
        # with 422 invalid_recipient, so a check can never validate one account and pay another.
        if not (self.vietqr_payload or (self.bank and self.account_no)):
            raise ValueError("provide vietqr_payload, or both bank and account_no")
        return self


class NormalizedRecipient(ResponseModel):
    """What the server returns. Never carries the raw account number."""

    bank_bin: str  # 6-digit NAPAS BIN; format is guaranteed by the server, not re-checked here
    bank_short: str
    account_masked: str  # stars + last 4 digits, built server-side
    recipient_key: str  # "rk_" + 32 hex, built server-side
    kind: Literal["account", "card"]
    source: Literal["manual", "vietqr"]
    qr_amount: int | None = Field(default=None, ge=0)  # VND; response only, never stored
    qr_memo: str | None = Field(default=None, repr=False)


class QrDecodeResponse(ResponseModel):
    """POST /v1/qr/decode (K02, D-054): the QR text and the recipient it describes.

    `vietqr_payload` holds the raw account number, so it is hidden from repr and is meant to be
    sent straight back in `TransferRiskRequest.recipient.vietqr_payload`. It is never stored.
    """

    vietqr_payload: str = Field(repr=False)
    recipient: NormalizedRecipient


class Indicator(ResponseModel):
    type: Literal["account", "phone", "domain", "url"]
    key: str  # recipient_key for accounts, canonical value otherwise
    display: str  # masked for accounts


# PENDING-NEED-CONFIRM-CONTRACT(K07): ClaimContext fields follow the s4.2 draft
class ClaimContext(RequestModel):
    claimed_org_id: str | None = None  # registry id, if resolved
    claimed_org_raw: str | None = None  # text as written, e.g. "EVN HCMC"
    claimed_role: ClaimedRole | None = None
    guild_hash: str | None = None  # links to Group Trust
    source: ClaimSource
    soft_signals: list[SoftSignal] = Field(default_factory=list)  # carried from Guardian


class Contradiction(ResponseModel):
    code: ContradictionCode
    severity: Literal["hard", "soft"]  # C1-C6 hard, C7-C9 soft
    reason_code: str  # e.g. "payee_not_official_account"
    message_vi: str  # template text shown to users
    evidence_ids: list[UUID] = Field(default_factory=list)

    @model_validator(mode="after")
    def _severity_matches_code(self) -> Self:
        expected = "soft" if self.code in SOFT_CONTRADICTIONS else "hard"
        if self.severity != expected:
            raise ValueError(f"{self.code} must have severity {expected}")
        return self


class EvidenceRecord(ResponseModel):
    evidence_id: UUID
    indicator: Indicator
    scam_type: ScamType
    source: EvidenceSource
    status: EvidenceStatus
    source_url: str | None = None  # required for public_warning (enforced at ingestion, K05)
    distinct_reporters: int = Field(default=1, ge=0)  # hashed reporters, never IDs
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    expires_at: AwareDatetime  # TTL by status


# --- POST /v1/transfer-risk (K03, DRAFT-TV3) ---------------------------------------------------


class TransferRiskRequest(RequestModel):
    recipient: RecipientInput
    amount_band: AmountBand
    # PENDING-NEED-CONFIRM-CONTRACT(K07): screening_id lookup is stubbed until TV1 confirms
    screening_id: str | None = None  # wins over claim_context when both are sent
    claim_context: ClaimContext | None = None
    transfer_memo: str | None = Field(default=None, repr=False)  # rules only, never stored
    mode: Mode = "live"


class ClaimUsed(ResponseModel):
    claimed_org_id: str | None = None
    source: ClaimSource


class NameInquiry(ResponseModel):
    holder_name_masked: str
    # DRAFT-TV3 (D-031): contract only shows "personal"; "organization"/"unknown" approved by TV3.
    holder_type: Literal["personal", "organization", "unknown"]
    source: Literal["mock"]


class EvidenceSummary(ResponseModel):
    verified: int = Field(ge=0)
    unverified: int = Field(ge=0)
    distinct_reporters: int = Field(ge=0)
    scam_types: list[ScamType] = Field(default_factory=list)
    last_seen: AwareDatetime | None = None


class OfficialAlternative(ResponseModel):
    org_name: str
    hotline: str | None = None
    source_url: str


class RegistryMatch(ResponseModel):
    org_id: str
    org_name: str
    source_url: str


class TransferRiskResponse(ResponseModel):
    verdict: Verdict
    recommended_action: RecommendedAction
    recipient: NormalizedRecipient
    claim_used: ClaimUsed | None = None
    name_inquiry: NameInquiry | None = None
    contradictions: list[Contradiction] = Field(default_factory=list)
    evidence_summary: EvidenceSummary | None = None
    evidence: list[EvidenceRecord] = Field(default_factory=list)  # top 3, display fields only
    official_alternative: OfficialAlternative | None = None  # only if claimed org is in registry
    # the payee account is an official account of exactly one registry org in scope (D-118);
    # independent of the claim
    registry_match: RegistryMatch | None = None
    # DRAFT-TV3 (D-032): codes with no Contradiction (screening_expired, org_not_in_registry...).
    # Will become an enum in fw_common later; tell TV2 before changing.
    reason_codes: list[str] = Field(default_factory=list)
    # true when any synthetic evidence, org, group or name inquiry mock holder was actually used
    # (D-062, widens s6, which only named simulation evidence; not set just because mode=demo)
    demo_data_used: bool = False
    policy_version: str
    latency_ms: int = Field(ge=0)


# --- POST /v1/evidence (K05 DRAFT-TV3; Guardian-side fields K06 PENDING) ------------------------


class IndicatorInput(RequestModel):
    """Exactly one of recipient / phone / url, as in contract s5.3."""

    recipient: RecipientInput | None = None
    phone: str | None = Field(default=None, repr=False)
    url: str | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if sum(v is not None for v in (self.recipient, self.phone, self.url)) != 1:
            raise ValueError("provide exactly one of recipient, phone, url")
        return self


class EvidenceCreateRequest(RequestModel):
    indicator_input: IndicatorInput
    scam_type: ScamType
    # PENDING-NEED-CONFIRM-CONTRACT(K06): Guardian/mod/report-button fields follow s5.3 draft
    source: EvidenceSource  # caller says where it came from; status is set by the server
    source_url: str | None = None
    reporter_hash: str | None = None  # for distinct counting only
    screening_id: str | None = None  # links to the Guardian event


class EvidenceCreateResponse(ResponseModel):
    evidence_id: UUID
    status: EvidenceStatus
    merged: bool
    distinct_reporters: int = Field(ge=0)


# --- PUT /v1/groups/{guild_hash}/trust and GET /v1/registry/orgs (T-22) --------------------------
# Request shape follows contract s5.4 and s5.5. The response bodies, the "g_" / "m_" hash prefixes
# and the size limits are TV3 defaults [GIẢ ĐỊNH] that TV2 has not confirmed (K09).

GUILD_HASH_PATTERN = r"^g_[A-Za-z0-9_-]{1,62}$"  # a raw Discord ID is all digits, so it never fits
MEMBER_HASH_PATTERN = r"^m_[A-Za-z0-9_-]{1,62}$"
PaymentPolicy = Literal["declared_accounts_only", "none"]
MAX_ANCHORS = 20
MAX_FUND_ACCOUNTS = 10


class GroupAnchorInput(RequestModel):
    role: ClaimedRole
    member_hash: str = Field(pattern=MEMBER_HASH_PATTERN)
    display_name: str | None = Field(default=None, max_length=100, repr=False)

    @model_validator(mode="after")
    def _display_name_is_plain_text(self) -> Self:
        if self.display_name is not None and not self.display_name.isprintable():
            raise ValueError("display_name must not contain control characters")
        return self


class FundAccountInput(RequestModel):
    """A declared fund account; the raw number only computes the key and is hidden from repr."""

    bank: str = Field(min_length=1)
    account_no: str = Field(min_length=1, repr=False)


# PENDING-NEED-CONFIRM-CONTRACT(K09): /setup payload follows the contract s5.4 draft
class GroupTrustRequest(RequestModel):
    anchors: list[GroupAnchorInput] = Field(default_factory=list, max_length=MAX_ANCHORS)
    declared_fund_accounts: list[FundAccountInput] = Field(
        default_factory=list, max_length=MAX_FUND_ACCOUNTS
    )
    payment_policy: PaymentPolicy
    set_by_hash: str = Field(pattern=MEMBER_HASH_PATTERN)

    @model_validator(mode="after")
    def _anchors_are_unique(self) -> Self:
        pairs = [(a.member_hash, a.role) for a in self.anchors]
        if len(pairs) != len(set(pairs)):
            raise ValueError("anchors must not repeat the same member and role")
        return self

    @model_validator(mode="after")
    def _declared_policy_needs_accounts(self) -> Self:
        # An empty list under declared_accounts_only would make every claim tied to the
        # guild red (D-082), so it is rejected instead of silently stored.
        if self.payment_policy == "declared_accounts_only" and not self.declared_fund_accounts:
            raise ValueError("declared_accounts_only needs at least one declared fund account")
        return self


class GroupAnchorOut(ResponseModel):
    role: ClaimedRole
    member_hash: str
    display_name: str | None = None


class FundAccountOut(ResponseModel):
    account_masked: str
    recipient_key: str


class GroupTrustResponse(ResponseModel):
    guild_hash: str
    payment_policy: PaymentPolicy
    anchors: list[GroupAnchorOut]
    declared_fund_accounts: list[FundAccountOut]
    updated_at: AwareDatetime


class RegistryOrg(ResponseModel):
    """One Org Registry record (contract s5.5); `is_synthetic` marks demo data (privacy rule)."""

    org_id: str
    name: str
    aliases: list[str]
    domains: list[str]
    hotlines: list[str]
    official_account_keys: list[str]
    never_asks: list[str]
    source_url: str
    verified_at: date
    is_synthetic: bool


class RegistryOrgsResponse(ResponseModel):
    orgs: list[RegistryOrg]
