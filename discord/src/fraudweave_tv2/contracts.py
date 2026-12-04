from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

AmountBand = Literal["lt_1m", "1m_10m", "10m_50m", "gt_50m"]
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
EvidenceSource = Literal["mod_confirmed", "user_report"]
PaymentPolicy = Literal["declared_accounts_only", "none"]
ClaimedRole = Literal[
    "org_staff", "bank_staff", "police", "teacher", "admin", "treasurer", "org_support", "other"
]


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ResponseModel(BaseModel):
    model_config = ConfigDict(extra="ignore")


class RecipientInput(RequestModel):
    bank: str | None = None
    account_no: str | None = None
    vietqr_payload: str | None = None

    @model_validator(mode="after")
    def require_one_recipient_form(self) -> RecipientInput:
        has_qr = self.vietqr_payload is not None
        has_manual_fields = self.bank is not None or self.account_no is not None
        if has_qr and has_manual_fields:
            raise ValueError("QR payload and manual recipient fields are mutually exclusive")
        if not has_qr and (self.bank is None or self.account_no is None):
            raise ValueError("Provide either a QR payload or both bank and account number")
        return self


class TransferRiskRequest(RequestModel):
    recipient: RecipientInput
    amount_band: AmountBand
    # PENDING-NEED-CONFIRM-CONTRACT(K07): ID semantics and lifetime require the TV1/TV3 adapter.
    screening_id: str | None = None
    claim_context: dict[str, object] | None = None
    mode: Literal["live", "demo"] = "live"


class NormalizedRecipient(ResponseModel):
    bank_short: str
    account_masked: str


class Contradiction(ResponseModel):
    code: str
    message_vi: str


class OrgNameView(ResponseModel):
    """`official_alternative` / `registry_match`: the bot only shows the org name."""

    org_name: str


class TransferRiskResponse(ResponseModel):
    verdict: Literal["red", "amber", "grey", "green"]
    recommended_action: Literal["cancel", "verify_by_call", "proceed"]
    recipient: NormalizedRecipient
    contradictions: list[Contradiction]
    reason_codes: list[str]
    demo_data_used: bool
    # Optional in the contract; the web page names the org from these, so the bot does too.
    official_alternative: OrgNameView | None = None
    registry_match: OrgNameView | None = None


class ScreeningRequest(RequestModel):
    # PENDING-NEED-CONFIRM-CONTRACT(K08): request fields follow the v0.1 example only.
    guild_hash: str
    channel_hash: str
    message: dict[str, object]
    sender: dict[str, object]
    # PENDING-NEED-CONFIRM-CONTRACT(K08): data scope; None = the server's own Guardian mode.
    mode: Literal["live", "demo"] | None = None


class ScreeningResponse(ResponseModel):
    screening_id: str | None = None
    tier: int = Field(ge=0, le=3)
    risk_score: float | None = None
    contradictions: list[Contradiction] = Field(default_factory=list)
    claim_context: dict[str, object] | None = None
    evidence_candidate: dict[str, object] | None = None
    model_version: str | None = None
    latency_ms: int | None = None


class EvidenceIndicatorInput(RequestModel):
    recipient: RecipientInput


class EvidenceCreateRequest(RequestModel):
    # PENDING-NEED-CONFIRM-CONTRACT(K06): source grants and final evidence payload need approval.
    indicator_input: EvidenceIndicatorInput
    scam_type: ScamType
    source: EvidenceSource
    source_url: str | None = None
    reporter_hash: str | None = None
    screening_id: str | None = None


class EvidenceCreateResponse(ResponseModel):
    evidence_id: UUID
    status: Literal["verified", "unverified", "simulation", "retracted"]
    merged: bool
    distinct_reporters: int = Field(ge=0)


class GroupAnchor(RequestModel):
    role: ClaimedRole
    member_hash: str
    display_name: str | None = Field(default=None, max_length=100)


class DeclaredFundAccount(RequestModel):
    bank: str
    account_no: str


class GroupTrustRequest(RequestModel):
    # PENDING-NEED-CONFIRM-CONTRACT(K09): provisional full-replacement payload.
    anchors: list[GroupAnchor] = Field(max_length=20)
    declared_fund_accounts: list[DeclaredFundAccount] = Field(max_length=10)
    payment_policy: PaymentPolicy
    set_by_hash: str


class GroupTrustAnchorResponse(ResponseModel):
    role: ClaimedRole
    member_hash: str
    display_name: str | None = None


class GroupTrustAccountResponse(ResponseModel):
    account_masked: str
    recipient_key: str


class GroupTrustResponse(ResponseModel):
    guild_hash: str
    payment_policy: PaymentPolicy
    anchors: list[GroupTrustAnchorResponse]
    declared_fund_accounts: list[GroupTrustAccountResponse]
    updated_at: datetime


class HealthResponse(ResponseModel):
    status: str
    app_version: str
    policy_version: str
    contract_version: str
