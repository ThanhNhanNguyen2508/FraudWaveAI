"""Request and response models of the web page's own API (T-23, D-064).

These are NOT part of the integration contract: `/web/api` is private to the page, outside
`/v1` and outside the OpenAPI document. Keeping them here (not in `common/contracts.py`) means the
contract models and fixtures stay exactly as TV1 and TV2 know them.
"""

from typing import Literal

from pydantic import Field

from fraudweave.common.contracts import (
    AmountBand,
    ClaimedRole,
    RecipientInput,
    RequestModel,
    ResponseModel,
    TransferRiskResponse,
)

GUILD_PATTERN = r"^g_[A-Za-z0-9_-]{1,62}$"
# TV1's Guardian makes ids as "scr_" + secrets.token_urlsafe(16) = "scr_" + 22 base64url characters
# (D-095 Q2). Keep in step with SID_PATTERN in web/safetransfer-check/app.js (a test compares them).
# K07 is still pending: this format is TV1's current behaviour, not a frozen contract.
SCREENING_ID_PATTERN = r"^scr_[A-Za-z0-9_-]{22}$"


class WebCheckRequest(RequestModel):
    """What the form sends. There is no `mode` field: the server decides it (D-062)."""

    recipient: RecipientInput
    amount_band: AmountBand
    claimed_org_raw: str | None = Field(default=None, max_length=100)
    claimed_role: ClaimedRole | None = None
    guild_hash: str | None = Field(default=None, pattern=GUILD_PATTERN)  # demo groups only
    # From the page URL fragment (T-29). Not a credential and no proof the payee is trustworthy.
    # PENDING-NEED-CONFIRM-CONTRACT(K10): #sid= fragment handoff follows D-095 Q6 until TV2 confirms
    screening_id: str | None = Field(default=None, pattern=SCREENING_ID_PATTERN)


class WebOrgLabel(ResponseModel):
    """The org a check resolved, labelled per org so the page can say which one is demo data."""

    org_id: str
    name: str
    is_synthetic: bool


class WebCheckResponse(ResponseModel):
    environment: Literal["demo", "live"]
    result: TransferRiskResponse
    verdict_label_vi: str
    action_label_vi: str
    reason_messages_vi: dict[str, str]
    claimed_org: WebOrgLabel | None = None


class WebBank(ResponseModel):
    short_name: str
    name: str


class WebDemoGroup(ResponseModel):
    guild_hash: str
    label: str


class WebPreset(ResponseModel):
    """A demo-only shortcut that fills the form with one golden case."""

    id: str
    label: str
    bank: str
    account_no: str
    amount_band: AmountBand
    claimed_role: ClaimedRole
    guild_hash: str


class WebConfig(ResponseModel):
    environment: Literal["demo", "live"]
    banks: list[WebBank]
    demo_groups: list[WebDemoGroup]
    presets: list[WebPreset]


class WebOrgSuggestion(ResponseModel):
    org_id: str
    name: str
    is_synthetic: bool


class WebOrgSuggestions(ResponseModel):
    orgs: list[WebOrgSuggestion]
