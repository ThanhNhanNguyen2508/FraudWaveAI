"""Atlas event contract: what Guardians, SafeTransfer, moderators and authorities send in.

Zero-PII by construction (same rules as SafeTransfer): an account arrives only as its
`recipient_key` (HMAC, `rk_` prefix) plus a masked display (`******1234`); a phone only as a
key plus masked display. Message text, raw account numbers and Discord IDs have no field here,
and a raw-looking display is rejected at the door.
"""

import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

IndicatorType = Literal["account", "phone", "domain"]
EventKind = Literal[
    "screening",  # Guardians /v1/screen: a message in a group was tiered 0-3
    "transfer_check",  # SafeTransfer /v1/transfer-risk: a verdict before money moves
    "user_report",  # /report from a member: unverified, never raises risk on its own
    "mod_confirm",  # moderator /confirm: verified evidence
    "public_warning",  # an authority published the indicator (needs source_url)
    "official_account",  # registry: this account IS the org's official account
]
EventSource = Literal["guardians", "safetransfer", "discord_mod", "authority", "registry"]
Verdict = Literal["red", "amber", "grey", "green"]

MASKED_ACCOUNT = re.compile(r"^\*+[0-9]{4}$")
MASKED_PHONE = re.compile(r"^[0-9]{2}\*+[0-9]{2,3}$")
DOMAIN = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")


class Indicator(BaseModel):
    type: IndicatorType
    key: str = Field(description="recipient_key (rk_...) for accounts, ph_... for phones, the domain itself")
    display: str = Field(description="masked account / masked phone / bare domain")
    bank: str | None = None

    @model_validator(mode="after")
    def _privacy(self) -> "Indicator":
        if self.type == "account":
            if not self.key.startswith("rk_"):
                raise ValueError("account key must be a recipient_key (rk_...)")
            if not MASKED_ACCOUNT.match(self.display):
                raise ValueError("account display must be masked (******1234)")
        elif self.type == "phone":
            if not self.key.startswith("ph_"):
                raise ValueError("phone key must be hashed (ph_...)")
            if not MASKED_PHONE.match(self.display):
                raise ValueError("phone display must be masked (09******47)")
        else:
            self.key = self.key.lower().strip()
            self.display = self.key
            if not DOMAIN.match(self.key):
                raise ValueError("domain must be a bare host name")
        return self


class AtlasEvent(BaseModel):
    event_id: str
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    kind: EventKind
    source: EventSource
    indicators: list[Indicator] = Field(min_length=1)
    claimed_org: str | None = None  # org label the sender claimed to be ("EVN-demo")
    claimed_role: str | None = None
    group: str | None = None  # guild_hash label; never a Discord ID
    scam_type: str | None = None
    lure: str | None = None
    tier: int | None = Field(default=None, ge=0, le=3)
    verdict: Verdict | None = None
    reason_codes: list[str] = Field(default_factory=list)
    authority: str | None = None
    source_url: str | None = None
    is_synthetic: bool = True

    @field_validator("ts")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=UTC)

    @model_validator(mode="after")
    def _rules(self) -> "AtlasEvent":
        if self.kind == "public_warning" and not (self.authority and self.source_url):
            raise ValueError("public_warning needs authority and source_url (K05)")
        if self.kind == "official_account" and not self.claimed_org:
            raise ValueError("official_account needs claimed_org")
        return self


class SimCommand(BaseModel):
    action: Literal["start", "stop", "wave", "new_ring", "speed"]
    org: str | None = None
    speed: float | None = Field(default=None, gt=0, le=10)
