"""Atlas event contract: what Guardians, SafeTransfer, moderators and authorities send in.

Zero-PII by construction (same rules as SafeTransfer): an account arrives only as its
`recipient_key` (HMAC, `rk_` prefix) plus a masked display (`******1234`); a phone only as a
keyed hash plus a masked display. Message text, raw account numbers and Discord IDs have no field
here, and the free-text fields refuse anything that looks like one.
"""

import re
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator, model_validator

from fraudwave_atlas import dna

IndicatorType = Literal["account", "phone", "domain", "url"]
EventKind = Literal[
    "screening",  # Guardians /v1/screen: a message in a group was tiered 0-3
    "transfer_check",  # SafeTransfer /v1/transfer-risk: a verdict before money moves
    "user_report",  # /report from a member: unverified, never raises risk on its own
    "mod_confirm",  # moderator /confirm: verified evidence
    "public_warning",  # an authority published the indicator (needs source_url)
    "official_account",  # registry: this account IS the org's official account
    "analyst_confirm",  # investigator decisions from the queue (created by Atlas only)
    "analyst_reject",
    "analyst_needs_more",
]
EventSource = Literal["guardians", "safetransfer", "discord_mod", "authority", "registry", "analyst"]
Verdict = Literal["red", "amber", "grey", "green"]
AmountBand = Literal["lt_1m", "1m_10m", "10m_50m", "gt_50m"]

# A verdict that SafeTransfer reached because of this graph must never feed back into it.
NETWORK_REASON = "network_association"

# Shared by everyone, so the bare host says nothing about who is behind a message: a node for
# `t.me` would glue every gang that ever used Telegram. Only the channel (host + path) counts.
PLATFORM_HOSTS = frozenset(
    {
        "t.me",
        "telegram.me",
        "zalo.me",
        "bit.ly",
        "tinyurl.com",
        "facebook.com",
        "fb.com",
        "m.me",
        "drive.google.com",
        "docs.google.com",
        "forms.gle",
        "linktr.ee",
        "tiktok.com",
        "youtube.com",
        "youtu.be",
    }
)

RECIPIENT_KEY = re.compile(r"^rk_[0-9a-f]{32}$")
PHONE_KEY = re.compile(r"^ph_[0-9a-f]{32}$")
MASKED_ACCOUNT = re.compile(r"^\*+[0-9]{4}$")
MASKED_PHONE = re.compile(r"^[0-9]{2}\*+[0-9]{2,3}$")
DOMAIN = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
URL_PATH = re.compile(r"^[A-Za-z0-9._~@+=-]+(/[A-Za-z0-9._~@+=-]+)*$")
EVENT_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
GUILD_HASH = re.compile(r"^g_[A-Za-z0-9_-]{1,62}$")
# 8 or more digits, however they are spaced: an account number, a phone number or a Discord ID.
LONG_DIGITS = re.compile(r"\d(?:[\s.-]?\d){7,}")


def split_url(raw: str) -> tuple[str, str]:
    """`hxxps://www.T[.]me/Chan?x=1` -> (`t.me`, `Chan`). Query, fragment and userinfo are dropped."""
    text = raw.strip().replace("[.]", ".")
    text = re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)
    parts = urlsplit(text if "://" in text else f"//{text}")
    host = (parts.hostname or "").lower().rstrip(".").removeprefix("www.")
    path = parts.path.strip("/")
    # channel names on the big platforms are case-insensitive; a random slug elsewhere is not
    if host in PLATFORM_HOSTS and host not in ("bit.ly", "tinyurl.com", "youtu.be", "forms.gle", "drive.google.com"):
        path = path.lower()
    return host, path


class Indicator(BaseModel):
    type: IndicatorType
    key: str = Field(max_length=200, description="rk_... / ph_... / bare domain / host/path")
    display: str = Field(max_length=200, description="masked account or phone; the domain or url itself")
    bank: str | None = Field(default=None, max_length=32)

    @model_validator(mode="after")
    def _privacy(self) -> "Indicator":
        if self.bank and LONG_DIGITS.search(self.bank):
            raise ValueError("bank must be a bank name")
        if self.type == "account":
            if not RECIPIENT_KEY.match(self.key):
                raise ValueError("account key must be a recipient_key (rk_...)")
            if not MASKED_ACCOUNT.match(self.display):
                raise ValueError("account display must be masked (******1234)")
        elif self.type == "phone":
            if not PHONE_KEY.match(self.key):
                raise ValueError("phone key must be hashed (ph_...)")
            if not MASKED_PHONE.match(self.display):
                raise ValueError("phone display must be masked (09******47)")
        elif self.type == "domain":
            host, path = split_url(self.key)
            if not DOMAIN.match(host) or path:
                raise ValueError("domain must be a bare host name (use type url for a path)")
            self.key = self.display = host
        else:
            host, path = split_url(self.key)
            if not (DOMAIN.match(host) and path and URL_PATH.match(path)):
                raise ValueError("url must be host/path")
            if LONG_DIGITS.search(path):
                raise ValueError("url path must not carry an account or phone number")
            self.key = self.display = f"{host}/{path}"
        return self

    @property
    def node_id(self) -> str:
        return f"{self.type}:{self.key}"

    @property
    def is_platform_root(self) -> bool:
        return self.type == "domain" and self.key in PLATFORM_HOSTS


class AtlasEvent(BaseModel):
    event_id: str
    ts: datetime = Field(default_factory=lambda: datetime.now(UTC))
    kind: EventKind
    source: EventSource
    indicators: list[Indicator] = Field(default_factory=list, max_length=64)
    # Indicators of the message that led to this event, resolved by the server from `join_key`.
    # They are linked to `indicators` and stored; the key itself is not.
    linked: list[Indicator] = Field(default_factory=list, max_length=64)
    # A Guardians screening_id, used once to join an alert with the transfer check that follows.
    join_key: str | None = Field(default=None, max_length=64, exclude=True, repr=False)
    claimed_org: str | None = Field(default=None, max_length=80)  # org label ("EVN-demo")
    claimed_role: str | None = Field(default=None, max_length=40)
    group: str | None = Field(default=None, max_length=80)  # guild_hash label; never a Discord ID
    scam_type: str | None = Field(default=None, max_length=40)
    lure: str | None = Field(default=None, max_length=120)
    tier: int | None = Field(default=None, ge=0, le=3)
    verdict: Verdict | None = None
    amount_band: AmountBand | None = None  # the band only, never the amount
    reason_codes: list[str] = Field(default_factory=list, max_length=16)
    authority: str | None = Field(default=None, max_length=160)
    source_url: str | None = Field(default=None, max_length=500)
    is_synthetic: bool = True
    analyst: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{2,24}$")  # a pseudonym
    reason: str | None = Field(default=None, max_length=200)
    lead_id: str | None = Field(default=None, max_length=240)
    lead_type: str | None = Field(default=None, max_length=24)
    # keyed MinHash of the message's script (see dna.py); never the text
    script_sig: str | None = Field(default=None, max_length=344, repr=False)

    @field_validator("script_sig")
    @classmethod
    def _signature(cls, v: str | None) -> str | None:
        if v is not None:
            dna.decode(v)
        return v

    @field_validator("event_id")
    @classmethod
    def _plain_id(cls, v: str) -> str:
        if not EVENT_ID.match(v):
            raise ValueError("event_id must be letters, digits, '_', '.', ':' or '-'")
        return v

    @field_validator("ts")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=UTC)

    @field_validator("claimed_org", "claimed_role", "scam_type", "lure", "authority", "reason")
    @classmethod
    def _no_numbers(cls, v: str | None) -> str | None:
        if v is not None and LONG_DIGITS.search(v):
            raise ValueError("text fields must not carry account, phone or user numbers")
        return v

    @field_validator("group")
    @classmethod
    def _group_label(cls, v: str | None) -> str | None:
        # a guild hash is hex and may hold long digit runs by chance; a raw Discord ID never has "g_"
        if v is not None and not GUILD_HASH.match(v) and LONG_DIGITS.search(v):
            raise ValueError("group must be a label or a guild hash, never a Discord ID")
        return v

    @field_validator("reason_codes")
    @classmethod
    def _codes(cls, v: list[str]) -> list[str]:
        if any(len(c) > 48 or LONG_DIGITS.search(c) for c in v):
            raise ValueError("reason_codes must be short codes")
        return v

    @field_validator("source_url")
    @classmethod
    def _web_link(cls, v: str | None) -> str | None:
        if v is not None and urlsplit(v).scheme not in ("http", "https"):
            raise ValueError("source_url must be http(s)")
        return v

    @model_validator(mode="after")
    def _rules(self) -> "AtlasEvent":
        self.indicators = [i for i in self.indicators if not i.is_platform_root]
        self.linked = [i for i in self.linked if not i.is_platform_root]
        decision = self.kind.startswith("analyst_")
        if decision and not (self.analyst and self.lead_id and self.lead_type and self.source == "analyst"):
            raise ValueError("an analyst decision needs analyst, lead_id and lead_type")
        if not self.indicators and not decision:
            raise ValueError("no usable indicator: a platform domain alone identifies nobody")
        if self.kind == "public_warning" and not (self.authority and self.source_url):
            raise ValueError("public_warning needs authority and source_url (K05)")
        if self.kind == "official_account" and not self.claimed_org:
            raise ValueError("official_account needs claimed_org")
        return self


class ChatQuestion(BaseModel):
    """A question to the assistant. Parsed in memory; never stored or logged."""

    text: str = Field(min_length=1, max_length=1000, repr=False)
    role: Literal["citizen", "investigator"] = "citizen"


class Decision(BaseModel):
    lead_id: str = Field(min_length=3, max_length=240)
    decision: Literal["confirm", "reject", "needs_more"]
    analyst: str = Field(pattern=r"^[A-Za-z0-9_-]{2,24}$")
    reason: str = Field(default="", max_length=200)

    @field_validator("reason")
    @classmethod
    def _no_numbers(cls, v: str) -> str:
        if LONG_DIGITS.search(v):
            raise ValueError("do not write account or phone numbers in the reason")
        return v


class SimCommand(BaseModel):
    action: Literal["start", "stop", "wave", "new_ring", "speed"]
    org: str | None = None
    speed: float | None = Field(default=None, gt=0, le=10)


class LookupQuery(BaseModel):
    """Public lookup. A POST body, so an account number never lands in an access log."""

    q: str = Field(min_length=3, max_length=200)


class SearchQuery(BaseModel):
    q: str = Field(min_length=1, max_length=80)


class CaseRef(BaseModel):
    case_id: str = Field(min_length=1, max_length=64)


class LabMessage(BaseModel):
    """Case Lab input. The text is parsed in memory and never stored or logged."""

    text: str = Field(min_length=1, max_length=2000, repr=False)
    case_id: str | None = Field(default=None, max_length=64)
    include_claim: bool = False
