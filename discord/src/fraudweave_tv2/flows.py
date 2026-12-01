from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from fraudweave_tv2.contracts import (
    EvidenceCreateRequest,
    EvidenceIndicatorInput,
    GroupAnchor,
    GroupTrustRequest,
    RecipientInput,
)
from fraudweave_tv2.identity import ContractPendingError, IdentityProvider

_HASH_PATTERNS = {
    "g": re.compile(r"^g_[A-Za-z0-9_-]{1,62}$"),
    "m": re.compile(r"^m_[A-Za-z0-9_-]{1,62}$"),
    "r": re.compile(r"^r_[A-Za-z0-9_-]{1,62}$"),
}
_ALLOWED_ROLES = {
    "org_staff",
    "bank_staff",
    "police",
    "teacher",
    "admin",
    "treasurer",
    "org_support",
    "other",
}


class SafeTransferHandoff:
    def __init__(self, web_check_url: str | None) -> None:
        self._url = web_check_url

    def build_url(self, screening_id: str | None = None) -> str:
        if self._url is None:
            raise ValueError("SafeTransfer Web Check URL is not configured")
        try:
            parsed = urlsplit(self._url)
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError:
            raise ValueError("SafeTransfer Web Check URL is invalid") from None
        if (
            parsed.scheme not in {"https", "http"}
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "SafeTransfer Web Check URL must not contain credentials or parameters"
            )
        if parsed.scheme != "https" and hostname not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError("SafeTransfer Web Check URL must use HTTPS outside localhost")
        if screening_id is not None:
            # PENDING-NEED-CONFIRM-CONTRACT(K10): do not put screening IDs in a URL yet.
            raise ContractPendingError("K07/K10")
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def build_user_report(
    bank: str,
    account_no: str,
    scam_type: str,
) -> EvidenceCreateRequest:
    return EvidenceCreateRequest(
        indicator_input=EvidenceIndicatorInput(
            recipient=RecipientInput(bank=bank, account_no=account_no)
        ),
        scam_type=scam_type,
        source="user_report",
    )


def build_moderator_confirmation(
    bank: str,
    account_no: str,
    scam_type: str,
    reporter_hash: str,
) -> EvidenceCreateRequest:
    _require_hash("r", reporter_hash)
    return EvidenceCreateRequest(
        indicator_input=EvidenceIndicatorInput(
            recipient=RecipientInput(bank=bank, account_no=account_no)
        ),
        scam_type=scam_type,
        source="mod_confirmed",
        reporter_hash=reporter_hash,
    )


def build_group_trust_request(
    *,
    guild_id: int,
    actor_id: int,
    anchors: list[tuple[int, str]],
    declared_fund_accounts: list[tuple[str, str]],
    payment_policy: str,
    identity: IdentityProvider,
) -> tuple[str, GroupTrustRequest]:
    if len(anchors) > 20 or len(declared_fund_accounts) > 10:
        raise ValueError("Group Trust exceeds the provisional contract limits")
    guild_hash = _require_hash("g", identity.guild_hash(guild_id))
    set_by_hash = _require_hash("m", identity.member_hash(actor_id))
    hashed_anchors: list[GroupAnchor] = []
    for member_id, role in anchors:
        if role not in _ALLOWED_ROLES:
            raise ValueError("Unsupported anchor role")
        hashed_anchors.append(
            GroupAnchor(
                member_hash=_require_hash("m", identity.member_hash(member_id)),
                role=role,
            )
        )
    request = GroupTrustRequest(
        anchors=hashed_anchors,
        declared_fund_accounts=[
            {"bank": bank, "account_no": account_no} for bank, account_no in declared_fund_accounts
        ],
        payment_policy=payment_policy,
        set_by_hash=set_by_hash,
    )
    return guild_hash, request


def _require_hash(prefix: str, value: str) -> str:
    if not _HASH_PATTERNS[prefix].fullmatch(value):
        raise ContractPendingError(f"K01 invalid {prefix}_ hash")
    return value
