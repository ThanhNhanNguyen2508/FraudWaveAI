from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Protocol


class ContractPendingError(RuntimeError):
    def __init__(self, contract_id: str) -> None:
        self.contract_id = contract_id
        super().__init__(f"Required identity adapter is not configured ({contract_id})")


@dataclass(frozen=True)
class MessageIdentity:
    guild_hash: str
    channel_hash: str
    sender_hash: str
    is_anchor: bool


class IdentityProvider(Protocol):
    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity: ...

    def guild_hash(self, guild_id: int) -> str: ...

    def member_hash(self, user_id: int) -> str: ...

    def reporter_hash(self, user_id: int) -> str: ...


class UnconfiguredIdentityProvider:
    # PENDING-NEED-CONFIRM-CONTRACT(K01): use TV3's salted-hash helper; do not invent one here.
    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity:
        raise ContractPendingError("K01/K07/K08")

    def guild_hash(self, guild_id: int) -> str:
        raise ContractPendingError("K01/K09")

    def member_hash(self, user_id: int) -> str:
        raise ContractPendingError("K01/K09")

    def reporter_hash(self, user_id: int) -> str:
        raise ContractPendingError("K01/K06")


class HmacIdentityProvider:
    """Salted HMAC-SHA256 identity provider backed by `FW_IDENTITY_HMAC_KEY`."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("FW_IDENTITY_HMAC_KEY must be at least 32 bytes")
        self._key = key

    @classmethod
    def from_env(cls) -> HmacIdentityProvider | None:
        raw = os.environ.get("FW_IDENTITY_HMAC_KEY", "").strip()
        if not raw:
            return None
        return cls(raw.encode("utf-8"))

    def _digest(self, domain: str, *ids: int) -> str:
        joined = ":".join(str(i) for i in ids)
        msg = f"fw-id:v1:{domain}:{joined}".encode("ascii")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:32]

    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity:
        return MessageIdentity(
            guild_hash="g_" + self._digest("guild", guild_id),
            channel_hash="c_" + self._digest("channel", guild_id, channel_id),
            sender_hash="s_" + self._digest("sender", guild_id, user_id),
            is_anchor=False,
        )

    def guild_hash(self, guild_id: int) -> str:
        return "g_" + self._digest("guild", guild_id)

    def member_hash(self, user_id: int) -> str:
        return "m_" + self._digest("member", user_id)

    def reporter_hash(self, user_id: int) -> str:
        return "r_" + self._digest("reporter", user_id)
