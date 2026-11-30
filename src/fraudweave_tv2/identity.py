from __future__ import annotations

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
