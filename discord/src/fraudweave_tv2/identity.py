from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fraudweave_tv2.identity_hashes import (
    channel_hash,
    guild_hash,
    member_hash,
    reporter_hash,
)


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

    def member_hash(self, guild_id: int, user_id: int) -> str: ...

    def reporter_hash(self, user_id: int) -> str: ...


class HmacIdentityProvider:
    def __init__(self, key: bytes) -> None:
        self._key = key

    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity:
        return MessageIdentity(
            guild_hash=guild_hash(guild_id, self._key),
            channel_hash=channel_hash(guild_id, channel_id, self._key),
            sender_hash=member_hash(guild_id, user_id, self._key),
            is_anchor=False,
        )

    def guild_hash(self, guild_id: int) -> str:
        return guild_hash(guild_id, self._key)

    def member_hash(self, guild_id: int, user_id: int) -> str:
        return member_hash(guild_id, user_id, self._key)

    def reporter_hash(self, user_id: int) -> str:
        return reporter_hash(user_id, self._key)


class UnconfiguredIdentityProvider:
    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity:
        raise ContractPendingError("K01/K07/K08")

    def guild_hash(self, guild_id: int) -> str:
        raise ContractPendingError("K01/K09")

    def member_hash(self, guild_id: int, user_id: int) -> str:
        raise ContractPendingError("K01/K09")

    def reporter_hash(self, user_id: int) -> str:
        raise ContractPendingError("K01/K06")
