"""Post NPC messages through the one approved webhook. The URL is a secret: never log it."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import discord

NPC_LABEL = " (mô phỏng)"


class DispatchError(RuntimeError):
    pass


class WebhookDispatcher:
    def __init__(self, webhook: discord.Webhook, *, guild_id: int, channel_id: int) -> None:
        self._webhook = webhook
        self._guild_id = guild_id
        self._channel_id = channel_id

    async def verify(self) -> None:
        """Refuse to send if the webhook does not post into the approved demo channel."""
        try:
            details = await self._webhook.fetch()
        except (discord.HTTPException, discord.NotFound, ValueError):
            raise DispatchError("webhook is not reachable") from None
        if details.guild_id != self._guild_id or details.channel_id != self._channel_id:
            raise DispatchError("webhook points outside the approved demo channel")

    async def send(self, display_name: str, text: str, files: Sequence[Path] = ()) -> int:
        try:
            message = await self._webhook.send(
                text,
                username=f"{display_name}{NPC_LABEL}"[:80],
                files=[discord.File(path) for path in files],
                allowed_mentions=discord.AllowedMentions.none(),
                wait=True,
            )
        except (discord.HTTPException, OSError, ValueError):
            raise DispatchError("NPC message could not be sent") from None
        return message.id
