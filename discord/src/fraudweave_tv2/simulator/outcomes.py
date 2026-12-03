"""What really happened when the bot screened an NPC message, keyed by Discord message ID."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class ScreenOutcome:
    """`ok` carries a real Guardian response. Every other status means "not assessed"."""

    status: Literal["ok", "error", "not_received"]
    tier: int | None = None
    codes: tuple[str, ...] = ()
    screening_id: str | None = None
    error: str | None = None
    scope: str | None = None  # "demo": synthetic data scope; "server": the server's own mode


NOT_RECEIVED = ScreenOutcome("not_received")


class OutcomeBoard:
    def __init__(self, max_items: int = 200) -> None:
        self._max_items = max_items
        self._items: OrderedDict[int, asyncio.Future[ScreenOutcome]] = OrderedDict()

    def _future(self, message_id: int) -> asyncio.Future[ScreenOutcome]:
        future = self._items.get(message_id)
        if future is None:
            future = asyncio.get_running_loop().create_future()
            self._items[message_id] = future
            while len(self._items) > self._max_items:
                self._items.popitem(last=False)
        return future

    def record(self, message_id: int, outcome: ScreenOutcome) -> None:
        future = self._future(message_id)
        if not future.done():
            future.set_result(outcome)

    async def wait(self, message_id: int, timeout: float) -> ScreenOutcome:
        # The gateway event may arrive before or after the webhook call returns the ID.
        try:
            return await asyncio.wait_for(asyncio.shield(self._future(message_id)), timeout)
        except TimeoutError:
            return NOT_RECEIVED
