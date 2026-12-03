"""One active scenario session per bot process, expiring after inactivity."""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from fraudweave_tv2.simulator.loader import Scenario
from fraudweave_tv2.simulator.outcomes import ScreenOutcome


@dataclass
class Session:
    scenario: Scenario
    owner_id: int
    last_activity: float
    id: str = field(default_factory=lambda: secrets.token_hex(4))
    index: int = 0
    outcomes: dict[str, ScreenOutcome] = field(default_factory=dict)
    attachments: dict[str, tuple[str, ...]] = field(default_factory=dict)
    task: asyncio.Task[None] | None = None

    @property
    def running(self) -> bool:
        return self.task is not None and not self.task.done()


class SessionManager:
    def __init__(
        self, timeout_seconds: float, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._timeout = timeout_seconds
        self._clock = clock
        self._session: Session | None = None

    def current(self) -> Session | None:
        session = self._session
        if session is None:
            return None
        if not session.running and self._clock() - session.last_activity >= self._timeout:
            self._session = None
        return self._session

    def start(self, scenario: Scenario, owner_id: int) -> Session | None:
        if self.current() is not None:
            return None
        self._session = Session(scenario, owner_id, self._clock())
        return self._session

    def touch(self, session: Session) -> None:
        session.last_activity = self._clock()

    def close(self, session: Session) -> None:
        """Release the slot and cancel a run in progress (not the caller's own task)."""
        if self._session is session:
            self._session = None
        task = session.task
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()
