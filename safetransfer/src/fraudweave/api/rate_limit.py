"""Per-client rate limit (contract v0.1 s7): 60 requests/minute per API key (T-25).

A sliding-window log kept in process memory. The demo runs one uvicorn worker, so one process
sees every request; with several workers each would count separately (limit x workers).
Only authenticated clients are tracked, so memory is bounded by the configured API keys.
Anonymous visitors (the web page, T-23) are not bounded by configuration, so a limiter can be
given `max_clients`: expired buckets are swept at most once per window, and when the table is
still full a new visitor is refused instead of growing memory.
"""

import math
import time
from collections import deque
from collections.abc import Callable
from threading import Lock

RATE_LIMIT_PER_MINUTE = 60
WINDOW_SECONDS = 60.0
# OpenAPI description of the header on 429 responses, shared by every limited route.
RETRY_AFTER_OPENAPI_HEADER = {
    "description": "Whole seconds to wait before retrying (contract s7)",
    "schema": {"type": "integer", "minimum": 1},
}


class RateLimiter:
    """Allow at most `limit` requests per client within any `window_seconds` interval."""

    def __init__(
        self,
        limit: int = RATE_LIMIT_PER_MINUTE,
        window_seconds: float = WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        max_clients: int | None = None,
    ) -> None:
        if limit < 1 or window_seconds <= 0 or (max_clients is not None and max_clients < 1):
            raise ValueError("limit and max_clients must be >= 1 and window_seconds > 0")
        self._max_clients = max_clients
        self._last_sweep = float("-inf")
        self._limit = limit
        self._window = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = Lock()

    def acquire(self, client: str) -> int | None:
        """Record one request; return None if allowed, else whole seconds to wait (>= 1).

        Rejected requests are not recorded, so a client that keeps retrying is let back in as
        soon as its oldest accepted request leaves the window.
        """
        with self._lock:
            # Read the clock under the lock so each deque stays sorted for the eviction loop.
            now = self._clock()
            if self._max_clients is not None and client not in self._hits:
                self._sweep(now)
                if len(self._hits) >= self._max_clients:
                    return max(1, math.ceil(self._window))  # table full: refuse, do not grow
            hits = self._hits.setdefault(client, deque())
            while hits and hits[0] <= now - self._window:
                hits.popleft()
            if len(hits) < self._limit:
                hits.append(now)
                return None
            # max() guards float error only: never tell a client to retry in 0 seconds.
            return max(1, math.ceil(hits[0] + self._window - now))

    def _sweep(self, now: float) -> None:
        """Drop buckets whose every hit has left the window (call with the lock held)."""
        if now - self._last_sweep < self._window:
            return
        self._last_sweep = now
        for client in [
            c for c, hits in self._hits.items() if not hits or hits[-1] <= now - self._window
        ]:
            del self._hits[client]

    def tracked_clients(self) -> int:
        with self._lock:
            return len(self._hits)


DECODES_PER_CLIENT = 1  # D-054: QR decodes one client may have accepted or waiting at once
BUSY_RETRY_AFTER_S = 3  # about the time budget of the decode that is in the way


class ConcurrencyGate:
    """At most `limit` requests per client in flight at once; a client is its configured name.

    Keys are client names ("web", "simulator"), never the secret API key. Everything runs on one
    event loop with no await between the check and the update, so the counters need no lock; it
    belongs to one event loop and is not thread-safe, and each process has its own (so
    `uvicorn --workers N` allows N places per client). The
    caller must `leave` in a `finally`, so the place is freed on success, error, timeout and
    cancellation alike.
    """

    def __init__(self, limit: int = DECODES_PER_CLIENT) -> None:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        self._limit = limit
        self._active: dict[str, int] = {}

    def try_enter(self, client: str) -> bool:
        count = self._active.get(client, 0)
        if count >= self._limit:
            return False
        self._active[client] = count + 1
        return True

    def leave(self, client: str) -> None:
        count = self._active.get(client, 0)
        if count <= 1:
            self._active.pop(client, None)
        else:
            self._active[client] = count - 1

    def active(self, client: str) -> int:
        return self._active.get(client, 0)
