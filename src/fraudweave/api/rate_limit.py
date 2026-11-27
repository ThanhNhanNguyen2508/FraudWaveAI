"""Per-client rate limit (contract v0.1 s7): 60 requests/minute per API key (T-25).

A sliding-window log kept in process memory. The demo runs one uvicorn worker, so one process
sees every request; with several workers each would count separately (limit x workers).
Only authenticated clients are tracked, so memory is bounded by the configured API keys.
"""

import math
import time
from collections import deque
from collections.abc import Callable
from threading import Lock

RATE_LIMIT_PER_MINUTE = 60
WINDOW_SECONDS = 60.0


class RateLimiter:
    """Allow at most `limit` requests per client within any `window_seconds` interval."""

    def __init__(
        self,
        limit: int = RATE_LIMIT_PER_MINUTE,
        window_seconds: float = WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit must be >= 1 and window_seconds > 0")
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
            hits = self._hits.setdefault(client, deque())
            while hits and hits[0] <= now - self._window:
                hits.popleft()
            if len(hits) < self._limit:
                hits.append(now)
                return None
            # max() guards float error only: never tell a client to retry in 0 seconds.
            return max(1, math.ceil(hits[0] + self._window - now))
