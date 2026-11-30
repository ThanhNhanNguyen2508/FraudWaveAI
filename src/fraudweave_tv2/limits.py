from __future__ import annotations

import asyncio
import time
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager


class SlidingWindowLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit < 1 or window_seconds <= 0 or max_keys < 1:
            raise ValueError("Rate-limit settings must be positive")
        self._limit = limit
        self._window = window_seconds
        self._max_keys = max_keys
        self._clock = clock
        self._buckets: OrderedDict[int | str, deque[float]] = OrderedDict()

    def consume(self, key: int | str) -> tuple[bool, int]:
        now = self._clock()
        cutoff = now - self._window
        bucket = self._buckets.get(key)
        if bucket is not None:
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                del self._buckets[key]
                bucket = None
        if bucket is None:
            if len(self._buckets) >= self._max_keys:
                self._prune(now)
            if len(self._buckets) >= self._max_keys:
                return False, max(1, int(self._window))
            bucket = deque()
            self._buckets[key] = bucket
        if len(bucket) >= self._limit:
            return False, max(1, int(bucket[0] + self._window - now + 0.999))
        bucket.append(now)
        self._buckets.move_to_end(key)
        return True, 0

    def _prune(self, now: float) -> None:
        cutoff = now - self._window
        expired = [
            key
            for key, timestamps in self._buckets.items()
            if not timestamps or timestamps[-1] <= cutoff
        ]
        for key in expired:
            del self._buckets[key]


class DuplicateEventGuard:
    def __init__(
        self,
        ttl_seconds: float = 600,
        max_keys: int = 20_000,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0 or max_keys < 1:
            raise ValueError("Duplicate guard settings must be positive")
        self._ttl = ttl_seconds
        self._max_keys = max_keys
        self._clock = clock
        self._seen: OrderedDict[int, float] = OrderedDict()

    def first_seen(self, event_id: int) -> bool:
        now = self._clock()
        self._prune(now)
        if event_id in self._seen:
            return False
        if len(self._seen) >= self._max_keys:
            return False
        self._seen[event_id] = now
        return True

    def _prune(self, now: float) -> None:
        cutoff = now - self._ttl
        while self._seen:
            _, inserted_at = next(iter(self._seen.items()))
            if inserted_at > cutoff:
                break
            self._seen.popitem(last=False)


class QrQueueFull(RuntimeError):
    pass


class QrRequestGate:
    def __init__(self, *, max_concurrent: int = 1, max_waiters: int = 4) -> None:
        if max_concurrent < 1 or max_waiters < 0:
            raise ValueError("QR concurrency settings are invalid")
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._lock = asyncio.Lock()
        self._capacity = max_concurrent + max_waiters
        self._in_flight = 0

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        async with self._lock:
            if self._in_flight >= self._capacity:
                raise QrQueueFull("QR queue is full")
            self._in_flight += 1
        acquired = False
        try:
            await self._semaphore.acquire()
            acquired = True
            yield
        finally:
            if acquired:
                self._semaphore.release()
            async with self._lock:
                self._in_flight -= 1
