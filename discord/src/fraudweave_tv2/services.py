from __future__ import annotations

from dataclasses import dataclass

import httpx

from fraudweave_tv2.api import ApiClient
from fraudweave_tv2.config import Settings
from fraudweave_tv2.identity import (
    HmacIdentityProvider,
    IdentityProvider,
    UnconfiguredIdentityProvider,
)
from fraudweave_tv2.limits import DuplicateEventGuard, QrRequestGate, SlidingWindowLimiter


@dataclass
class BotServices:
    settings: Settings
    api: ApiClient
    identity: IdentityProvider
    user_limiter: SlidingWindowLimiter
    qr_limiter: SlidingWindowLimiter
    global_limiter: SlidingWindowLimiter
    qr_gate: QrRequestGate
    duplicate_guard: DuplicateEventGuard

    @classmethod
    def create(
        cls,
        settings: Settings,
        *,
        identity: IdentityProvider | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> BotServices:
        return cls(
            settings=settings,
            api=ApiClient(
                settings.api_base_url,
                settings.api_key,
                timeout_seconds=5,
                transport=transport,
            ),
            identity=identity or HmacIdentityProvider.from_env() or UnconfiguredIdentityProvider(),
            user_limiter=SlidingWindowLimiter(10, 60),
            qr_limiter=SlidingWindowLimiter(3, 60),
            global_limiter=SlidingWindowLimiter(60, 60),
            qr_gate=QrRequestGate(max_concurrent=1, max_waiters=4),
            duplicate_guard=DuplicateEventGuard(),
        )
