"""Writing Guardian's claim context into TV3's screening cache (K07, D-081).

SafeTransfer reads the cache through `ScreeningLookup.get(screening_id, now)`; Guardian writes
through the matching `put(screening_id, context, now)`. TV3's `InMemoryScreeningCache` already
has both methods, so inside one app process (K11, one worker) the same object is shared: see
`docs/tv3-integration.md`.

The ID is opaque and unguessable (128 random bits, D-081(2)); it carries no information, is not a
credential and is not bound to the person who clicks the button.
"""

import secrets
from datetime import datetime
from typing import Protocol

from fraudweave.common.contracts import ClaimContext

SCREENING_PREFIX = "scr_"


class ScreeningWriter(Protocol):
    def put(self, screening_id: str, context: ClaimContext, now: datetime) -> None: ...


def new_screening_id() -> str:
    return SCREENING_PREFIX + secrets.token_urlsafe(16)  # 16 bytes -> 22 base64url characters
