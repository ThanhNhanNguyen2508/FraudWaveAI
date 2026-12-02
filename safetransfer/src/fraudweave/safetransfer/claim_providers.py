"""Claim providers (T-18): turn what the payee claims into facts the policy can use.

A claim comes from `claim_context` (typed by the user, `user_declared`) or from a `screening_id`
(cached Guardian context, K07 stub). Resolving an org is exact match after `normalize_text`
(SPEC 4.1, D-020): a claim that matches nothing is `unresolved` (amber, `org_not_in_registry`),
never guessed. Nothing here reads message text or logs a claim.

Live/demo isolation (T-22a, D-061): in `mode=live` a synthetic org or group does not exist for
the claim, so demo data can never back a live verdict; `mode=demo` sees both. `mode` has no
default here on purpose: a caller that forgets it fails instead of silently mixing the two.
"""

import threading
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Protocol

from sqlalchemy.orm import Session

from fraudweave.common.contracts import ClaimContext, ClaimedRole, ClaimSource, Mode
from fraudweave.registry.repository import (
    GroupTrust,
    OrgRecord,
    find_org_by_claim,
    get_group_trust,
    get_org,
)
from fraudweave.safetransfer.policy import GroupClaim, OrgClaim, ScreeningState

SCREENING_TTL = timedelta(minutes=30)  # contract s7: screening cache lives 30 minutes
# 600 screens/min for one client x 30 min TTL is about 18k live entries; a bound keeps memory
# finite. The bound is shared by every client and both modes: under heavier load the oldest ids are
# evicted early and read as `screening_expired` (a lost claim, never a better verdict).
MAX_SCREENING_ENTRIES = 20_000


@dataclass(frozen=True, slots=True)
class ResolvedClaim:
    org: OrgRecord | None  # set only when org_claim == "resolved"
    org_claim: OrgClaim
    group: GroupTrust | None  # set only when the guild ran /setup
    group_claim: GroupClaim
    claimed_role: ClaimedRole | None
    source: ClaimSource | None  # None when there is no claim at all
    # absent: no screening_id; valid: the cache returned a context; invalid: an id was sent but
    # could not be used (unknown, expired, other mode, evicted or malformed). The policy turns
    # `invalid` into the `screening_expired` reason and keeps it from reaching rule 5b (SPEC 4b).
    screening_state: ScreeningState = "absent"


NO_CLAIM = ResolvedClaim(
    org=None, org_claim="none", group=None, group_claim="none", claimed_role=None, source=None
)


class ScreeningLookup(Protocol):
    """Reads the claim context Guardian cached under a `screening_id`.

    `mode` is required (N2, D-081): an entry cached for one mode does not exist for the other.
    """

    def get(self, screening_id: str, now: datetime, *, mode: Mode) -> ClaimContext | None: ...


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    expires_at: datetime
    mode: Mode
    context: ClaimContext


# The app exposes one shared instance at `app.state.screening_cache` for TV1's Guardian writer
# (T-31, D-095); `put` is still the internal TV3 surface, and the writer contract is K07 PENDING.
# PENDING-NEED-CONFIRM-CONTRACT(K07): in-memory screening cache stub until TV1 confirms writes
class InMemoryScreeningCache:
    """A 30-minute in-memory cache (contract s7); the stand-in for TV1's screening cache.

    Lifecycle (D-081): the TTL runs from `put` and a read never extends it; an unknown, expired
    or other-mode id returns None, so no stale or cross-mode context is ever used. Contexts are
    copied in and out so a caller cannot change what is stored under an id.

    Thread-safe (T-31, X8): one lock guards `_items`, which is only ever mutated in place. Bounded:
    at most `max_entries` live entries; the oldest are evicted first.
    """

    def __init__(
        self, ttl: timedelta = SCREENING_TTL, max_entries: int = MAX_SCREENING_ENTRIES
    ) -> None:
        if ttl <= timedelta(0):
            raise ValueError("ttl must be positive")
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        self._ttl = ttl
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._items: dict[str, _CacheEntry] = {}  # insertion order = oldest first

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def put(self, screening_id: str, context: ClaimContext, now: datetime, *, mode: Mode) -> None:
        entry = _CacheEntry(
            expires_at=now + self._ttl, mode=mode, context=context.model_copy(deep=True)
        )
        with self._lock:
            # Re-putting replaces the entry and makes it the newest.
            self._items.pop(screening_id, None)
            # The TTL is constant, so expiry follows insertion order: drop expired from the front.
            # Correctness does not depend on this; `get` still checks expiry itself.
            while self._items:
                oldest_id = next(iter(self._items))
                if now < self._items[oldest_id].expires_at:
                    break
                del self._items[oldest_id]
            # Evicting a live entry is safe: its id then reads as unknown (`screening_expired`), so
            # the verdict rests only on what the caller declared, never on the evicted context.
            while len(self._items) >= self._max_entries:
                del self._items[next(iter(self._items))]
            self._items[screening_id] = entry

    def get(self, screening_id: str, now: datetime, *, mode: Mode) -> ClaimContext | None:
        with self._lock:
            entry = self._items.get(screening_id)
            if entry is None:
                return None
            if now >= entry.expires_at:
                del self._items[screening_id]
                return None
            if entry.mode != mode:
                # Treated as unknown, but left in place: a request in the other mode must not be
                # able to evict an entry that is still valid for its own mode.
                return None
            stored = entry.context
        return stored.model_copy(deep=True)


def _has_text(value: str | None) -> bool:
    return bool(value and value.strip())


def _resolve_org(
    session: Session, context: ClaimContext, *, include_synthetic: bool
) -> tuple[OrgClaim, OrgRecord | None]:
    # SPEC 4.1: a known claimed_org_id wins; otherwise the raw text is matched exactly.
    if _has_text(context.claimed_org_id):
        org = get_org(
            session,
            context.claimed_org_id.strip(),  # type: ignore[union-attr]
            include_synthetic=include_synthetic,
        )
        if org is not None:
            return "resolved", org
    if _has_text(context.claimed_org_raw):
        org = find_org_by_claim(
            session, context.claimed_org_raw, include_synthetic=include_synthetic
        )
        return ("resolved", org) if org is not None else ("unresolved", None)
    if _has_text(context.claimed_org_id):
        return "unresolved", None  # an id that is not in the registry, and no text to fall back on
    return "none", None


def resolve_declared_claim(session: Session, context: ClaimContext, *, mode: Mode) -> ResolvedClaim:
    """Resolve one ClaimContext (user declared, or read from the screening cache)."""
    include_synthetic = mode == "demo"
    org_claim, org = _resolve_org(session, context, include_synthetic=include_synthetic)
    group = get_group_trust(session, context.guild_hash, include_synthetic=include_synthetic)
    group_claim: GroupClaim = "none"
    if group is not None:
        group_claim = (
            "declared_accounts_only" if group.payment_policy == "declared_accounts_only" else "open"
        )
    if org_claim == "none" and group is None and context.claimed_role is None:
        return NO_CLAIM  # a context that claims nothing is the same as no context
    return ResolvedClaim(
        org=org,
        org_claim=org_claim,
        group=group,
        group_claim=group_claim,
        claimed_role=context.claimed_role,
        source=context.source,
    )


def resolve_claim(
    session: Session,
    *,
    claim_context: ClaimContext | None,
    screening_id: str | None,
    screening: ScreeningLookup,
    now: datetime,
    mode: Mode,
) -> ResolvedClaim:
    """`screening_id` wins over `claim_context`; an unknown or expired id is ignored.

    A usable id (`valid`) wins over the request's own claim, even when that claim would match
    (P5). An id that cannot be used (`invalid`) is dropped: no error, the policy adds
    `screening_expired`, and the request's own `claim_context` (if any) is used as if the id were
    absent (P6). No or blank id is `absent`.
    """
    state: ScreeningState = "absent"
    if _has_text(screening_id):
        cached = screening.get(screening_id.strip(), now, mode=mode)  # type: ignore[union-attr]
        if cached is not None:
            return replace(
                resolve_declared_claim(session, cached, mode=mode), screening_state="valid"
            )
        state = "invalid"
    resolved = (
        resolve_declared_claim(session, claim_context, mode=mode) if claim_context else NO_CLAIM
    )
    return resolved if state == "absent" else replace(resolved, screening_state=state)
