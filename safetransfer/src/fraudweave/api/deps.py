"""FastAPI dependencies (T-19, T-25): settings, API key auth, rate limit and the lazy service.

Everything that needs the environment is built on first use, not at import or startup, so the
app (and `scripts/export_openapi.py`) can be created without DATABASE_URL or secrets. A missing
setting then fails the request with a 500 (fail closed), never with a verdict.
"""

from threading import Lock
from typing import Any

from fastapi import Depends, FastAPI, Request
from fastapi.security import APIKeyHeader
from sqlalchemy import Engine

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.qr_decoder import QrDecoder
from fraudweave.api.rate_limit import ConcurrencyGate, RateLimiter
from fraudweave.config import Settings, client_for_key
from fraudweave.evidence.ingestion import EvidenceIngestionService
from fraudweave.integrations.atlas import AtlasNetwork
from fraudweave.registry.service import GroupTrustService, OrgRegistryService
from fraudweave.safetransfer.account_lookup import (
    AccountLookup,
    MockAccountLookup,
    build_account_lookup,
)
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock, mock_lookup_entries
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_engine, make_session_factory

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
STATEMENT_TIMEOUT_MS = 2000  # a verdict query that takes longer is a failure (503), not a wait


def init_app_state(
    app: FastAPI,
    settings: Settings | None,
    service: TransferRiskService | None,
    rate_limiter: RateLimiter | None = None,
    qr_rate_limiter: RateLimiter | None = None,
    qr_decoder: QrDecoder | None = None,
    evidence_service: EvidenceIngestionService | None = None,
    group_trust_service: GroupTrustService | None = None,
    registry_service: OrgRegistryService | None = None,
    screening_cache: InMemoryScreeningCache | None = None,
    account_lookup: AccountLookup | None = None,
) -> None:
    """Prepare the per-app state; `settings`, `service` and the limiters are injected by tests.

    `app.state.screening_cache` is the one screening cache of the app: Guardian's `/v1/screen`
    writes to it and `transfer-risk` reads it (T-31, D-095 Q2, X3). An injected `service` brings
    its own lookup and is left as is.
    """
    app.state.lock = Lock()
    app.state.rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter()
    # QR decoding has its own budget (D-054): one check is a decode plus a transfer-risk call, and
    # sharing one bucket would halve the number of checks a client can make.
    app.state.qr_rate_limiter = qr_rate_limiter if qr_rate_limiter is not None else RateLimiter()
    app.state.qr_decoder = qr_decoder  # built on first use when not injected
    app.state.qr_gate = ConcurrencyGate()  # one QR decode per client at a time (D-054)
    app.state.settings = settings
    app.state.service = service
    app.state.evidence_service = evidence_service
    app.state.group_trust_service = group_trust_service
    app.state.registry_service = registry_service
    app.state.screening_cache = (
        screening_cache if screening_cache is not None else InMemoryScreeningCache()
    )
    app.state.account_lookup = account_lookup  # built on first use; only /web calls it (T-42)
    app.state.synthetic_lookup = None  # the synthetic-scope provider of /web, built on first use
    app.state.engine = None
    app.state.web = None  # limiters of the web page, built on first use (T-23)


def dispose_app_state(app: FastAPI) -> None:
    engine = getattr(app.state, "engine", None)
    if engine is not None:
        engine.dispose()


def get_settings(request: Request) -> Settings:
    state = request.app.state
    with state.lock:
        if state.settings is None:
            state.settings = Settings.from_env()
        return state.settings


def require_api_key(request: Request, presented: str | None = Depends(_api_key_header)) -> str:
    """Return the calling client's name, or raise 401. The key itself is never logged."""
    client = client_for_key(get_settings(request).api_keys, presented)
    if client is None:
        raise ApiError(401, ErrorCode.INVALID_API_KEY, "Missing or invalid API key")
    return client


def _count_request(limiter: RateLimiter, client: str) -> str:
    retry_after = limiter.acquire(client)
    if retry_after is not None:
        raise ApiError(
            429,
            ErrorCode.RATE_LIMITED,
            "Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return client


def enforce_rate_limit(request: Request, client: str = Depends(require_api_key)) -> str:
    """Authenticate, then count the request against the client's limit (429 when over).

    Runs after auth so unauthenticated traffic is never tracked and always gets 401.
    """
    return _count_request(request.app.state.rate_limiter, client)


def enforce_qr_rate_limit(request: Request, client: str = Depends(require_api_key)) -> str:
    """Same as `enforce_rate_limit`, against the separate QR decoding bucket (D-054)."""
    return _count_request(request.app.state.qr_rate_limiter, client)


def _engine(state: Any, settings: Settings) -> Engine:
    """The shared engine, opened on first use. Call with `state.lock` held."""
    if state.engine is None:
        state.engine = make_engine(settings.database_url, statement_timeout_ms=STATEMENT_TIMEOUT_MS)
    return state.engine


def get_service(request: Request) -> TransferRiskService:
    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        if state.service is None:
            # Build everything that can fail on bad configuration before opening the engine, so a
            # failed attempt leaves nothing behind to dispose.
            name_inquiry = NameInquiryMock.from_file(settings.name_inquiry_file, settings.hmac_key)
            state.service = TransferRiskService(
                make_session_factory(_engine(state, settings)),
                settings.hmac_key,
                name_inquiry,
                state.screening_cache,  # read now: an install that replaced it earlier wins
                network=AtlasNetwork(settings.network) if settings.network.url else None,
            )
        return state.service


def get_evidence_service(request: Request) -> EvidenceIngestionService:
    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        if state.evidence_service is None:
            state.evidence_service = EvidenceIngestionService(
                make_session_factory(_engine(state, settings)),
                settings.hmac_key,
                settings.evidence_grants,
            )
        return state.evidence_service


def get_group_trust_service(request: Request) -> GroupTrustService:
    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        if state.group_trust_service is None:
            state.group_trust_service = GroupTrustService(
                make_session_factory(_engine(state, settings)),
                settings.hmac_key,
                settings.group_trust_writers,
            )
        return state.group_trust_service


def get_registry_service(request: Request) -> OrgRegistryService:
    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        if state.registry_service is None:
            state.registry_service = OrgRegistryService(
                make_session_factory(_engine(state, settings))
            )
        return state.registry_service


def get_account_lookup(request: Request) -> AccountLookup:
    """The one guarded lookup provider of the app (T-40): Disabled unless configured."""
    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        if state.account_lookup is None:
            state.account_lookup = build_account_lookup(settings.lookup)
        return state.account_lookup


def get_synthetic_lookup(request: Request) -> AccountLookup:
    """The synthetic-scope provider of the web page (T-42): the name-inquiry mock file, in memory.

    Never the real provider and never a fallback for it: synthetic checks cost no quota and make
    no network call.
    """
    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        if state.synthetic_lookup is None:
            state.synthetic_lookup = MockAccountLookup(
                mock_lookup_entries(settings.name_inquiry_file)
            )
        return state.synthetic_lookup
