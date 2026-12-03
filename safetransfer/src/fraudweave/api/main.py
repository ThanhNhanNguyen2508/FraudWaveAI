"""FastAPI application factory for the FraudWeave SafeTransfer backend."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from fraudweave import __version__
from fraudweave.api.deps import dispose_app_state, init_app_state
from fraudweave.api.errors import register_error_handlers
from fraudweave.api.openapi import build_openapi
from fraudweave.api.qr_decoder import QrDecoder
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.api.routers import evidence, groups, health, qr, registry, transfer, web
from fraudweave.api.web_body_limit import WebBodyLimitMiddleware
from fraudweave.config import Settings, api_docs_enabled
from fraudweave.evidence.ingestion import EvidenceIngestionService
from fraudweave.registry.service import GroupTrustService, OrgRegistryService
from fraudweave.safetransfer.account_lookup import AccountLookup
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache
from fraudweave.safetransfer.service import TransferRiskService

API_PREFIX = "/v1"


def create_app(
    settings: Settings | None = None,
    service: TransferRiskService | None = None,
    rate_limiter: RateLimiter | None = None,
    qr_rate_limiter: RateLimiter | None = None,
    qr_decoder: QrDecoder | None = None,
    evidence_service: EvidenceIngestionService | None = None,
    group_trust_service: GroupTrustService | None = None,
    registry_service: OrgRegistryService | None = None,
    screening_cache: InMemoryScreeningCache | None = None,
    account_lookup: AccountLookup | None = None,
) -> FastAPI:
    """Build the app with all routers mounted under the versioned prefix.

    Without arguments, settings come from the environment on the first protected request.
    Tests pass `settings` (API keys, database), a ready `service`, the rate limiters or a
    stand-in QR decoder or evidence service. The app owns one screening cache
    (`app.state.screening_cache`, T-31); pass `screening_cache` to share or pre-fill it.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            dispose_app_state(app)

    docs = api_docs_enabled()  # a public deployment hides them (FW_API_DOCS=off)
    app = FastAPI(
        title="FraudWeave SafeTransfer API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url="/redoc" if docs else None,
        openapi_url="/openapi.json" if docs else None,
    )
    init_app_state(
        app,
        settings,
        service,
        rate_limiter,
        qr_rate_limiter,
        qr_decoder,
        evidence_service,
        group_trust_service,
        registry_service,
        screening_cache,
        account_lookup,
    )
    # Added first: the error-envelope middleware that register_error_handlers adds then sits outside
    # it, so a failure inside it (a missing setting) is still a JSON 500, never text/plain.
    app.add_middleware(WebBodyLimitMiddleware)  # /web/api/check only: guards + 16 KiB body cap
    register_error_handlers(app)
    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(transfer.router, prefix=API_PREFIX)
    app.include_router(qr.router, prefix=API_PREFIX)
    app.include_router(evidence.router, prefix=API_PREFIX)
    app.include_router(groups.router, prefix=API_PREFIX)
    app.include_router(registry.router, prefix=API_PREFIX)
    app.include_router(web.router)  # the page and its private API, outside /v1 (T-23, D-064)
    app.openapi = lambda: build_openapi(app)  # type: ignore[method-assign]
    return app


app = create_app()
