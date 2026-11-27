"""FastAPI application factory for the FraudWeave SafeTransfer backend."""

from fastapi import FastAPI

from fraudweave import __version__
from fraudweave.api.errors import register_error_handlers
from fraudweave.api.openapi import build_openapi
from fraudweave.api.routers import health

API_PREFIX = "/v1"


def create_app() -> FastAPI:
    """Build the app with all routers mounted under the versioned prefix."""
    app = FastAPI(title="FraudWeave SafeTransfer API", version=__version__)
    register_error_handlers(app)
    app.include_router(health.router, prefix=API_PREFIX)
    app.openapi = lambda: build_openapi(app)  # type: ignore[method-assign]
    return app


app = create_app()
