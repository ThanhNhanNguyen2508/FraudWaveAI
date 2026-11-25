"""FastAPI application factory for the FraudWeave SafeTransfer backend."""

from fastapi import FastAPI

from fraudweave import __version__
from fraudweave.api.routers import health

API_PREFIX = "/v1"


def create_app() -> FastAPI:
    """Build the app with all routers mounted under the versioned prefix."""
    app = FastAPI(title="FraudWeave SafeTransfer API", version=__version__)
    app.include_router(health.router, prefix=API_PREFIX)
    return app


app = create_app()
