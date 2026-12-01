"""Liveness endpoint with the versions a client needs to report (contract v0.1 s5, T-25).

Unauthenticated and not rate limited: it touches no data, and monitors must reach it always.
"""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from fraudweave import __version__
from fraudweave.common.contracts import CONTRACT_VERSION
from fraudweave.safetransfer.policy import POLICY_VERSION

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    app_version: str
    policy_version: str
    contract_version: str


@router.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        app_version=__version__,
        policy_version=POLICY_VERSION,
        contract_version=CONTRACT_VERSION,
    )
