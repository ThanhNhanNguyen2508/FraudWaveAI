"""Liveness endpoint. Policy and contract versions are added together with the policy (T-25)."""

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from fraudweave import __version__

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    app_version: str


@router.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    return HealthResponse(status="ok", app_version=__version__)
