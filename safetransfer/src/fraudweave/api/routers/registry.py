"""GET /v1/registry/orgs?q= (T-22): look up official org data, for autocomplete and for TV1."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response

from fraudweave.api.deps import enforce_rate_limit, get_registry_service
from fraudweave.api.errors import REQUEST_ID_HEADER, ErrorResponse, get_request_id
from fraudweave.api.rate_limit import RETRY_AFTER_OPENAPI_HEADER
from fraudweave.common.contracts import RegistryOrgsResponse
from fraudweave.registry.service import OrgRegistryService

router = APIRouter(tags=["registry"])


@router.get(
    "/registry/orgs",
    response_model=RegistryOrgsResponse,
    dependencies=[Depends(enforce_rate_limit)],
    responses={
        **{code: {"model": ErrorResponse} for code in (400, 401, 500, 503)},
        429: {"model": ErrorResponse, "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER}},
    },
)
def get_registry_orgs(
    request: Request,
    response: Response,
    service: Annotated[OrgRegistryService, Depends(get_registry_service)],
    q: Annotated[str | None, Query(max_length=100, description="Matches id, name or alias")] = None,
) -> RegistryOrgsResponse:
    request_id = get_request_id(request)
    result = service.search(q, request_id)
    response.headers[REQUEST_ID_HEADER] = request_id
    return result
