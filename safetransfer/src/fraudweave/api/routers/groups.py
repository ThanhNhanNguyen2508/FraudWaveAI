"""PUT /v1/groups/{guild_hash}/trust (T-22, K09 PENDING): save anchors and fund accounts."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request, Response

from fraudweave.api.deps import enforce_rate_limit, get_group_trust_service
from fraudweave.api.errors import REQUEST_ID_HEADER, ErrorResponse, get_request_id
from fraudweave.api.rate_limit import RETRY_AFTER_OPENAPI_HEADER
from fraudweave.common.contracts import (
    GUILD_HASH_PATTERN,
    GroupTrustRequest,
    GroupTrustResponse,
)
from fraudweave.registry.service import GroupTrustService

router = APIRouter(tags=["group-trust"])


@router.put(
    "/groups/{guild_hash}/trust",
    response_model=GroupTrustResponse,
    responses={
        **{code: {"model": ErrorResponse} for code in (400, 401, 403, 422, 500, 503)},
        429: {"model": ErrorResponse, "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER}},
    },
)
def put_group_trust(
    body: GroupTrustRequest,
    request: Request,
    response: Response,
    client: Annotated[str, Depends(enforce_rate_limit)],
    service: Annotated[GroupTrustService, Depends(get_group_trust_service)],
    guild_hash: Annotated[str, Path(pattern=GUILD_HASH_PATTERN)],
) -> GroupTrustResponse:
    request_id = get_request_id(request)
    result = service.put(guild_hash, body, request_id, client)
    response.headers[REQUEST_ID_HEADER] = request_id
    return result
