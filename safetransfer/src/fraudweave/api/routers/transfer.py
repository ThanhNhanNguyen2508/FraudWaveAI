"""POST /v1/transfer-risk (T-19, K03 DRAFT-TV3): the verdict for one payee before a transfer."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from fraudweave.api.deps import enforce_rate_limit, get_service, get_settings
from fraudweave.api.errors import REQUEST_ID_HEADER, ErrorResponse, get_request_id
from fraudweave.api.rate_limit import RETRY_AFTER_OPENAPI_HEADER
from fraudweave.common.contracts import TransferRiskRequest, TransferRiskResponse
from fraudweave.integrations import atlas
from fraudweave.safetransfer.service import TransferRiskService

router = APIRouter(tags=["transfer-risk"])


@router.post(
    "/transfer-risk",
    response_model=TransferRiskResponse,
    dependencies=[Depends(enforce_rate_limit)],
    # the real error body is the contract envelope (s7), not FastAPI's default 422 schema
    responses={
        **{code: {"model": ErrorResponse} for code in (400, 401, 422, 500, 503)},
        429: {"model": ErrorResponse, "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER}},
    },
)
def post_transfer_risk(
    body: TransferRiskRequest,
    request: Request,
    response: Response,
    service: Annotated[TransferRiskService, Depends(get_service)],
) -> TransferRiskResponse:
    request_id = get_request_id(request)
    # both headers can only remove the graph from this check, never add risk or remove evidence
    options: dict = {}
    if request.headers.get(atlas.LEAD_HEADER, "").lower() == "off":
        options["use_network"] = False
    if sandbox := request.headers.get(atlas.SANDBOX_HEADER):
        options["network_case"] = sandbox
    result = service.assess(body, request_id, **options)
    atlas.transfer_checked(get_settings(request).network, body, result, request.headers)
    response.headers[REQUEST_ID_HEADER] = request_id
    return result
