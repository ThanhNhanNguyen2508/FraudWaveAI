"""POST /v1/evidence (T-21, K05 DRAFT-TV3): add evidence or merge it into an existing row."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from fraudweave.api.deps import enforce_rate_limit, get_evidence_service, get_settings
from fraudweave.api.errors import REQUEST_ID_HEADER, ErrorResponse, get_request_id
from fraudweave.api.rate_limit import RETRY_AFTER_OPENAPI_HEADER
from fraudweave.common.contracts import EvidenceCreateRequest, EvidenceCreateResponse
from fraudweave.evidence.ingestion import EvidenceIngestionService
from fraudweave.integrations import atlas

router = APIRouter(tags=["evidence"])


@router.post(
    "/evidence",
    response_model=EvidenceCreateResponse,
    status_code=201,
    responses={
        200: {"model": EvidenceCreateResponse, "description": "Merged into existing evidence"},
        **{code: {"model": ErrorResponse} for code in (400, 401, 403, 422, 500, 503)},
        429: {"model": ErrorResponse, "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER}},
    },
)
def post_evidence(
    body: EvidenceCreateRequest,
    request: Request,
    response: Response,
    client: Annotated[str, Depends(enforce_rate_limit)],
    service: Annotated[EvidenceIngestionService, Depends(get_evidence_service)],
) -> EvidenceCreateResponse:
    request_id = get_request_id(request)
    result = service.ingest(body, request_id, client)
    settings = get_settings(request)
    atlas.evidence_recorded(settings.network, body, result.response, settings.hmac_key)
    response.status_code = 201 if result.created else 200
    response.headers[REQUEST_ID_HEADER] = request_id
    return result.response
