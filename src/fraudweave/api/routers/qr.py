"""POST /v1/qr/decode (T-12, K02 DRAFT-TV3): read the QR code out of an uploaded image.

Upload format (D-053): multipart/form-data with exactly one file field named `image` and no
other fields. Limits and error mapping are D-054.

The route is written by hand around Starlette's multipart parser instead of declaring
`UploadFile`, so that authentication, the rate limit and the size checks all run *before* the body
is read. FastAPI parses declared body fields first, which would let an anonymous caller make the
server read a huge upload. The multipart schema is therefore described in `openapi_extra`.

The body is bounded by counting the bytes that actually arrive, not by trusting `Content-Length`
(which is also checked first, for a fast refusal). The file is kept in memory, so no upload ever
reaches the disk and there is no temporary file to clean up.

Decoding runs in worker processes with a hard time limit (`api/qr_decoder.py`). Errors:
  422 invalid_qr           the image or code was determined to be unusable
  503 engine_unavailable   decoder busy (Retry-After), read timeout, worker start failure or
                           crash: not shown as "invalid QR" or as a verdict
  429 rate_limited         per-minute limit, or one decode already in progress for this client

Privacy: the decoded payload holds an account number. It is returned to the caller who
uploaded the image (`Cache-Control: no-store`; a documented exception in D-054) and is never logged,
stored, cached or put in an error; the uploaded file name is never read.
"""

import logging
from collections.abc import AsyncIterator
from contextlib import aclosing
from typing import Annotated

import anyio
from fastapi import APIRouter, Depends, Request, Response
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect

from fraudweave.api.deps import enforce_qr_rate_limit, get_settings
from fraudweave.api.errors import (
    REQUEST_ID_HEADER,
    ApiError,
    ErrorCode,
    ErrorResponse,
    get_request_id,
)
from fraudweave.api.qr_decoder import (
    ProcessQrDecoder,
    QrDecoder,
    QrDecoderOverloaded,
    QrDecoderUnavailable,
    QrDecodeTimeout,
)
from fraudweave.api.rate_limit import BUSY_RETRY_AFTER_S, RETRY_AFTER_OPENAPI_HEADER
from fraudweave.common.contracts import QrDecodeResponse, RecipientInput
from fraudweave.common.vietqr.decode_image import MAX_UPLOAD_BYTES, InvalidImageError, check_upload
from fraudweave.config import Settings
from fraudweave.safetransfer.service import normalize_recipient

router = APIRouter(tags=["qr"])

# python_multipart logs the offending byte of a malformed body at WARNING; nothing from an upload
# may reach the logs, so only errors are kept.
logging.getLogger("python_multipart").setLevel(logging.ERROR)
logging.getLogger("multipart").setLevel(logging.ERROR)

IMAGE_FIELD = "image"
READ_TIMEOUT_S = 15.0  # D-054: a whole upload must arrive within this; slow trickles are cut off
OVERLOAD_RETRY_AFTER_S = 2  # about the longest a request waits in the decode queue
MULTIPART_OVERHEAD_BYTES = 64 * 1024  # boundaries and part headers on top of the file itself
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES

_MULTIPART_BODY = {
    "required": True,
    "content": {
        "multipart/form-data": {
            "schema": {
                "type": "object",
                "properties": {
                    IMAGE_FIELD: {
                        "type": "string",
                        "format": "binary",
                        "description": "PNG or JPEG image containing one VietQR code",
                    }
                },
                "required": [IMAGE_FIELD],
                "additionalProperties": False,
            }
        }
    },
}


def _require_declared_size(request: Request) -> None:
    """Refuse before reading the body: a missing or oversized Content-Length is not parsed.

    A `Transfer-Encoding` header is refused outright: HTTP servers let it override
    Content-Length, so a small declared length would no longer bound what is read.
    """
    if "transfer-encoding" in request.headers:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "Chunked uploads are not supported")
    declared = request.headers.get("content-length", "")
    if not declared.isascii() or not declared.isdigit():
        raise ApiError(400, ErrorCode.BAD_REQUEST, "A Content-Length header is required")
    # More digits than any sane size is "too large" without calling int() on an absurd value.
    if len(declared) > 12 or int(declared) > MAX_REQUEST_BYTES:
        raise ApiError(422, ErrorCode.INVALID_QR, "The image file is too large")


class _InMemoryMultiPartParser(MultiPartParser):
    # The body is capped at MAX_REQUEST_BYTES by `_counted`, so the file never needs a temporary
    # file: with this limit above the cap, nothing is written to disk.
    spool_max_size = MAX_REQUEST_BYTES + 1


async def _counted(stream: AsyncIterator[bytes], limit: int) -> AsyncIterator[bytes]:
    """Pass the body through, refusing as soon as more than `limit` bytes have arrived."""
    total = 0
    async for chunk in stream:
        total += len(chunk)
        if total > limit:
            raise ApiError(422, ErrorCode.INVALID_QR, "The image file is too large")
        yield chunk


async def _read_image(request: Request) -> bytes:
    """Read the single `image` file, within READ_TIMEOUT_S, from a multipart body."""
    try:
        with anyio.fail_after(READ_TIMEOUT_S):
            return await _parse_image(request)
    except TimeoutError:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "The upload took too long to arrive") from None


async def _parse_image(request: Request) -> bytes:
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
        raise ApiError(400, ErrorCode.BAD_REQUEST, f"Send one file in the '{IMAGE_FIELD}' field")
    try:
        async with aclosing(_counted(request.stream(), MAX_REQUEST_BYTES)) as stream:
            parser = _InMemoryMultiPartParser(request.headers, stream, max_files=1, max_fields=0)
            form = await parser.parse()
    except MultiPartException as exc:
        raise ApiError(400, ErrorCode.BAD_REQUEST, exc.message) from exc
    except ClientDisconnect:
        raise ApiError(400, ErrorCode.BAD_REQUEST, "The upload was interrupted") from None
    try:
        upload = form.get(IMAGE_FIELD)
        # Starlette treats any part that has a `filename` parameter as a file, even an empty one.
        # A file part must carry a non-empty name (D-054); the name itself is never used.
        if not isinstance(upload, UploadFile) or not upload.filename:
            raise ApiError(
                400, ErrorCode.BAD_REQUEST, f"Send one file in the '{IMAGE_FIELD}' field"
            )
        return await upload.read(MAX_UPLOAD_BYTES + 1)
    finally:
        await form.close()


def _decoder(request: Request) -> QrDecoder:
    state = request.app.state
    if state.qr_decoder is None:
        state.qr_decoder = ProcessQrDecoder()
    return state.qr_decoder


async def _decode(request: Request, data: bytes) -> str:
    """Decode in a worker process and sort failures into the caller's image vs. our capacity."""
    try:
        check_upload(data)  # junk never takes a worker: no slot, no worker start
        return await _decoder(request).decode(data)
    except InvalidImageError as exc:
        raise ApiError(422, ErrorCode.INVALID_QR, str(exc)) from exc
    except QrDecodeTimeout:
        # Not "invalid_qr": a timeout does not prove the image is bad (CPU contention, a heavy but
        # honest photo). The client must show "could not check", never "invalid QR" (D-054).
        raise ApiError(
            503, ErrorCode.ENGINE_UNAVAILABLE, "The image could not be read in time"
        ) from None
    except QrDecoderOverloaded:
        raise ApiError(
            503,
            ErrorCode.ENGINE_UNAVAILABLE,
            "Image decoding is busy, try again shortly",
            headers={"Retry-After": str(OVERLOAD_RETRY_AFTER_S)},
        ) from None
    except QrDecoderUnavailable:
        raise ApiError(503, ErrorCode.ENGINE_UNAVAILABLE, "Image decoding is unavailable") from None


@router.post(
    "/qr/decode",
    response_model=QrDecodeResponse,
    openapi_extra={"requestBody": _MULTIPART_BODY},
    responses={
        **{code: {"model": ErrorResponse} for code in (400, 401, 422, 500)},
        429: {
            "model": ErrorResponse,
            "description": (
                "Over 60 requests/minute, or this client already has a QR decode in progress "
                "(one at a time). Retry after `Retry-After` seconds; not a verdict on the image."
            ),
            "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER},
        },
        503: {
            "model": ErrorResponse,
            "description": (
                "Could not check in time: decoder busy (Retry-After), read timeout or worker "
                "failure. Never show it as an invalid QR or a dangerous account."
            ),
            "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER},
        },
    },
)
async def post_qr_decode(
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    client: Annotated[str, Depends(enforce_qr_rate_limit)],
) -> QrDecodeResponse:
    gate = request.app.state.qr_gate
    # One decode per client at a time, counted from the moment the request is accepted, so a
    # client cannot fill the worker queue or hold several uploads open (D-054). The client is its
    # configured name, never the secret key.
    if not gate.try_enter(client):
        raise ApiError(
            429,
            ErrorCode.RATE_LIMITED,
            "A QR decode for this client is already in progress",
            headers={"Retry-After": str(BUSY_RETRY_AFTER_S)},
        )
    try:
        _require_declared_size(request)
        data = await _read_image(request)
        payload = await _decode(request, data)
    finally:
        gate.leave(client)
    # Same checks and error mapping as transfer-risk: CRC, VietQR structure, bank, account.
    recipient = normalize_recipient(RecipientInput(vietqr_payload=payload), settings.hmac_key)
    response.headers[REQUEST_ID_HEADER] = get_request_id(request)
    response.headers["Cache-Control"] = "no-store"
    return QrDecodeResponse(vietqr_payload=payload, recipient=recipient)
