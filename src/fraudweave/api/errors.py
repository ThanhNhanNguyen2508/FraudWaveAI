"""Error envelope (contract v0.1 s7): every non-2xx response has the same JSON shape.

Messages never echo request input, so a malformed account number cannot leak into a response
or a log line. Unhandled errors always become 500 internal_error, never a green verdict.
"""

import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from enum import StrEnum
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

logger = logging.getLogger(__name__)

REQUEST_ID_HEADER = "X-Request-Id"
_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


class ErrorCode(StrEnum):
    BAD_REQUEST = "bad_request"  # 400
    INVALID_API_KEY = "invalid_api_key"  # 401
    INVALID_RECIPIENT = "invalid_recipient"  # 422
    UNKNOWN_BANK = "unknown_bank"  # 422
    INVALID_QR = "invalid_qr"  # 422
    RATE_LIMITED = "rate_limited"  # 429
    INTERNAL_ERROR = "internal_error"  # 5xx
    ENGINE_UNAVAILABLE = "engine_unavailable"  # 5xx


class ErrorBody(BaseModel):
    code: ErrorCode
    message: str
    request_id: str


class ErrorResponse(BaseModel):
    error: ErrorBody


class ApiError(Exception):
    """Raise from routes/services to produce a contract-shaped error response."""

    def __init__(
        self,
        status_code: int,
        code: ErrorCode,
        message: str,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = dict(headers or {})


def _request_id(request: Request) -> str:
    """One id per request: client-supplied if well-formed, else generated; cached on state."""
    cached = getattr(request.state, "request_id", None)
    if cached:
        return cached
    supplied = request.headers.get(REQUEST_ID_HEADER, "")
    rid = supplied if _REQUEST_ID_RE.fullmatch(supplied) else f"req_{uuid.uuid4().hex[:16]}"
    request.state.request_id = rid
    return rid


def get_request_id(request: Request) -> str:
    """Public accessor: routes use it so the id in logs, audit rows and errors is one value."""
    return _request_id(request)


def _envelope(
    request: Request,
    status_code: int,
    code: ErrorCode,
    message: str,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    request_id = _request_id(request)
    body = ErrorResponse(error=ErrorBody(code=code, message=message, request_id=request_id))
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(mode="json"),
        headers={**(headers or {}), REQUEST_ID_HEADER: request_id},
    )


def error_response(
    request: Request,
    status_code: int,
    code: ErrorCode,
    message: str,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """The error envelope as a response, for code that runs outside the routes (middleware)."""
    return _envelope(request, status_code, code, message, headers)


def _http_error_code(status_code: int) -> ErrorCode:
    if status_code == 401:
        return ErrorCode.INVALID_API_KEY
    if status_code == 429:
        return ErrorCode.RATE_LIMITED
    if status_code >= 500:
        return ErrorCode.INTERNAL_ERROR
    return ErrorCode.BAD_REQUEST


async def _handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
    return _envelope(request, exc.status_code, exc.code, exc.message, exc.headers)


# Error types under "recipient" that mean "the user typed something unusable" (422); anything
# else (missing, wrong JSON type, unknown field) is a caller bug (400).
_USER_INPUT_ERROR_TYPES = frozenset({"value_error", "string_pattern_mismatch"})


def _is_user_recipient_error(error: Mapping[str, Any]) -> bool:
    return "recipient" in error["loc"] and error["type"] in _USER_INPUT_ERROR_TYPES


async def _handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Only location and pydantic's message: never the "input" value or extra-field key names.
    errors = exc.errors()
    parts = []
    for e in errors:
        loc = e["loc"][:-1] if e["type"] == "extra_forbidden" else e["loc"]
        parts.append(f"{'.'.join(str(p) for p in loc)}: {e['msg']}")
    message = "; ".join(parts)
    # D-033: only unusable-recipient errors map to 422 invalid_recipient; the rest are 400.
    # Deliberately differs from FastAPI's default (422 for every validation error).
    if any(_is_user_recipient_error(e) for e in errors):
        return _envelope(request, 422, ErrorCode.INVALID_RECIPIENT, message)
    return _envelope(request, 400, ErrorCode.BAD_REQUEST, message)


async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    # Non-string details (dicts) may carry request data, so fall back to the status phrase.
    message = exc.detail if isinstance(exc.detail, str) else HTTPStatus(exc.status_code).phrase
    return _envelope(
        request, exc.status_code, _http_error_code(exc.status_code), message, exc.headers
    )


async def catch_unexpected_errors(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Turn any unhandled exception into 500 internal_error without re-raising.

    A plain `Exception` handler runs in Starlette's ServerErrorMiddleware, which re-raises after
    responding, so the server would still log the traceback (and the exception message).
    Logging only the exception type keeps identifiers and secrets out of logs.
    """
    try:
        return await call_next(request)
    except Exception as exc:
        logger.error("unhandled %s request_id=%s", type(exc).__name__, _request_id(request))
        return _envelope(request, 500, ErrorCode.INTERNAL_ERROR, "Internal error")


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ApiError, _handle_api_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.middleware("http")(catch_unexpected_errors)
