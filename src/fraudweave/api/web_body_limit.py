"""Early guard and size limit for `POST /web/api/check` (T-23, D-064).

FastAPI reads and parses a JSON body before it looks at any dependency, so the route's own guards
(feature switch, Host, Origin, rate limit) would all run after an anonymous caller has made the
server hold the whole body in memory. This middleware sits in front of that one path only:

1. the guards that need no body run first: the switch (`FW_WEB_MODE=off` answers 404), the `Host`
   header and the browser headers. A refused request is answered without the app reading a single
   byte (uvicorn itself buffers a bounded amount of a body before the app asks for it);
2. a declared `Content-Length` above the limit is refused (413) without reading;
3. the body is then read here, counting the bytes that really arrive, and refused (413) as soon as
   they pass the limit, whatever the headers said or whether there is a length header at all
   (chunked uploads). Reading stops at that point, so the rest of an oversized upload is never
   pulled in;
4. only a body within the limit is handed on to the app, replayed from memory.

Nothing else is touched: `/web/api/qr` keeps its own upload limits (D-054) and `/v1` is unchanged.
A body limit for `/v1` is a backlog item and a blocker before any public deployment.
"""

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from fraudweave.api.errors import ApiError, ErrorCode, error_response
from fraudweave.api.web_guard import check_web_request

CHECK_PATH = "/web/api/check"
MAX_CHECK_BODY_BYTES = 16 * 1024  # a real check is a few hundred bytes
MAX_DECLARED_DIGITS = 12  # more digits than any sane size: refuse without calling int()


class WebBodyLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST" or _route_path(scope) != CHECK_PATH:
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        refusal = self._refuse_before_reading(request)
        if refusal is not None:
            await refusal(scope, receive, send)
            return
        body = await self._read_within_limit(request, receive)
        if isinstance(body, ApiError):
            await _refuse(request, body)(scope, receive, send)
            return
        if (
            body is None
        ):  # the client went away: nobody reads this, but the stack expects a response
            error = ApiError(400, ErrorCode.BAD_REQUEST, "The upload was interrupted")
            await _refuse(request, error)(scope, receive, send)
            return
        await self.app(scope, _replay(body, receive), send)

    @staticmethod
    def _refuse_before_reading(request: Request) -> JSONResponse | None:
        try:
            check_web_request(request)  # switch (404), Host (403), browser headers (403)
            declared = request.headers.get("content-length")
            if declared is not None:
                if (
                    not declared.isascii()
                    or not declared.isdigit()
                    or len(declared) > MAX_DECLARED_DIGITS
                ):
                    raise ApiError(400, ErrorCode.BAD_REQUEST, "The Content-Length is not valid")
                if int(declared) > MAX_CHECK_BODY_BYTES:
                    raise _too_large()
        except ApiError as error:
            return _refuse(request, error)
        return None

    @staticmethod
    async def _read_within_limit(request: Request, receive: Receive) -> bytes | ApiError | None:
        """Read the body, counting the bytes that arrive; stop as soon as they pass the limit."""
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return None
            body += message.get("body", b"")
            if len(body) > MAX_CHECK_BODY_BYTES:
                return _too_large()
            if not message.get("more_body", False):
                return bytes(body)


def _route_path(scope: Scope) -> str:
    """The path the router matches on: uvicorn puts `--root-path` in front of it, so take it off."""
    path: str = scope["path"]
    root = scope.get("root_path", "")
    return path[len(root) :] if root and path.startswith(root) else path


def _too_large() -> ApiError:
    return ApiError(413, ErrorCode.BAD_REQUEST, "The request body is too large")


def _refuse(request: Request, error: ApiError) -> JSONResponse:
    headers = {**error.headers, "Connection": "close"}  # do not keep reading what we refused
    return error_response(request, error.status_code, error.code, error.message, headers)


def _replay(body: bytes, receive: Receive) -> Receive:
    """Give the app the body we already read, then fall through to the real `receive`."""
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()  # a later call sees the disconnect, as it would without us

    return replay
