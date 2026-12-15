"""`POST /v1/screen` router (K08, TV1) and `install_guardian()` to mount it in TV3's app shell.

Contract v0.1 s3: TV1 owns `routers/screen.py` + engine, mounted *inside* TV3's FastAPI app, so
the bot uses one `API_BASE_URL` and Guardian shares the in-memory screening cache with
SafeTransfer (K11: one process, one worker).

- Auth: the same `X-API-Key` clients as the rest of `/v1` (TV3 `require_api_key`).
- Rate limit: a **separate bucket** for screening (`FW_SCREEN_RATE_PER_MIN`, default 600/min per
  client), so a busy Discord server never uses up the bot's `transfer-risk` quota (Nhân's point
  about overload; K11 open question).
- Errors use TV3's envelope; a missing model is 503 `engine_unavailable` (the bot then stays
  silent: fail closed, never "this message is fine").
"""

import logging
import os
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from fraudweave.api.deps import get_settings, require_api_key
from fraudweave.api.errors import (
    REQUEST_ID_HEADER,
    ApiError,
    ErrorCode,
    ErrorResponse,
    get_request_id,
)
from fraudweave.api.rate_limit import RETRY_AFTER_OPENAPI_HEADER, RateLimiter
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache

from fraudweave_guardian.claim_frame import (
    ModelUnavailableError,
    TorchClaimFramePredictor,
    model_dir_from_env,
)
from fraudweave_guardian.contracts import ScreenRequest, ScreenResponse
from fraudweave_guardian.engine import GuardianEngine
from fraudweave_guardian.registry import Directory, JsonDirectory, SqlDirectory

logger = logging.getLogger("fraudweave_guardian")

SCREEN_RATE_ENV = "FW_SCREEN_RATE_PER_MIN"
MODE_ENV = "FW_GUARDIAN_MODE"  # live (default) | demo: demo also sees synthetic registry rows
REGISTRY_ENV = "FW_GUARDIAN_REGISTRY"  # "db" (default) or a path to a TV3-format orgs.json
GROUPS_ENV = "FW_GUARDIAN_GROUPS"  # optional groups.json, only with a JSON registry
PRELOAD_ENV = "FW_GUARDIAN_PRELOAD"  # "1": load the model at startup, not on the first message
DEFAULT_SCREEN_RATE = 600

router = APIRouter(tags=["guardian"])


def _guardian_mode() -> str:
    mode = os.environ.get(MODE_ENV, "live").strip().lower() or "live"
    if mode not in ("live", "demo"):
        raise ApiError(500, ErrorCode.INTERNAL_ERROR, f"{MODE_ENV} must be live or demo")
    return mode


def _build_directory(request: Request, hmac_key: bytes, mode: str | None = None) -> Directory:
    include_synthetic = (mode or _guardian_mode()) == "demo"
    source = os.environ.get(REGISTRY_ENV, "db").strip() or "db"
    if source != "db":
        groups = os.environ.get(GROUPS_ENV, "").strip()
        return JsonDirectory.from_files(
            Path(source),
            hmac_key,
            include_synthetic=include_synthetic,
            groups_file=Path(groups) if groups else None,
        )
    from fraudweave.api.deps import _engine  # TV3's shared engine (same pool as transfer-risk)
    from fraudweave.storage.db import make_session_factory

    state = request.app.state
    settings = get_settings(request)
    with state.lock:
        engine = _engine(state, settings)
    return SqlDirectory(make_session_factory(engine), include_synthetic=include_synthetic)


class _ModeBoundScreeningWriter:
    """Adapts Guardian's 3-arg `ScreeningWriter.put` to TV3's `mode`-scoped cache."""

    def __init__(self, cache: object, mode: str) -> None:
        self._cache = cache
        self._mode = mode

    def put(self, screening_id: str, context: object, now: object) -> None:
        try:
            self._cache.put(screening_id, context, now, mode=self._mode)  # type: ignore[attr-defined]
        except TypeError:
            self._cache.put(screening_id, context, now)  # type: ignore[attr-defined]


def get_guardian(request: Request) -> GuardianEngine:
    state = request.app.state
    if state.guardian_engine is not None:
        return state.guardian_engine
    settings = get_settings(request)
    directory = _build_directory(request, settings.hmac_key)
    writer = (
        _ModeBoundScreeningWriter(state.screening_cache, _guardian_mode())
        if state.screening_cache is not None
        else None
    )
    with state.guardian_lock:
        if state.guardian_engine is None:
            predictor = state.guardian_predictor or TorchClaimFramePredictor(model_dir_from_env())
            state.guardian_predictor = predictor  # one model in memory, shared by every mode
            state.guardian_engine = GuardianEngine(predictor, directory, settings.hmac_key, writer)
    return state.guardian_engine


def engine_for_mode(request: Request, mode: str | None) -> GuardianEngine:
    """The engine for a request's data scope. No mode, or the server's own, is `get_guardian`.

    Another mode gets its own engine (registry view and cache mode) but the same predictor, so a
    `demo` request never changes what a `live` one sees, and the model is loaded once.
    """
    if mode is None or mode == _guardian_mode():
        return get_guardian(request)
    state = request.app.state
    engines = state.guardian_mode_engines
    if mode in engines:
        return engines[mode]
    get_guardian(request)  # make sure the shared predictor exists first
    settings = get_settings(request)
    directory = _build_directory(request, settings.hmac_key, mode)
    writer = (
        _ModeBoundScreeningWriter(state.screening_cache, mode)
        if state.screening_cache is not None
        else None
    )
    with state.guardian_lock:
        if mode not in engines:
            engines[mode] = GuardianEngine(
                state.guardian_predictor, directory, settings.hmac_key, writer
            )
    return engines[mode]


def enforce_screen_rate_limit(request: Request, client: str = Depends(require_api_key)) -> str:
    retry_after = request.app.state.screen_rate_limiter.acquire(client)
    if retry_after is not None:
        raise ApiError(
            429,
            ErrorCode.RATE_LIMITED,
            "Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
    return client


@router.post(
    "/screen",
    response_model=ScreenResponse,
    response_model_exclude_none=False,
    dependencies=[Depends(enforce_screen_rate_limit)],
    responses={
        **{code: {"model": ErrorResponse} for code in (400, 401, 422, 500, 503)},
        429: {"model": ErrorResponse, "headers": {"Retry-After": RETRY_AFTER_OPENAPI_HEADER}},
    },
)
def post_screen(
    body: ScreenRequest,
    request: Request,
    response: Response,
) -> ScreenResponse:
    request_id = get_request_id(request)
    try:
        result = engine_for_mode(request, body.mode).screen(body)
    except ModelUnavailableError as error:
        logger.warning("Guardian model unavailable request_id=%s", request_id)
        raise ApiError(503, ErrorCode.ENGINE_UNAVAILABLE, "Guardian engine unavailable") from error
    # Log only what is safe: no text, no names, no account or phone numbers.
    logger.info(
        "screen request_id=%s mode=%s tier=%s codes=%s latency_ms=%s",
        request_id,
        body.mode or _guardian_mode(),
        result.tier,
        ",".join(c.code for c in result.contradictions),
        result.latency_ms,
    )
    _mirror_to_atlas(body, request, result)
    response.headers[REQUEST_ID_HEADER] = request_id
    response.headers["Cache-Control"] = "no-store"
    return result


def _mirror_to_atlas(body: ScreenRequest, request: Request, result: ScreenResponse) -> None:
    """Mirror tier >= 1 alerts to the FraudWave Atlas graph; no-op unless FW_ATLAS_URL is set."""
    try:
        from fraudweave.integrations import atlas
    except ImportError:  # an older fraudweave pin without the integration
        return
    settings = get_settings(request)
    demo = (body.mode or _guardian_mode()) == "demo"
    atlas.screened(settings.network, body, result, settings.hmac_key, request.headers, demo=demo)


def install_guardian(
    app: FastAPI,
    *,
    engine: GuardianEngine | None = None,
    mode_engines: dict[str, GuardianEngine] | None = None,
    screening_cache: InMemoryScreeningCache | None = None,
    rate_limiter: RateLimiter | None = None,
) -> FastAPI:
    """Mount `POST /v1/screen` on TV3's app and share one screening cache.

    The cache lives in `app.state.screening_cache`; SafeTransfer must read the same object (see
    `fraudweave_guardian.app` or the two-line patch in docs/tv3-integration.md).
    """
    from threading import Lock

    state = app.state
    if screening_cache is not None:
        state.screening_cache = screening_cache
    elif getattr(state, "screening_cache", None) is None:
        state.screening_cache = InMemoryScreeningCache()
    state.guardian_engine = engine
    state.guardian_mode_engines = dict(mode_engines or {})
    state.guardian_predictor = getattr(state, "guardian_predictor", None)
    state.guardian_lock = Lock()
    if rate_limiter is None:
        raw = os.environ.get(SCREEN_RATE_ENV, "").strip()
        rate_limiter = RateLimiter(
            limit=int(raw) if raw.isdigit() and int(raw) > 0 else DEFAULT_SCREEN_RATE
        )
    state.screen_rate_limiter = rate_limiter
    app.include_router(router, prefix="/v1")
    app.openapi_schema = None
    return app
