"""The SafeTransfer Check web page and its private API (T-23, D-064, K12 PENDING).

`/web` serves one static page; `/web/api/*` is what that page calls. Nothing here is part of the
integration contract (`include_in_schema=False`), and the page holds no secret: the server calls
the same route functions that `/v1` uses, with a per-visitor identity instead of an API key.

Rules enforced here, all server-side so the page cannot bend them:
- `mode` is decided by `FW_WEB_MODE`, never by the browser (D-062); demo groups and the demo
  presets exist only in demo mode, and live mode hides synthetic orgs from suggestions;
- the page can check a payee, decode a QR image and look up org names. It has no way to write
  evidence or group trust;
- answers are `Cache-Control: no-store`; no account number, QR payload or IP is logged.

T-29: a Guardian `screening_id` reaches the page in the URL fragment (never sent to a server by the
browser); the page strips it and sends it only in the JSON body of `/web/api/check`. This module
reads it from that body alone, never from the query string or a header, and never logs it. The id
is not authentication and does not show that the payee is safe: it only supplies the claim, and an
unknown, expired or other-mode id falls back to the form's own claim (`screening_expired`).
"""

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import FileResponse

from fraudweave.api import web_session
from fraudweave.api.deps import (
    get_account_lookup,
    get_registry_service,
    get_service,
    get_synthetic_lookup,
)
from fraudweave.api.errors import REQUEST_ID_HEADER, ApiError, ErrorCode, get_request_id
from fraudweave.api.routers.qr import post_qr_decode
from fraudweave.api.web_guard import (
    WebContext,
    require_web_api,
    require_web_page,
)
from fraudweave.api.web_models import (
    WebBank,
    WebCheckRequest,
    WebCheckResponse,
    WebConfig,
    WebDemoGroup,
    WebOrgLabel,
    WebOrgSuggestion,
    WebOrgSuggestions,
    WebPreset,
    WebTestSessionRequest,
)
from fraudweave.api.web_scope import account_digits, resolve_scope
from fraudweave.common.banks import load_bank_table
from fraudweave.common.contracts import ClaimContext, QrDecodeResponse, TransferRiskRequest
from fraudweave.common.reasons import (
    ACTION_LABELS_VI,
    EVIDENCE_SOURCE_LABELS_VI,
    GREEN_DISCLAIMER_VI,
    NO_KNOWN_RISK_LABEL_VI,
    PUBLIC_WARNING_DISCLAIMER_VI,
    REGISTRY_OFFICIAL_LABEL_VI,
    VERDICT_LABELS_VI,
    reason_messages_vi,
)
from fraudweave.registry.service import OrgRegistryService
from fraudweave.safetransfer.service import TransferRiskService

router = APIRouter(prefix="/web", include_in_schema=False)

WEB_DIR = Path(__file__).resolve().parents[4] / "web" / "safetransfer-check"
ASSETS = {
    "app.js": "text/javascript",
    "logic.js": "text/javascript",
    "style.css": "text/css",
    "jsQR-1.4.0.js": "text/javascript",
}
# An asset served under a different path inside WEB_DIR (the audited third-party QR detector).
ASSET_FILES = {"jsQR-1.4.0.js": "vendor/jsQR-1.4.0.js"}
MAX_SUGGESTIONS = 10
# Everything the page loads comes from this origin: no CDN, no inline script, no frames.
PAGE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(self), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}

# Demo-only data (D-062). The tests pin these to the seed and to golden cases G2 and R3.
DEMO_GROUPS = (WebDemoGroup(guild_hash="g_demo_lop5a", label="Lớp 5A (nhóm demo)"),)
DEMO_PRESETS = (
    WebPreset(
        id="G2",
        label="Quỹ lớp 5A, đúng tài khoản đã khai báo",
        bank="MB",
        account_no="9990000000002",
        amount_band="1m_10m",
        claimed_role="treasurer",
        guild_hash="g_demo_lop5a",
    ),
    WebPreset(
        id="R3",
        label="Quỹ lớp 5A, tài khoản lạ",
        bank="MB",
        account_no="9990000000005",
        amount_band="1m_10m",
        claimed_role="teacher",
        guild_hash="g_demo_lop5a",
    ),
)


def _page_file(name: str, media_type: str) -> FileResponse:
    path = WEB_DIR / name
    if not path.is_file():
        raise ApiError(404, ErrorCode.BAD_REQUEST, "Not found")
    return FileResponse(path, media_type=media_type, headers=PAGE_HEADERS)


@router.get("", dependencies=[Depends(require_web_page)])
@router.get("/", dependencies=[Depends(require_web_page)])
def get_page() -> FileResponse:
    return _page_file("index.html", "text/html; charset=utf-8")


@router.get("/assets/{name}", dependencies=[Depends(require_web_page)])
def get_asset(name: str) -> FileResponse:
    media_type = ASSETS.get(name)
    if media_type is None:
        raise ApiError(404, ErrorCode.BAD_REQUEST, "Not found")
    return _page_file(ASSET_FILES.get(name, name), media_type)


@router.get("/api/config", response_model=WebConfig)
def get_config(
    response: Response, ctx: Annotated[WebContext, Depends(require_web_api)]
) -> WebConfig:
    response.headers["Cache-Control"] = "no-store"
    demo = ctx.mode == "demo"
    return WebConfig(
        environment="demo" if demo else "live",
        test_session_available=ctx.settings.web.test_session_enabled,
        test_session=ctx.session_valid,
        banks=[WebBank(short_name=b.short_name, name=b.name) for b in load_bank_table().banks],
        demo_groups=list(DEMO_GROUPS) if demo else [],
        presets=list(DEMO_PRESETS) if demo else [],
    )


@router.get("/api/orgs", response_model=WebOrgSuggestions)
def get_orgs(
    request: Request,
    response: Response,
    ctx: Annotated[WebContext, Depends(require_web_api)],
    registry: Annotated[OrgRegistryService, Depends(get_registry_service)],
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> WebOrgSuggestions:
    ctx.state.lookups.spend(ctx.visitor)
    response.headers["Cache-Control"] = "no-store"
    found = registry.search(q, get_request_id(request)).orgs
    if ctx.mode != "demo":  # a live page never offers demo organisations
        found = [org for org in found if not org.is_synthetic]
    return WebOrgSuggestions(
        orgs=[
            WebOrgSuggestion(org_id=o.org_id, name=o.name, is_synthetic=o.is_synthetic)
            for o in found[:MAX_SUGGESTIONS]
        ]
    )


def _claim_context(body: WebCheckRequest, demo: bool) -> ClaimContext | None:
    if body.guild_hash is not None:
        allowed = {group.guild_hash for group in DEMO_GROUPS}
        if not demo or body.guild_hash not in allowed:
            raise ApiError(400, ErrorCode.BAD_REQUEST, "This group is not available here")
    org_text = (body.claimed_org_raw or "").strip() or None
    if org_text is None and body.claimed_role is None and body.guild_hash is None:
        return None
    return ClaimContext(
        source="user_declared",
        claimed_org_raw=org_text,
        claimed_role=body.claimed_role,
        guild_hash=body.guild_hash,
    )


def _session_cookie_attributes() -> dict[str, object]:
    return {
        "path": web_session.COOKIE_PATH,
        "httponly": True,
        "secure": True,  # browsers accept Secure cookies on http://localhost
        "samesite": "strict",
    }


def _require_test_sessions(ctx: Annotated[WebContext, Depends(require_web_api)]) -> WebContext:
    """The test-session routes exist only when the operator configured them (404 otherwise)."""
    if not ctx.settings.web.test_session_enabled:
        raise ApiError(404, ErrorCode.BAD_REQUEST, "Not found")
    return ctx


@router.post("/api/test-session", status_code=204)
def post_test_session(
    body: WebTestSessionRequest,
    ctx: Annotated[WebContext, Depends(_require_test_sessions)],
) -> Response:
    """Exchange an access code for a signed, 2-hour test-session cookie (T-42, D-114)."""
    ctx.state.sessions.spend(ctx.visitor)
    web = ctx.settings.web
    secret = web.test_session_secret
    if secret is None or not web_session.code_is_accepted(body.code, web.test_access_code_digests):
        raise ApiError(403, ErrorCode.BAD_REQUEST, "The access code was not accepted")
    token = web_session.issue_token(secret, web_session.now_seconds())
    response = Response(status_code=204, headers={"Cache-Control": "no-store"})
    response.set_cookie(
        web_session.COOKIE_NAME,
        token,
        max_age=web_session.SESSION_TTL_S,
        **_session_cookie_attributes(),  # type: ignore[arg-type]
    )
    return response


@router.delete("/api/test-session", status_code=204)
def delete_test_session(_ctx: Annotated[WebContext, Depends(_require_test_sessions)]) -> Response:
    response = Response(status_code=204, headers={"Cache-Control": "no-store"})
    response.delete_cookie(web_session.COOKIE_NAME, **_session_cookie_attributes())  # type: ignore[arg-type]
    return response


@router.post("/api/check", response_model=WebCheckResponse)
def post_check(
    body: WebCheckRequest,
    request: Request,
    response: Response,
    ctx: Annotated[WebContext, Depends(require_web_api)],
    service: Annotated[TransferRiskService, Depends(get_service)],
    registry: Annotated[OrgRegistryService, Depends(get_registry_service)],
) -> WebCheckResponse:
    ctx.state.checks.spend(ctx.visitor)
    demo_page = ctx.mode == "demo"
    # The server decides which data answers (D-062, D-114); the form cannot.
    scope = resolve_scope(ctx.mode, ctx.session_valid, account_digits(body.recipient))
    synthetic = scope == "synthetic"
    transfer = TransferRiskRequest(
        recipient=body.recipient,
        amount_band=body.amount_band,
        claim_context=_claim_context(body, demo_page),  # the fallback when the id is not usable
        screening_id=body.screening_id,
        mode="demo" if synthetic else "live",
    )
    provider = get_synthetic_lookup(request) if synthetic else get_account_lookup(request)
    request_id = get_request_id(request)
    # The same service as POST /v1/transfer-risk, plus the lookup that /v1 never does. The client
    # of the lookup quota is the visitor id the server computed, never anything the page sends.
    outcome = service.assess_with_lookup(
        transfer, request_id, account_lookup=provider, lookup_client=ctx.visitor
    )
    result = outcome.response
    response.headers[REQUEST_ID_HEADER] = request_id
    response.headers["Cache-Control"] = "no-store"

    label = None
    org_id = result.claim_used.claimed_org_id if result.claim_used else None
    if org_id is not None:
        org = registry.describe(org_id, include_synthetic=synthetic, request_id=request_id)
        if org is not None:
            label = WebOrgLabel(org_id=org.org_id, name=org.name, is_synthetic=org.is_synthetic)
    owner_label = None
    if result.registry_match is not None:
        owner = registry.describe(
            result.registry_match.org_id, include_synthetic=synthetic, request_id=request_id
        )
        if owner is not None:
            owner_label = WebOrgLabel(
                org_id=owner.org_id, name=owner.name, is_synthetic=owner.is_synthetic
            )
    show_name = ctx.settings.lookup.show_name and outcome.lookup_status == "ok"
    if "registry_official_account" in result.reason_codes:
        verdict_label = REGISTRY_OFFICIAL_LABEL_VI
    elif "no_known_risk" in result.reason_codes:
        verdict_label = NO_KNOWN_RISK_LABEL_VI
    else:
        verdict_label = VERDICT_LABELS_VI[result.verdict]
    # The claimed org names the subject; without a claim, the registry owner of the account does.
    subject = (
        label.name if label else (result.registry_match.org_name if result.registry_match else None)
    )
    return WebCheckResponse(
        environment="demo" if demo_page else "live",
        scope=scope,
        result=result,
        verdict_label_vi=verdict_label,
        action_label_vi=ACTION_LABELS_VI[result.recommended_action],
        reason_messages_vi=reason_messages_vi(result.reason_codes, subject=subject),
        claimed_org=label,
        registry_owner=owner_label,
        holder_name=outcome.holder_name if show_name else None,
        disclaimer_vi=GREEN_DISCLAIMER_VI if result.verdict == "green" else None,
        evidence_source_labels_vi={
            source: EVIDENCE_SOURCE_LABELS_VI[source]
            for source in dict.fromkeys(record.source for record in result.evidence)
            if source in EVIDENCE_SOURCE_LABELS_VI
        },
        public_warning_note_vi=(
            PUBLIC_WARNING_DISCLAIMER_VI
            if any(record.source == "public_warning" for record in result.evidence)
            else None
        ),
    )


@router.post("/api/qr", response_model=QrDecodeResponse)
async def post_qr(
    request: Request,
    response: Response,
    ctx: Annotated[WebContext, Depends(require_web_api)],
) -> QrDecodeResponse:
    ctx.state.qr.spend(ctx.visitor)
    # The very function behind POST /v1/qr/decode: its size checks, worker pool, timeouts and the
    # one-decode-at-a-time gate all apply, with the visitor id in the place of a client name.
    return await post_qr_decode(request, response, ctx.settings, ctx.visitor)
