"""Who may call the SafeTransfer Check web API, and how many times (T-23, D-064).

The page runs in an anonymous browser, so it holds no secret. This module is the guard in front of
`/web/api/*`:
- the feature is off unless `FW_WEB_MODE` is `demo` or `live` (404 otherwise, deny by default);
- the `Host` header must be one we serve: a host of a trusted origin, or (nothing configured)
  localhost / 127.0.0.1 / ::1. This stops DNS rebinding, where another site's name is pointed at
  this machine so its page could read answers as if it were our own page. It applies to the page,
  its assets and `/web/api` only; `/v1` is untouched;
- a browser must send `X-Requested-With` and an `Origin` we trust (or `Sec-Fetch-Site:
  same-origin` when no Origin is sent). There is no cookie and no CORS, so a page on another site
  cannot read an answer anyway; this is defence in depth, not authentication;
- each visitor is an opaque id derived from the connecting IP: HMAC with its own domain prefix, so
  the raw IP is never stored or logged and the id cannot be reused as a recipient key. This code
  never reads `X-Forwarded-For`, but uvicorn does by default (it rewrites the client address for
  connections from loopback): run it with `--no-proxy-headers`, or anyone local could forge a new
  visitor per request. Behind a reverse proxy every visitor shares the proxy's address until K12
  decides how to trust it (`--forwarded-allow-ips`);
- visitors and the whole web page have separate request budgets.
This is not a login: a script can still call the API. The limits are what keep that bounded.
"""

import hmac
import ipaddress
from dataclasses import dataclass
from hashlib import sha256
from urllib.parse import urlsplit

from fastapi import Request

from fraudweave.api import web_session
from fraudweave.api.deps import get_settings
from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.api.web_session import COOKIE_NAME, SESSIONS_GLOBAL, SESSIONS_PER_VISITOR
from fraudweave.config import Settings, WebSettings, normalize_origin

WEB_REQUEST_HEADER = "X-Requested-With"
WEB_REQUEST_HEADER_VALUE = "safetransfer-web"
VISITOR_DOMAIN = b"fraudweave/web-visitor/v1\x00"  # keeps these ids apart from every other HMAC
MAX_VISITORS = 10_000  # bounds the memory of the per-visitor tables
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
# Autocomplete is not a check, so it has its own, looser budget (not configurable on purpose).
LOOKUPS_PER_VISITOR = 60
LOOKUPS_GLOBAL = 300
_ANONYMOUS_VISITOR = "web:unknown"


def visitor_id(ip: str | None, hmac_key: bytes) -> str:
    """An opaque, stable id for one connecting address; None (no address) shares one id."""
    if not ip:
        return _ANONYMOUS_VISITOR
    digest = hmac.new(hmac_key, VISITOR_DOMAIN + _address_group(ip).encode(), sha256).hexdigest()
    return f"web:{digest[:24]}"


def _address_group(ip: str) -> str:
    """The unit one visitor is counted by: an IPv4 address, or the /64 of an IPv6 address.

    A single IPv6 subscriber usually owns a whole /64, so counting single addresses would let one
    person rotate through billions of "visitors".
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def _host_is_trusted(host_header: str | None, trusted_origins: frozenset[str]) -> bool:
    """Is this `Host` a name we serve? Configured origins win; else only loopback, any port."""
    if not host_header or not host_header.strip():
        return False
    host = host_header.strip().lower()
    try:
        parts = urlsplit(f"//{host}")
        hostname = parts.hostname
        parts.port  # noqa: B018  (raises ValueError for a malformed port)
    except ValueError:
        return False
    # "evil.example/x", "a@b", "h#x" and "h?x" are not host names
    if hostname is None or parts.netloc != host or "@" in host:
        return False
    if trusted_origins:
        return host in {urlsplit(origin).netloc for origin in trusted_origins}
    return hostname in LOCAL_HOSTS


def _origin_is_trusted(origin: str, trusted: frozenset[str]) -> bool:
    if trusted:
        return normalize_origin(origin) in trusted
    # Nothing configured: only a page served from this machine may call (local development).
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    return parts.scheme == "http" and (parts.hostname or "") in LOCAL_HOSTS


def check_browser_request(request: Request, trusted: frozenset[str]) -> None:
    """Refuse (403) a request that does not look like our own page calling its own server."""
    forbidden = ApiError(403, ErrorCode.BAD_REQUEST, "This request is not allowed")
    if request.headers.get(WEB_REQUEST_HEADER) != WEB_REQUEST_HEADER_VALUE:
        raise forbidden
    origin = request.headers.get("origin")
    if origin is not None:
        if not _origin_is_trusted(origin, trusted):
            raise forbidden
    elif request.headers.get("sec-fetch-site") != "same-origin":
        raise forbidden


@dataclass
class _Budget:
    """A per-visitor limiter and a whole-page limiter that are spent together."""

    per_visitor: RateLimiter
    overall: RateLimiter

    def spend(self, visitor: str) -> None:
        retry_after = self.per_visitor.acquire(visitor)
        if retry_after is None:
            retry_after = self.overall.acquire("all")
        if retry_after is not None:
            raise ApiError(
                429,
                ErrorCode.RATE_LIMITED,
                "Rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )


class WebState:
    """Limiters and settings of the web page; built on first use, one per app."""

    def __init__(self, web: WebSettings) -> None:
        self.web = web
        self.checks = _Budget(
            RateLimiter(web.checks_per_visitor, max_clients=MAX_VISITORS),
            RateLimiter(web.checks_global),
        )
        self.qr = _Budget(
            RateLimiter(web.qr_per_visitor, max_clients=MAX_VISITORS),
            RateLimiter(web.qr_global),
        )
        self.lookups = _Budget(
            RateLimiter(LOOKUPS_PER_VISITOR, max_clients=MAX_VISITORS),
            RateLimiter(LOOKUPS_GLOBAL),
        )
        # Exchanging an access code for a test session (T-42): fixed, tight, not configurable.
        self.sessions = _Budget(
            RateLimiter(SESSIONS_PER_VISITOR, max_clients=MAX_VISITORS),
            RateLimiter(SESSIONS_GLOBAL),
        )


@dataclass(frozen=True)
class WebContext:
    state: WebState
    settings: Settings
    visitor: str
    # A valid test-session cookie (T-42). Verified on every request, never trusted from the page.
    session_valid: bool = False

    @property
    def mode(self) -> str:
        return self.state.web.mode


def _web_state(request: Request, settings: Settings) -> WebState:
    app_state = request.app.state
    with app_state.lock:
        if getattr(app_state, "web", None) is None:
            app_state.web = WebState(settings.web)
        return app_state.web


def _enabled(request: Request) -> tuple[Settings, WebState]:
    settings = get_settings(request)
    if settings.web.mode == "off":
        raise ApiError(404, ErrorCode.BAD_REQUEST, "Not found")
    if not _host_is_trusted(request.headers.get("host"), settings.web.trusted_origins):
        raise ApiError(403, ErrorCode.BAD_REQUEST, "This request is not allowed")
    return settings, _web_state(request, settings)


def check_web_request(request: Request) -> Settings:
    """Every guard of `/web/api` that needs no body: switch, Host, browser headers."""
    settings, _ = _enabled(request)
    check_browser_request(request, settings.web.trusted_origins)
    return settings


def require_web_page(request: Request) -> Settings:
    """For the static page and its assets: only the on/off switch applies."""
    return _enabled(request)[0]


def require_web_api(request: Request) -> WebContext:
    """For `/web/api/*`: the feature is on and the request looks like our own page."""
    settings = check_web_request(request)
    state = _web_state(request, settings)
    # PENDING-NEED-CONFIRM-CONTRACT(K12): visitors keyed by socket address until hosting is decided
    ip = request.client.host if request.client else None
    return WebContext(
        state, settings, visitor_id(ip, settings.hmac_key), _session_is_valid(request, settings)
    )


def _session_is_valid(request: Request, settings: Settings) -> bool:
    secret = settings.web.test_session_secret
    if secret is None:
        return False
    return web_session.token_is_valid(
        secret, request.cookies.get(COOKIE_NAME), web_session.now_seconds()
    )
