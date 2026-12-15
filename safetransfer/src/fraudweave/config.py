"""App configuration from the environment (T-19). Secrets never appear in repr, logs or errors."""

import hmac
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, get_args
from urllib.parse import urlsplit

from fraudweave.common.contracts import EvidenceSource
from fraudweave.common.hashing import HMAC_KEY_ENV, hmac_key_from_env
from fraudweave.common.identity import IDENTITY_KEY_ENV
from fraudweave.storage.db import database_url_from_env

API_KEYS_ENV = "API_KEYS"
NAME_INQUIRY_FILE_ENV = "FW_NAME_INQUIRY_FILE"
EVIDENCE_GRANTS_ENV = "FW_EVIDENCE_GRANTS"
GROUP_TRUST_WRITERS_ENV = "FW_GROUP_TRUST_WRITERS"
WEB_MODE_ENV = "FW_WEB_MODE"
WEB_TRUSTED_ORIGINS_ENV = "FW_WEB_TRUSTED_ORIGINS"
WEB_TEST_SESSION_SECRET_ENV = "FW_WEB_TEST_SESSION_SECRET"
WEB_TEST_ACCESS_CODES_ENV = "FW_WEB_TEST_ACCESS_CODES"
MIN_SESSION_SECRET_BYTES = 32
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
LOOPBACK_ORIGIN_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
WEB_LIMIT_ENVS = {
    "checks_per_visitor": "FW_WEB_CHECKS_PER_MIN",
    "qr_per_visitor": "FW_WEB_QR_PER_MIN",
    "checks_global": "FW_WEB_GLOBAL_CHECKS_PER_MIN",
    "qr_global": "FW_WEB_GLOBAL_QR_PER_MIN",
}
WebMode = Literal["off", "demo", "live"]
API_DOCS_ENV = "FW_API_DOCS"
ATLAS_URL_ENV = "FW_ATLAS_URL"
ATLAS_KEY_ENV = "FW_ATLAS_KEY"
ATLAS_TIMEOUT_MS_ENV = "FW_ATLAS_TIMEOUT_MS"
ATLAS_SCRIPT_SIG_ENV = "FW_ATLAS_SCRIPT_SIG"
DEFAULT_ATLAS_TIMEOUT_MS = 800
LOOKUP_PROVIDER_ENV = "FW_LOOKUP_PROVIDER"
CASSO_APP_ID_ENV = "FW_CASSO_APP_ID"
CASSO_APP_SECRET_ENV = "FW_CASSO_APP_SECRET"
CASSO_BASE_URL_ENV = "FW_CASSO_BASE_URL"
LOOKUP_TIMEOUT_MS_ENV = "FW_LOOKUP_TIMEOUT_MS"
LOOKUP_PER_CLIENT_PER_MIN_ENV = "FW_LOOKUP_PER_CLIENT_PER_MIN"
LOOKUP_PER_CLIENT_PER_DAY_ENV = "FW_LOOKUP_PER_CLIENT_PER_DAY"
LOOKUP_GLOBAL_PER_DAY_ENV = "FW_LOOKUP_GLOBAL_PER_DAY"
LOOKUP_TOTAL_BUDGET_ENV = "FW_LOOKUP_TOTAL_BUDGET"
LOOKUP_RESERVED_ENV = "FW_LOOKUP_RESERVED"
LOOKUP_USE_RESERVED_ENV = "FW_LOOKUP_USE_RESERVED"
LOOKUP_SHOW_NAME_ENV = "FW_LOOKUP_SHOW_NAME"
LookupProvider = Literal["off", "casso"]
DEFAULT_CASSO_BASE_URL = "https://openapi.casso.vn"
_BASE_URL_RE = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?")
MAX_LOOKUP_NUMBER = 1_000_000
MAX_LOOKUP_TIMEOUT_MS = 10_000
_ORIGIN_RE = re.compile(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?")
_DEFAULT_PORTS = {"http": "80", "https": "443"}
MAX_PORT = 65535


def api_docs_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """`FW_API_DOCS`: on (default) serves /docs, /redoc and /openapi.json; off hides them.

    Read when the app is built, so it must not depend on the rest of the settings.
    """
    env = environ if environ is not None else os.environ
    value = env.get(API_DOCS_ENV, "").strip().lower()
    if value in ("", "on"):
        return True
    if value == "off":
        return False
    raise ConfigError(f"{API_DOCS_ENV} must be on or off")


def normalize_origin(origin: str) -> str:
    """Lower-case an origin, drop a trailing slash and a default port (`https://h:443` = `https://h`)."""
    text = origin.strip().rstrip("/").lower()
    scheme, separator, rest = text.partition("://")
    host, colon, port = rest.partition(":")
    if separator and colon and port == _DEFAULT_PORTS.get(scheme):
        return f"{scheme}://{host}"
    return text


MAX_WEB_LIMIT = 10_000
DEFAULT_NAME_INQUIRY_FILE = (
    Path(__file__).resolve().parents[2] / "data" / "mock" / "name_inquiry.json"
)


class ConfigError(RuntimeError):
    """A required setting is missing or malformed. Messages name the variable, never its value."""


def parse_api_keys(raw: str) -> dict[str, str]:
    """Parse `client:key,client:key` into {client: key}; one key per client (contract s5)."""
    keys: dict[str, str] = {}
    for item in raw.split(","):
        if not item.strip():
            continue
        client, separator, key = item.partition(":")
        client, key = client.strip(), key.strip()
        if not separator or not client or not key:
            raise ConfigError(f"{API_KEYS_ENV} must look like client:key,client:key")
        if client in keys:
            raise ConfigError(f"{API_KEYS_ENV} lists a client twice")
        keys[client] = key
    if not keys:
        raise ConfigError(f"{API_KEYS_ENV} is not set")
    if len(set(keys.values())) != len(keys):
        raise ConfigError(f"{API_KEYS_ENV} reuses a key for two clients")
    return keys


def parse_evidence_grants(
    raw: str, api_keys: Mapping[str, str]
) -> dict[str, frozenset[EvidenceSource]]:
    """Parse `client:source+source,client:source` into the evidence sources each client may send.

    Anything not listed is denied (K06 stub: a real per-client grant model waits for TV1/TV2).
    Unknown clients or sources are errors, so a typo cannot silently grant or drop a permission.
    """
    known = set(get_args(EvidenceSource))
    grants: dict[str, frozenset[EvidenceSource]] = {}
    for item in raw.split(","):
        if not item.strip():
            continue
        client, separator, listed = item.partition(":")
        client = client.strip()
        sources = frozenset(part.strip() for part in listed.split("+") if part.strip())
        if not separator or not client or not sources:
            raise ConfigError(f"{EVIDENCE_GRANTS_ENV} must look like client:source+source,...")
        if client not in api_keys:
            raise ConfigError(f"{EVIDENCE_GRANTS_ENV} names a client that has no API key")
        if client in grants:
            raise ConfigError(f"{EVIDENCE_GRANTS_ENV} lists a client twice")
        if not sources <= known:
            raise ConfigError(f"{EVIDENCE_GRANTS_ENV} names an unknown evidence source")
        grants[client] = sources  # type: ignore[assignment]  # checked against the Literal above
    return grants


def parse_group_trust_writers(raw: str, api_keys: Mapping[str, str]) -> frozenset[str]:
    """Parse `client,client` into the clients allowed to change a group's trust settings.

    Group trust decides which accounts count as the group's own, so it is deny-by-default like
    evidence grants (K09 stub). A name without an API key is an error, so a typo cannot be ignored.
    """
    writers = frozenset(part.strip() for part in raw.split(",") if part.strip())
    if not writers <= set(api_keys):
        raise ConfigError(f"{GROUP_TRUST_WRITERS_ENV} names a client that has no API key")
    return writers


def client_for_key(api_keys: Mapping[str, str], presented: str | None) -> str | None:
    """Return the client owning `presented`, comparing every key in constant time."""
    if not presented:
        return None
    found: str | None = None
    for client, key in api_keys.items():
        if hmac.compare_digest(key.encode(), presented.encode()):
            found = client
    return found


@dataclass(frozen=True, slots=True)
class WebSettings:
    """The SafeTransfer Check web page (T-23, D-064). Off unless the operator turns it on."""

    mode: WebMode = "off"
    # Origins allowed to call /web/api (scheme://host[:port]); empty = loopback only (local dev).
    trusted_origins: frozenset[str] = frozenset()
    checks_per_visitor: int = 20
    qr_per_visitor: int = 5
    checks_global: int = 60
    qr_global: int = 10
    # Controlled simulation sessions (T-42, D-114): both set = on, both absent = off.
    test_session_secret: bytes | None = field(default=None, repr=False)
    test_access_code_digests: frozenset[str] = field(default=frozenset(), repr=False)

    @property
    def test_session_enabled(self) -> bool:
        return self.test_session_secret is not None


def _parse_test_session(env: Mapping[str, str]) -> tuple[bytes | None, frozenset[str]]:
    """Read the test-session secret and access-code digests; one without the other is an error."""
    raw_secret = env.get(WEB_TEST_SESSION_SECRET_ENV, "").strip()
    raw_codes = env.get(WEB_TEST_ACCESS_CODES_ENV, "").strip()
    if not raw_secret and not raw_codes:
        return None, frozenset()
    if not raw_secret or not raw_codes:
        raise ConfigError(
            f"{WEB_TEST_SESSION_SECRET_ENV} and {WEB_TEST_ACCESS_CODES_ENV} must be set together"
        )
    try:
        secret = bytes.fromhex(raw_secret)
    except ValueError:
        raise ConfigError(f"{WEB_TEST_SESSION_SECRET_ENV} must be hex") from None
    if len(secret) < MIN_SESSION_SECRET_BYTES:
        raise ConfigError(
            f"{WEB_TEST_SESSION_SECRET_ENV} must be at least {MIN_SESSION_SECRET_BYTES} bytes"
        )
    for other in (HMAC_KEY_ENV, IDENTITY_KEY_ENV):
        value = env.get(other, "").strip()
        if value and (value.lower() == raw_secret.lower() or value.encode() == secret):
            raise ConfigError(f"{WEB_TEST_SESSION_SECRET_ENV} must differ from {other}")
    digests = frozenset(part.strip().lower() for part in raw_codes.split(",") if part.strip())
    if not digests or not all(_SHA256_HEX_RE.fullmatch(d) for d in digests):
        raise ConfigError(f"{WEB_TEST_ACCESS_CODES_ENV} must list SHA-256 hex digests")
    return secret, digests


def parse_web_settings(env: Mapping[str, str]) -> WebSettings:
    """Read the web settings; anything malformed is an error, never a silently wider setting."""
    mode = env.get(WEB_MODE_ENV, "").strip().lower() or "off"
    if mode not in get_args(WebMode):
        raise ConfigError(f"{WEB_MODE_ENV} must be off, demo or live")
    origins: set[str] = set()
    for item in env.get(WEB_TRUSTED_ORIGINS_ENV, "").split(","):
        origin = item.strip().rstrip("/")
        if not origin:
            continue
        port = origin.rpartition(":")[2] if origin.count(":") == 2 else "1"
        if (
            not _ORIGIN_RE.fullmatch(origin)
            or port.startswith("0")
            or not 1 <= int(port) <= MAX_PORT
        ):
            raise ConfigError(
                f"{WEB_TRUSTED_ORIGINS_ENV} must list origins like https://host[:port]"
            )
        origins.add(normalize_origin(origin))
    limits: dict[str, int] = {}
    for field_name, variable in WEB_LIMIT_ENVS.items():
        raw = env.get(variable, "").strip()
        if not raw:
            continue
        if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= MAX_WEB_LIMIT:
            raise ConfigError(f"{variable} must be a whole number from 1 to {MAX_WEB_LIMIT}")
        limits[field_name] = int(raw)
    if mode == "demo" and any(urlsplit(o).hostname not in LOOPBACK_ORIGIN_HOSTS for o in origins):
        raise ConfigError(
            f"{WEB_MODE_ENV}=demo is local/test only: trusted origins must be loopback"
        )
    secret, digests = _parse_test_session(env)
    return WebSettings(
        mode=mode,  # type: ignore[arg-type]  # checked against the Literal above
        trusted_origins=frozenset(origins),
        test_session_secret=secret,
        test_access_code_digests=digests,
        **limits,
    )


@dataclass(frozen=True, slots=True)
class LookupSettings:
    """Account lookup provider (T-40, D-104(G)). Off unless the operator turns it on."""

    provider: LookupProvider = "off"
    app_id: str = field(default="", repr=False)
    app_secret: str = field(default="", repr=False)
    base_url: str = DEFAULT_CASSO_BASE_URL
    timeout_ms: int = 2500
    per_client_per_min: int = 5
    per_client_per_day: int = 30
    global_per_day: int = 50
    total_budget: int | None = None
    reserved: int = 0
    use_reserved: bool = False
    # Stored for T-42 only: showing the full holder name stays off until the provider permits it
    # and the privacy review approves.
    show_name: bool = False


def _lookup_int(
    env: Mapping[str, str], variable: str, default: int, *, minimum: int, maximum: int
) -> int:
    raw = env.get(variable, "").strip()
    if not raw:
        return default
    if not raw.isascii() or not raw.isdigit() or not minimum <= int(raw) <= maximum:
        raise ConfigError(f"{variable} must be a whole number from {minimum} to {maximum}")
    return int(raw)


def _lookup_switch(env: Mapping[str, str], variable: str, on: str, off: str) -> bool:
    raw = env.get(variable, "").strip().lower() or off
    if raw not in (on, off):
        raise ConfigError(f"{variable} must be {off} or {on}")
    return raw == on


def parse_lookup_settings(env: Mapping[str, str]) -> LookupSettings:
    """Read the lookup settings; a typo or a missing required value fails at startup."""
    provider = env.get(LOOKUP_PROVIDER_ENV, "").strip().lower() or "off"
    if provider not in get_args(LookupProvider):
        raise ConfigError(f"{LOOKUP_PROVIDER_ENV} must be off or casso")
    base_url = env.get(CASSO_BASE_URL_ENV, "").strip().rstrip("/") or DEFAULT_CASSO_BASE_URL
    if not _BASE_URL_RE.fullmatch(base_url):
        raise ConfigError(f"{CASSO_BASE_URL_ENV} must be an https URL without credentials or query")
    budget_raw = env.get(LOOKUP_TOTAL_BUDGET_ENV, "").strip()
    total_budget = (
        _lookup_int(env, LOOKUP_TOTAL_BUDGET_ENV, 0, minimum=1, maximum=MAX_LOOKUP_NUMBER)
        if budget_raw
        else None
    )
    reserved = _lookup_int(env, LOOKUP_RESERVED_ENV, 0, minimum=0, maximum=MAX_LOOKUP_NUMBER)
    app_id = env.get(CASSO_APP_ID_ENV, "").strip()
    app_secret = env.get(CASSO_APP_SECRET_ENV, "").strip()
    if provider == "casso":
        if not app_id or not app_secret:
            raise ConfigError(f"{CASSO_APP_ID_ENV} and {CASSO_APP_SECRET_ENV} are required")
        if total_budget is None:
            raise ConfigError(f"{LOOKUP_TOTAL_BUDGET_ENV} is required when the provider is casso")
    if reserved and (total_budget is None or reserved > total_budget):
        raise ConfigError(f"{LOOKUP_RESERVED_ENV} must not exceed {LOOKUP_TOTAL_BUDGET_ENV}")
    return LookupSettings(
        provider=provider,  # type: ignore[arg-type]  # checked against the Literal above
        app_id=app_id,
        app_secret=app_secret,
        base_url=base_url,
        timeout_ms=_lookup_int(
            env, LOOKUP_TIMEOUT_MS_ENV, 2500, minimum=100, maximum=MAX_LOOKUP_TIMEOUT_MS
        ),
        per_client_per_min=_lookup_int(
            env, LOOKUP_PER_CLIENT_PER_MIN_ENV, 5, minimum=1, maximum=MAX_LOOKUP_NUMBER
        ),
        per_client_per_day=_lookup_int(
            env, LOOKUP_PER_CLIENT_PER_DAY_ENV, 30, minimum=1, maximum=MAX_LOOKUP_NUMBER
        ),
        global_per_day=_lookup_int(
            env, LOOKUP_GLOBAL_PER_DAY_ENV, 50, minimum=1, maximum=MAX_LOOKUP_NUMBER
        ),
        total_budget=total_budget,
        reserved=reserved,
        use_reserved=_lookup_switch(env, LOOKUP_USE_RESERVED_ENV, "1", "0"),
        show_name=_lookup_switch(env, LOOKUP_SHOW_NAME_ENV, "on", "off"),
    )


@dataclass(frozen=True, slots=True)
class NetworkSettings:
    """FraudWave Atlas, the fraud knowledge graph. Off (no URL) unless the operator sets it."""

    url: str = ""
    key: str = field(default="", repr=False)
    timeout_ms: int = DEFAULT_ATLAS_TIMEOUT_MS
    # send a keyed script fingerprint (never text) with mirrored Guardians alerts
    script_sig: bool = False


def parse_network_settings(env: Mapping[str, str]) -> NetworkSettings:
    """Plain http is accepted only for this machine: the key and account keys cross this link."""
    url = env.get(ATLAS_URL_ENV, "").strip().rstrip("/")
    if url:
        parts = urlsplit(url)
        local = parts.scheme == "http" and parts.hostname in LOOPBACK_ORIGIN_HOSTS
        if not (local or (parts.scheme == "https" and parts.hostname)):
            raise ConfigError(f"{ATLAS_URL_ENV} must be https, or http on localhost")
    return NetworkSettings(
        url=url,
        script_sig=_lookup_switch(env, ATLAS_SCRIPT_SIG_ENV, "1", "0"),
        key=env.get(ATLAS_KEY_ENV, "").strip(),
        timeout_ms=_lookup_int(
            env, ATLAS_TIMEOUT_MS_ENV, DEFAULT_ATLAS_TIMEOUT_MS, minimum=50, maximum=5000
        ),
    )


@dataclass(frozen=True, slots=True)
class Settings:
    database_url: str = field(repr=False)
    hmac_key: bytes = field(repr=False)
    api_keys: Mapping[str, str] = field(repr=False)
    name_inquiry_file: Path = DEFAULT_NAME_INQUIRY_FILE
    # Evidence sources beyond `user_report` that each client may send (K06 stub, default: none).
    evidence_grants: Mapping[str, frozenset[EvidenceSource]] = field(default_factory=dict)
    # Clients allowed to PUT group trust (K09 stub, default: none).
    group_trust_writers: frozenset[str] = frozenset()
    # The web page (T-23): off by default.
    web: WebSettings = field(default_factory=WebSettings)
    # Account lookup provider (T-40): off by default.
    lookup: LookupSettings = field(default_factory=LookupSettings)
    # FraudWave Atlas graph: off by default.
    network: NetworkSettings = field(default_factory=NetworkSettings)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = environ if environ is not None else os.environ
        override = env.get(NAME_INQUIRY_FILE_ENV, "").strip()
        api_keys = parse_api_keys(env.get(API_KEYS_ENV, ""))
        return cls(
            database_url=database_url_from_env(env),
            hmac_key=hmac_key_from_env(env),
            api_keys=api_keys,
            evidence_grants=parse_evidence_grants(env.get(EVIDENCE_GRANTS_ENV, ""), api_keys),
            group_trust_writers=parse_group_trust_writers(
                env.get(GROUP_TRUST_WRITERS_ENV, ""), api_keys
            ),
            name_inquiry_file=Path(override) if override else DEFAULT_NAME_INQUIRY_FILE,
            web=parse_web_settings(env),
            lookup=parse_lookup_settings(env),
            network=parse_network_settings(env),
        )
