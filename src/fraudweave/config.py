"""App configuration from the environment (T-19). Secrets never appear in repr, logs or errors."""

import hmac
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, get_args

from fraudweave.common.contracts import EvidenceSource
from fraudweave.common.hashing import hmac_key_from_env
from fraudweave.storage.db import database_url_from_env

API_KEYS_ENV = "API_KEYS"
NAME_INQUIRY_FILE_ENV = "FW_NAME_INQUIRY_FILE"
EVIDENCE_GRANTS_ENV = "FW_EVIDENCE_GRANTS"
GROUP_TRUST_WRITERS_ENV = "FW_GROUP_TRUST_WRITERS"
WEB_MODE_ENV = "FW_WEB_MODE"
WEB_TRUSTED_ORIGINS_ENV = "FW_WEB_TRUSTED_ORIGINS"
WEB_LIMIT_ENVS = {
    "checks_per_visitor": "FW_WEB_CHECKS_PER_MIN",
    "qr_per_visitor": "FW_WEB_QR_PER_MIN",
    "checks_global": "FW_WEB_GLOBAL_CHECKS_PER_MIN",
    "qr_global": "FW_WEB_GLOBAL_QR_PER_MIN",
}
WebMode = Literal["off", "demo", "live"]
_ORIGIN_RE = re.compile(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?")
_DEFAULT_PORTS = {"http": "80", "https": "443"}
MAX_PORT = 65535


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
    return WebSettings(mode=mode, trusted_origins=frozenset(origins), **limits)  # type: ignore[arg-type]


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
        )
