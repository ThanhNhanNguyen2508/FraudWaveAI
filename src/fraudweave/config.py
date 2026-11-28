"""App configuration from the environment (T-19). Secrets never appear in repr, logs or errors."""

import hmac
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import get_args

from fraudweave.common.contracts import EvidenceSource
from fraudweave.common.hashing import hmac_key_from_env
from fraudweave.storage.db import database_url_from_env

API_KEYS_ENV = "API_KEYS"
NAME_INQUIRY_FILE_ENV = "FW_NAME_INQUIRY_FILE"
EVIDENCE_GRANTS_ENV = "FW_EVIDENCE_GRANTS"
GROUP_TRUST_WRITERS_ENV = "FW_GROUP_TRUST_WRITERS"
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
class Settings:
    database_url: str = field(repr=False)
    hmac_key: bytes = field(repr=False)
    api_keys: Mapping[str, str] = field(repr=False)
    name_inquiry_file: Path = DEFAULT_NAME_INQUIRY_FILE
    # Evidence sources beyond `user_report` that each client may send (K06 stub, default: none).
    evidence_grants: Mapping[str, frozenset[EvidenceSource]] = field(default_factory=dict)
    # Clients allowed to PUT group trust (K09 stub, default: none).
    group_trust_writers: frozenset[str] = frozenset()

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
        )
