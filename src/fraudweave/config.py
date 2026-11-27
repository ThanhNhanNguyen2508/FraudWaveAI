"""App configuration from the environment (T-19). Secrets never appear in repr, logs or errors."""

import hmac
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from fraudweave.common.hashing import hmac_key_from_env
from fraudweave.storage.db import database_url_from_env

API_KEYS_ENV = "API_KEYS"
NAME_INQUIRY_FILE_ENV = "FW_NAME_INQUIRY_FILE"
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

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = environ if environ is not None else os.environ
        override = env.get(NAME_INQUIRY_FILE_ENV, "").strip()
        return cls(
            database_url=database_url_from_env(env),
            hmac_key=hmac_key_from_env(env),
            api_keys=parse_api_keys(env.get(API_KEYS_ENV, "")),
            name_inquiry_file=Path(override) if override else DEFAULT_NAME_INQUIRY_FILE,
        )
