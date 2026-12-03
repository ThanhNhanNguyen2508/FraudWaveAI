from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

from fraudweave_tv2.identity_hashes import identity_key_from_env


class SettingsError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    discord_token: str = field(repr=False)
    api_base_url: str
    api_key: str = field(repr=False)
    identity_hmac_key: bytes = field(repr=False)
    guild_ids: frozenset[int]
    channel_ids: frozenset[int]
    mod_channel_id: int | None
    safe_transfer_web_url: str | None
    delete_tier3_messages: bool = False
    safe_transfer_mode: Literal["live", "demo"] = "live"
    demo_webhook_ids: frozenset[int] = frozenset()

    @classmethod
    def from_env(cls) -> Settings:
        token = _required("DISCORD_BOT_TOKEN")
        api_key = _required("API_KEY")
        try:
            identity_hmac_key = identity_key_from_env()
        except ValueError as exc:
            raise SettingsError(str(exc)) from None
        base_url = _required("API_BASE_URL")
        _validate_url(base_url, "API_BASE_URL")
        guild_ids = _parse_ids("DISCORD_GUILD_IDS", required=True)
        channel_ids = _parse_ids("DISCORD_CHANNEL_IDS", required=True)
        mod_ids = _parse_ids("DISCORD_MOD_CHANNEL_ID", required=False)
        if len(mod_ids) > 1:
            raise SettingsError("DISCORD_MOD_CHANNEL_ID must contain one ID")
        web_url = os.environ.get("SAFE_TRANSFER_WEB_URL") or None
        if web_url:
            _validate_url(web_url, "SAFE_TRANSFER_WEB_URL")
        delete_tier3 = _parse_bool(os.environ.get("DELETE_TIER3_MESSAGES", "false"))
        mode = os.environ.get("SAFE_TRANSFER_MODE", "live").strip()
        if mode not in {"live", "demo"}:
            raise SettingsError("SAFE_TRANSFER_MODE must be live or demo")
        demo_webhook_ids = _parse_ids("DISCORD_DEMO_WEBHOOK_IDS", required=False)
        if demo_webhook_ids and mode != "demo":
            raise SettingsError(
                "DISCORD_DEMO_WEBHOOK_IDS is only allowed when SAFE_TRANSFER_MODE=demo"
            )
        return cls(
            discord_token=token,
            api_base_url=base_url,
            api_key=api_key,
            identity_hmac_key=identity_hmac_key,
            guild_ids=guild_ids,
            channel_ids=channel_ids,
            mod_channel_id=next(iter(mod_ids), None),
            safe_transfer_web_url=web_url,
            delete_tier3_messages=delete_tier3,
            safe_transfer_mode=mode,
            demo_webhook_ids=demo_webhook_ids,
        )


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SettingsError(f"{name} must be configured")
    if "\r" in value or "\n" in value:
        raise SettingsError(f"{name} contains invalid characters")
    return value


def _parse_ids(name: str, *, required: bool) -> frozenset[int]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        if required:
            raise SettingsError(f"{name} must contain at least one Discord ID")
        return frozenset()
    tokens = raw.split(",")
    try:
        values = {int(token.strip()) for token in tokens}
    except ValueError:
        raise SettingsError(f"{name} must be a comma-separated list of numeric IDs") from None
    if any(value <= 0 for value in values):
        raise SettingsError(f"{name} must contain positive IDs")
    return frozenset(values)


def _validate_url(value: str, name: str) -> None:
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        raise SettingsError(
            f"{name} must be an HTTP(S) URL without credentials or query parameters"
        ) from None
    if (
        parsed.scheme not in {"https", "http"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise SettingsError(
            f"{name} must be an HTTP(S) URL without credentials or query parameters"
        )
    if name == "API_BASE_URL" and parsed.path not in {"", "/"}:
        raise SettingsError(f"{name} must be an HTTP(S) origin without a path")
    if parsed.scheme != "https" and hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise SettingsError(f"{name} must use HTTPS outside localhost")


def _parse_bool(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized not in {"true", "false"}:
        raise SettingsError("DELETE_TIER3_MESSAGES must be true or false")
    return normalized == "true"
