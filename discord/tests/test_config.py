from __future__ import annotations

import pytest

from fraudweave_tv2.config import Settings, SettingsError


def _set_required_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DISCORD_BOT_TOKEN", "test-token")
    monkeypatch.setenv("API_BASE_URL", "http://localhost:8000")
    monkeypatch.setenv("API_KEY", "test-api-key")
    monkeypatch.setenv("FW_IDENTITY_HMAC_KEY", "test-identity-key-at-least-32-chars")
    monkeypatch.setenv("DISCORD_GUILD_IDS", "123456789012345678")
    monkeypatch.setenv("DISCORD_CHANNEL_IDS", "234567890123456789")


def test_settings_hide_secrets_from_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_required_env(monkeypatch)
    settings = Settings.from_env()
    assert "test-token" not in repr(settings)
    assert "test-api-key" not in repr(settings)
    assert "test-identity-key-at-least-32-chars" not in repr(settings)
    assert settings.guild_ids == frozenset({123456789012345678})
    assert not settings.delete_tier3_messages
    assert settings.safe_transfer_mode == "live"


def test_settings_require_allowlists(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("DISCORD_SCREEN_SCOPE", "channels")
    monkeypatch.setenv("DISCORD_CHANNEL_IDS", "")
    with pytest.raises(SettingsError, match="DISCORD_CHANNEL_IDS"):
        Settings.from_env()


def test_settings_reject_non_https_external_api(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("API_BASE_URL", "http://api.example.test")
    with pytest.raises(SettingsError, match="HTTPS"):
        Settings.from_env()


def test_settings_reject_api_base_url_with_path_or_invalid_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("API_BASE_URL", "https://api.example.test/v1")
    with pytest.raises(SettingsError, match="API_BASE_URL"):
        Settings.from_env()
    monkeypatch.setenv("API_BASE_URL", "https://api.example.test:not-a-port")
    with pytest.raises(SettingsError, match="API_BASE_URL"):
        Settings.from_env()


def test_settings_reject_invalid_boolean_without_echoing_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("DELETE_TIER3_MESSAGES", "maybe")
    with pytest.raises(SettingsError, match="DELETE_TIER3_MESSAGES"):
        Settings.from_env()


@pytest.mark.parametrize("value", ["", "short"])
def test_settings_require_identity_key(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("FW_IDENTITY_HMAC_KEY", value)
    with pytest.raises(SettingsError, match="FW_IDENTITY_HMAC_KEY"):
        Settings.from_env()


@pytest.mark.parametrize(("value", "expected"), [("demo", "demo"), ("live", "live")])
def test_settings_accept_transfer_mode(
    monkeypatch: pytest.MonkeyPatch, value: str, expected: str
) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("SAFE_TRANSFER_MODE", value)
    assert Settings.from_env().safe_transfer_mode == expected


def test_settings_reject_unknown_transfer_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("SAFE_TRANSFER_MODE", "staging")
    with pytest.raises(SettingsError, match="SAFE_TRANSFER_MODE"):
        Settings.from_env()


def test_settings_allow_demo_webhook_ids_only_in_demo_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("SAFE_TRANSFER_MODE", "demo")
    monkeypatch.setenv("DISCORD_DEMO_WEBHOOK_IDS", "999888777666555444")
    settings = Settings.from_env()
    assert settings.demo_webhook_ids == frozenset({999888777666555444})

    monkeypatch.setenv("SAFE_TRANSFER_MODE", "live")
    with pytest.raises(SettingsError, match="DISCORD_DEMO_WEBHOOK_IDS"):
        Settings.from_env()


def test_guild_scope_is_the_default_and_needs_no_channel_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.delenv("DISCORD_SCREEN_SCOPE", raising=False)
    monkeypatch.setenv("DISCORD_CHANNEL_IDS", "")
    settings = Settings.from_env()
    assert settings.screen_scope == "guild" and settings.all_channels


def test_moderator_role_requires_a_moderator_channel(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("DISCORD_MOD_ROLE_ID", "345678901234567890")
    monkeypatch.setenv("DISCORD_MOD_CHANNEL_ID", "")
    with pytest.raises(SettingsError, match="DISCORD_MOD_ROLE_ID"):
        Settings.from_env()
    monkeypatch.setenv("DISCORD_MOD_CHANNEL_ID", "456789012345678901")
    assert Settings.from_env().mod_role_id == 345678901234567890


def test_unknown_screen_scope_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_required_env(monkeypatch)
    monkeypatch.setenv("DISCORD_SCREEN_SCOPE", "everything")
    with pytest.raises(SettingsError, match="DISCORD_SCREEN_SCOPE"):
        Settings.from_env()
