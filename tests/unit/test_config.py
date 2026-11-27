"""App settings from the environment (T-19): parsing, secrecy and constant-time key lookup."""

import pytest

from fraudweave.config import ConfigError, Settings, client_for_key, parse_api_keys

ENV = {
    "DATABASE_URL": "postgresql://fraudweave:db-password-xyz@localhost:5432/fraudweave",
    "FW_HMAC_KEY": "unit-test-only-hmac-key-0123456789abcdef",
    "API_KEYS": "web:key-web-123,simulator:key-sim-456",
}


def test_api_keys_parse_into_one_key_per_client() -> None:
    assert parse_api_keys("web:aaa, simulator : bbb ,") == {"web": "aaa", "simulator": "bbb"}


@pytest.mark.parametrize(
    "raw",
    ["", "   ", ",", "web", "web:", ":key", "web:a,web:b", "web:same,sim:same"],
    ids=[
        "empty",
        "blank",
        "comma",
        "no-colon",
        "no-key",
        "no-client",
        "duplicate-client",
        "reused-key",
    ],
)
def test_bad_api_keys_are_rejected_without_echoing_them(raw: str) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_api_keys(raw)

    assert "API_KEYS" in str(caught.value)


@pytest.mark.parametrize("raw", ["web:secret-AAA,web:secret-BBB", "web:secret-CCC,sim:secret-CCC"])
def test_error_messages_never_echo_key_values(raw: str) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_api_keys(raw)

    assert "secret-" not in str(caught.value)


def test_a_key_may_contain_a_colon() -> None:
    assert parse_api_keys("web:ab:cd") == {"web": "ab:cd"}


def test_client_for_key_matches_exactly() -> None:
    keys = {"web": "aaa", "simulator": "bbb"}

    assert client_for_key(keys, "aaa") == "web"
    assert client_for_key(keys, "bbb") == "simulator"
    assert client_for_key(keys, "aab") is None
    assert client_for_key(keys, "aaa ") is None
    assert client_for_key(keys, "") is None
    assert client_for_key(keys, None) is None


def test_settings_from_env_never_shows_secrets_in_repr() -> None:
    settings = Settings.from_env(ENV)

    shown = repr(settings)
    assert "db-password-xyz" not in shown
    assert "key-web-123" not in shown
    assert "unit-test-only-hmac-key" not in shown
    assert settings.database_url.startswith("postgresql+psycopg://")
    assert settings.api_keys["web"] == "key-web-123"


@pytest.mark.parametrize("missing", ["DATABASE_URL", "FW_HMAC_KEY", "API_KEYS"])
def test_a_missing_setting_names_the_variable_not_a_value(missing: str) -> None:
    env = {k: v for k, v in ENV.items() if k != missing}

    with pytest.raises(Exception) as caught:  # noqa: PT011  (three different error types)
        Settings.from_env(env)

    assert missing in str(caught.value)
    assert not any(secret in str(caught.value) for secret in ("db-password-xyz", "key-web-123"))


def test_the_name_inquiry_file_can_be_overridden() -> None:
    settings = Settings.from_env({**ENV, "FW_NAME_INQUIRY_FILE": "/tmp/holders.json"})

    assert settings.name_inquiry_file.name == "holders.json"
