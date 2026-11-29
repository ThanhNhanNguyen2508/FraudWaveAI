"""App settings from the environment (T-19): parsing, secrecy and constant-time key lookup."""

import pytest

from fraudweave.config import (
    ConfigError,
    Settings,
    client_for_key,
    parse_api_keys,
    parse_evidence_grants,
    parse_group_trust_writers,
)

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


KEYS = {"bot": "k1", "loader": "k2"}


def test_evidence_grants_parse_per_client() -> None:
    parsed = parse_evidence_grants("bot:mod_confirmed+user_report, loader:curated_feed", KEYS)

    assert parsed == {
        "bot": frozenset({"mod_confirmed", "user_report"}),
        "loader": frozenset({"curated_feed"}),
    }


def test_no_grants_by_default() -> None:
    assert parse_evidence_grants("", KEYS) == {}
    assert Settings.from_env(ENV).evidence_grants == {}


@pytest.mark.parametrize(
    "raw",
    [
        "bot",
        "bot:",
        ":curated_feed",
        "ghost:curated_feed",
        "bot:admin",
        "bot:curated_feed,bot:simulation",
    ],
    ids=["no-colon", "no-source", "no-client", "unknown-client", "unknown-source", "duplicate"],
)
def test_a_bad_grant_fails_at_startup_instead_of_silently_granting(raw: str) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_evidence_grants(raw, KEYS)

    assert "FW_EVIDENCE_GRANTS" in str(caught.value)


def test_grants_are_read_from_the_environment() -> None:
    settings = Settings.from_env({**ENV, "FW_EVIDENCE_GRANTS": "web:mod_confirmed"})

    assert settings.evidence_grants == {"web": frozenset({"mod_confirmed"})}


def test_group_trust_writers_parse_and_default_to_nobody() -> None:
    assert parse_group_trust_writers("bot, loader ,", KEYS) == {"bot", "loader"}
    assert parse_group_trust_writers("", KEYS) == frozenset()
    assert Settings.from_env(ENV).group_trust_writers == frozenset()


def test_a_writer_without_an_api_key_fails_at_startup() -> None:
    with pytest.raises(ConfigError) as caught:
        parse_group_trust_writers("bot,ghost", KEYS)

    assert "FW_GROUP_TRUST_WRITERS" in str(caught.value) and "ghost" not in str(caught.value)


def test_group_trust_writers_are_read_from_the_environment() -> None:
    settings = Settings.from_env({**ENV, "FW_GROUP_TRUST_WRITERS": "web"})

    assert settings.group_trust_writers == frozenset({"web"})


# --- the web page switch (T-23, D-064) -----------------------------------------------------


def test_the_web_page_is_off_by_default_with_the_agreed_limits() -> None:
    web = Settings.from_env(ENV).web

    assert web.mode == "off"
    assert web.trusted_origins == frozenset()
    assert (web.checks_per_visitor, web.qr_per_visitor) == (20, 5)
    assert (web.checks_global, web.qr_global) == (60, 10)


@pytest.mark.parametrize("mode", ["off", "demo", "live", " DEMO "])
def test_the_web_mode_is_read_from_the_environment(mode) -> None:
    assert Settings.from_env({**ENV, "FW_WEB_MODE": mode}).web.mode == mode.strip().lower()


@pytest.mark.parametrize("mode", ["on", "true", "1", "demo,live", "production"])
def test_a_bad_web_mode_is_an_error_not_a_default(mode) -> None:
    with pytest.raises(ConfigError, match="FW_WEB_MODE"):
        Settings.from_env({**ENV, "FW_WEB_MODE": mode})


def test_trusted_origins_and_limits_are_configurable() -> None:
    env = {
        **ENV,
        "FW_WEB_TRUSTED_ORIGINS": "https://Check.Example.org/, http://localhost:8000",
        "FW_WEB_CHECKS_PER_MIN": "30",
        "FW_WEB_QR_PER_MIN": "7",
        "FW_WEB_GLOBAL_CHECKS_PER_MIN": "90",
        "FW_WEB_GLOBAL_QR_PER_MIN": "12",
    }

    web = Settings.from_env(env).web

    assert web.trusted_origins == {"https://check.example.org", "http://localhost:8000"}
    assert (web.checks_per_visitor, web.qr_per_visitor) == (30, 7)
    assert (web.checks_global, web.qr_global) == (90, 12)


@pytest.mark.parametrize(
    "origins",
    ["check.example.org", "https://check.example.org/path", "ftp://x.example", "https://a b", "*"],
)
def test_a_malformed_trusted_origin_is_an_error(origins) -> None:
    with pytest.raises(ConfigError, match="FW_WEB_TRUSTED_ORIGINS"):
        Settings.from_env({**ENV, "FW_WEB_TRUSTED_ORIGINS": origins})


@pytest.mark.parametrize("value", ["0", "-1", "abc", "1.5", "10001", "٣"])
@pytest.mark.parametrize(
    "variable",
    [
        "FW_WEB_CHECKS_PER_MIN",
        "FW_WEB_QR_PER_MIN",
        "FW_WEB_GLOBAL_CHECKS_PER_MIN",
        "FW_WEB_GLOBAL_QR_PER_MIN",
    ],
)
def test_a_bad_web_limit_is_an_error_that_names_the_variable(variable, value) -> None:
    with pytest.raises(ConfigError, match=variable):
        Settings.from_env({**ENV, variable: value})


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTPS://Check.Example.org/", "https://check.example.org"),
        ("https://check.example.org:443", "https://check.example.org"),
        ("http://localhost:80", "http://localhost"),
        ("http://localhost:8000", "http://localhost:8000"),
        ("https://check.example.org:80", "https://check.example.org:80"),
    ],
)
def test_origins_are_normalised_so_a_default_port_matches(raw, expected) -> None:
    from fraudweave.config import normalize_origin

    assert normalize_origin(raw) == expected


def test_a_trusted_origin_with_an_impossible_port_is_an_error() -> None:
    with pytest.raises(ConfigError, match="FW_WEB_TRUSTED_ORIGINS"):
        Settings.from_env({**ENV, "FW_WEB_TRUSTED_ORIGINS": "https://check.example.org:99999"})


@pytest.mark.parametrize("origin", ["https://h:0", "https://h:0443", "https://h:65536"])
def test_a_trusted_origin_port_must_be_1_to_65535_without_a_leading_zero(origin) -> None:
    with pytest.raises(ConfigError, match="FW_WEB_TRUSTED_ORIGINS"):
        Settings.from_env({**ENV, "FW_WEB_TRUSTED_ORIGINS": origin})
