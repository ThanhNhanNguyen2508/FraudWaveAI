"""Test-session tokens, access codes and their configuration (T-42, D-114). No database."""

import hashlib

import pytest

from fraudweave.api import web_session
from fraudweave.config import ConfigError, Settings, WebSettings, parse_web_settings

SECRET = bytes.fromhex("ab" * 32)
OTHER_SECRET = bytes.fromhex("cd" * 32)
NOW = 1_800_000_000
CODE = "correct horse battery"
DIGEST = hashlib.sha256(CODE.encode()).hexdigest()
ENV = {
    "DATABASE_URL": "postgresql://fraudweave:db-password-xyz@localhost:5432/fraudweave",
    "FW_HMAC_KEY": "unit-test-only-hmac-key-0123456789abcdef",
    "API_KEYS": "web:key-web-123",
}


# --- token ---------------------------------------------------------------------------------------


def test_a_fresh_token_is_valid_until_its_expiry() -> None:
    token = web_session.issue_token(SECRET, NOW)

    assert token.startswith("v1.") and token.count(".") == 3
    assert web_session.token_is_valid(SECRET, token, NOW)
    assert web_session.token_is_valid(SECRET, token, NOW + web_session.SESSION_TTL_S - 1)
    assert not web_session.token_is_valid(SECRET, token, NOW + web_session.SESSION_TTL_S)
    assert not web_session.token_is_valid(SECRET, token, NOW + web_session.SESSION_TTL_S + 1)


def test_two_tokens_differ_by_nonce() -> None:
    assert web_session.issue_token(SECRET, NOW) != web_session.issue_token(SECRET, NOW)


def test_a_token_from_another_secret_is_refused() -> None:
    token = web_session.issue_token(OTHER_SECRET, NOW)

    assert not web_session.token_is_valid(SECRET, token, NOW)


@pytest.mark.parametrize("field", [1, 2, 3])
def test_a_tampered_token_is_refused(field: int) -> None:
    parts = web_session.issue_token(SECRET, NOW).split(".")
    parts[field] = parts[field][:-1] + ("A" if parts[field][-1] != "A" else "B")

    assert not web_session.token_is_valid(SECRET, ".".join(parts), NOW)


def test_an_expiry_pushed_into_the_future_is_refused() -> None:
    _, exp, nonce, _signature = web_session.issue_token(SECRET, NOW).split(".")
    stretched = int(exp) + 10_000
    forged = f"v1.{stretched}.{nonce}.{web_session._signature(SECRET, stretched, nonce)}"

    assert not web_session.token_is_valid(SECRET, forged, NOW)  # right signature, exp too far


def test_a_token_whose_expiry_is_too_far_even_when_signed_is_refused() -> None:
    far = NOW + web_session.SESSION_TTL_S + 1
    token = f"v1.{far}.n.{web_session._signature(SECRET, far, 'n')}"

    assert not web_session.token_is_valid(SECRET, token, NOW)


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "v1",
        "v1.1.2",
        "v2.1.2.3",
        "v1.x.y.z",
        "v1.-5.n.s",
        "v1." + "9" * 30 + ".n.s",
        "é.1.2.3",
    ],
)
def test_malformed_tokens_are_refused(token) -> None:
    assert not web_session.token_is_valid(SECRET, token, NOW)


# --- access codes --------------------------------------------------------------------------------


def test_a_code_matches_only_its_own_digest() -> None:
    digests = frozenset({DIGEST, hashlib.sha256(b"another code 1").hexdigest()})

    assert web_session.code_is_accepted(CODE, digests)
    assert not web_session.code_is_accepted(CODE + " ", digests)
    assert not web_session.code_is_accepted(DIGEST, digests)  # the digest is not the code
    assert not web_session.code_is_accepted(CODE, frozenset())


# --- configuration -------------------------------------------------------------------------------


def _web(**extra: str) -> WebSettings:
    return parse_web_settings({"FW_WEB_MODE": "live", **extra})


def test_the_feature_is_off_when_neither_variable_is_set() -> None:
    web = _web()

    assert not web.test_session_enabled
    assert web.test_session_secret is None and web.test_access_code_digests == frozenset()


def test_both_variables_turn_it_on() -> None:
    web = _web(
        FW_WEB_TEST_SESSION_SECRET=SECRET.hex(), FW_WEB_TEST_ACCESS_CODES=f"{DIGEST.upper()}, "
    )

    assert web.test_session_enabled
    assert web.test_session_secret == SECRET
    assert web.test_access_code_digests == frozenset({DIGEST})


@pytest.mark.parametrize(
    "extra",
    [
        {"FW_WEB_TEST_SESSION_SECRET": "ab" * 32},
        {"FW_WEB_TEST_ACCESS_CODES": DIGEST},
    ],
    ids=["secret-only", "codes-only"],
)
def test_only_one_of_the_two_is_a_config_error(extra) -> None:
    with pytest.raises(ConfigError, match="must be set together"):
        _web(**extra)


@pytest.mark.parametrize(
    ("secret", "message"),
    [("zz" * 32, "must be hex"), ("ab" * 31, "at least 32 bytes"), ("abc", "must be hex")],
)
def test_a_bad_secret_is_refused_without_echoing_it(secret: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message) as caught:
        _web(FW_WEB_TEST_SESSION_SECRET=secret, FW_WEB_TEST_ACCESS_CODES=DIGEST)

    assert secret not in str(caught.value)


@pytest.mark.parametrize("codes", ["not-a-digest", DIGEST[:-1], f"{DIGEST},oops", ","])
def test_access_codes_must_be_sha256_digests(codes: str) -> None:
    with pytest.raises(ConfigError, match="SHA-256"):
        _web(FW_WEB_TEST_SESSION_SECRET=SECRET.hex(), FW_WEB_TEST_ACCESS_CODES=codes)


def test_the_session_secret_must_differ_from_the_recipient_and_identity_keys() -> None:
    same = SECRET.hex()
    for variable in ("FW_HMAC_KEY", "FW_IDENTITY_HMAC_KEY"):
        with pytest.raises(ConfigError, match=f"differ from {variable}"):
            _web(
                **{variable: same},
                FW_WEB_TEST_SESSION_SECRET=same,
                FW_WEB_TEST_ACCESS_CODES=DIGEST,
            )


def test_secrets_and_digests_never_show_in_repr() -> None:
    settings = Settings.from_env(
        {
            **ENV,
            "FW_WEB_MODE": "live",
            "FW_WEB_TEST_SESSION_SECRET": SECRET.hex(),
            "FW_WEB_TEST_ACCESS_CODES": DIGEST,
        }
    )

    shown = repr(settings) + repr(settings.web)
    assert SECRET.hex() not in shown and DIGEST not in shown and repr(SECRET) not in shown


@pytest.mark.parametrize(
    "origins",
    [
        "https://check.example.org",
        "http://localhost:8000,https://check.example.org",
        "http://10.0.0.5",
    ],
)
def test_demo_mode_is_refused_with_a_public_trusted_origin(origins: str) -> None:
    with pytest.raises(ConfigError, match="local/test only"):
        parse_web_settings({"FW_WEB_MODE": "demo", "FW_WEB_TRUSTED_ORIGINS": origins})


@pytest.mark.parametrize(
    "origins", ["", "http://localhost:8000", "http://127.0.0.1:9000,http://localhost"]
)
def test_demo_mode_is_allowed_locally(origins: str) -> None:
    assert (
        parse_web_settings({"FW_WEB_MODE": "demo", "FW_WEB_TRUSTED_ORIGINS": origins}).mode
        == "demo"
    )


def test_live_mode_may_have_public_origins() -> None:
    web = parse_web_settings(
        {"FW_WEB_MODE": "live", "FW_WEB_TRUSTED_ORIGINS": "https://check.example.org"}
    )

    assert web.trusted_origins == frozenset({"https://check.example.org"})
