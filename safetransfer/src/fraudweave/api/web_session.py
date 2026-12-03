"""Controlled simulation sessions of the web page (T-42, D-114).

A visitor who knows an access code can ask the server for a test session: a signed, expiring cookie
that lets the page use synthetic (`999000`) data. Nothing here is an account system.
- The token is stateless: `v1.<exp>.<nonce>.<sig>`, where `sig` is an HMAC-SHA256 over the expiry
  and the nonce under `FW_WEB_TEST_SESSION_SECRET`. Rotating the secret revokes every session.
- Access codes are never stored: only their SHA-256 digests are configured (constant-time compare).
- Neither the code, the cookie nor the secret is ever logged or put in an error body.
"""

import base64
import hashlib
import hmac
import secrets
import time

COOKIE_NAME = "fw_test_session"
COOKIE_PATH = "/web"
SESSION_TTL_S = 7200
MIN_CODE_LENGTH = 8
MAX_CODE_LENGTH = 128
SESSIONS_PER_VISITOR = 5  # per minute, for the code exchange only
SESSIONS_GLOBAL = 30
_TOKEN_VERSION = "v1"
_SIGNED_PREFIX = "fw-test-session|v1|"
_MAX_EXP_DIGITS = 12
_NONCE_BYTES = 16


def now_seconds() -> int:
    """Unix time in whole seconds; a function so tests can move the clock."""
    return int(time.time())


def code_digest(code: str) -> str:
    """SHA-256 hex digest of an access code, the form the operator puts in the configuration."""
    return hashlib.sha256(code.encode()).hexdigest()


def code_is_accepted(code: str, digests: frozenset[str]) -> bool:
    """Does `code` match any configured digest? Every digest is compared, in constant time."""
    presented = code_digest(code).encode()
    accepted = False
    for digest in digests:
        accepted |= hmac.compare_digest(presented, digest.encode())
    return accepted


def _signature(secret: bytes, exp: int, nonce: str) -> str:
    message = f"{_SIGNED_PREFIX}{exp}|{nonce}".encode()
    mac = hmac.new(secret, message, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def issue_token(secret: bytes, now: int) -> str:
    """A new session token valid for `SESSION_TTL_S` seconds from `now`."""
    exp = now + SESSION_TTL_S
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(_NONCE_BYTES)).rstrip(b"=").decode()
    return f"{_TOKEN_VERSION}.{exp}.{nonce}.{_signature(secret, exp, nonce)}"


def token_is_valid(secret: bytes, token: str | None, now: int) -> bool:
    """Format, signature (constant time) and lifetime: `now < exp <= now + SESSION_TTL_S`."""
    if not token or not token.isascii():
        return False
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != _TOKEN_VERSION:
        return False
    _, raw_exp, nonce, signature = parts
    if not (raw_exp.isascii() and raw_exp.isdigit() and len(raw_exp) <= _MAX_EXP_DIGITS):
        return False
    exp = int(raw_exp)
    expected = _signature(secret, exp, nonce)
    if not hmac.compare_digest(signature.encode(), expected.encode()):
        return False
    return now < exp <= now + SESSION_TTL_S
