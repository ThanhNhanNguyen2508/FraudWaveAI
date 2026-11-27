"""Shared test fixtures. Keys here are fake and must never be reused outside tests."""

import pytest


@pytest.fixture
def hmac_key() -> bytes:
    """A fake FW_HMAC_KEY (UTF-8 bytes of a 40-character string) for recipient_key tests."""
    return b"unit-test-only-hmac-key-0123456789abcdef"
