"""Tests never depend on the developer's terminal: the shared fixture clears every setting.

Regression for TV3's run (29/11): with API_KEYS exported in PowerShell, a "missing configuration"
test answered 401 instead of 500.
"""

import pytest
from fastapi.testclient import TestClient

from conftest import clear_config_env, config_env_names
from fraudweave.api.main import create_app
from fraudweave.config import Settings

FAKE = {
    "API_KEYS": "dev:fake-terminal-key-0123456789",
    "DATABASE_URL": "postgresql://u:p@127.0.0.1:1/fake_test",
    "FW_HMAC_KEY": "fake-terminal-hmac-key-0123456789abcdef",
    "FW_WEB_MODE": "demo",
    "FW_EVIDENCE_GRANTS": "dev:public_warning",
    "FW_GROUP_TRUST_WRITERS": "dev",
}


class _Recording(dict):
    """An environment that records every name looked up and answers with valid fake values."""

    def __init__(self) -> None:
        super().__init__(FAKE)
        self.seen: set[str] = set()

    def get(self, key, default=None):  # type: ignore[override]
        self.seen.add(key)
        return super().get(key, default)

    def __getitem__(self, key):  # type: ignore[override]
        self.seen.add(key)
        return super().__getitem__(key)


def test_config_env_names_cover_every_variable_from_env_reads() -> None:
    environ = _Recording()

    Settings.from_env(environ)

    assert environ.seen <= config_env_names(), sorted(environ.seen - config_env_names())


def test_a_configured_terminal_does_not_leak_into_a_missing_configuration_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in FAKE.items():  # the leak: a developer's shell with settings exported
        monkeypatch.setenv(name, value)
    clear_config_env(monkeypatch)

    response = TestClient(create_app(), raise_server_exceptions=False).post(
        "/v1/transfer-risk",
        json={"recipient": {"bank": "VCB", "account_no": "9990000000001"}, "amount_band": "lt_1m"},
        headers={"X-API-Key": ["dev", "fake-terminal-key-0123456789"][1]},
    )

    assert response.status_code == 500  # with the fake API_KEYS still set this was a 401 or 503
    assert response.json()["error"]["code"] == "internal_error"
