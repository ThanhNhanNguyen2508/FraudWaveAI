"""The web page works with settings read from the process environment, as `uvicorn` runs it.

The web tests inject a ready-made `Settings`, so a variable that `Settings.from_env` rejects never
showed up in them: the page answered 500 `internal_error` on the first request of a real server
(T-42 acceptance: `FW_LOOKUP_PROVIDER=disabled`, which is not a value; the values are `off` and
`casso`). These tests start from the environment, like the real process.
"""

from collections.abc import Mapping
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.config import ConfigError, Settings

ROOT = Path(__file__).resolve().parents[2]
ORIGIN = "http://localhost"  # the Host a local page is served from
REQUIRED = {
    "DATABASE_URL": "postgresql://u:p@localhost:1/none",  # never opened by the page
    "API_KEYS": "web:test-only-web-key-0123456789",
}
ASSETS = ("app.js", "logic.js", "style.css", "jsQR-1.4.0.js")


def _environment(monkeypatch: pytest.MonkeyPatch, hmac_key: bytes, **extra: str) -> None:
    for name, value in {**REQUIRED, "FW_HMAC_KEY": hmac_key.decode(), **extra}.items():
        monkeypatch.setenv(name, value)


def _client() -> TestClient:
    return TestClient(create_app(), base_url=ORIGIN)


@pytest.mark.usefixtures("no_config_env")
@pytest.mark.parametrize("lookup", ["off", "unset"])
def test_the_page_and_its_assets_load_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, hmac_key: bytes, lookup: str
) -> None:
    extra = {"FW_WEB_MODE": "live"}
    if lookup == "off":
        extra["FW_LOOKUP_PROVIDER"] = "off"
    _environment(monkeypatch, hmac_key, **extra)

    with _client() as client:
        page = client.get("/web")
        assert page.status_code == 200 and "text/html" in page.headers["content-type"]
        for name in ASSETS:
            asset = client.get(f"/web/assets/{name}")
            assert asset.status_code == 200, name
            assert asset.content, name


@pytest.mark.usefixtures("no_config_env")
def test_a_provider_value_that_is_not_off_or_casso_is_a_config_error(
    monkeypatch: pytest.MonkeyPatch, hmac_key: bytes
) -> None:
    _environment(monkeypatch, hmac_key, FW_WEB_MODE="live", FW_LOOKUP_PROVIDER="disabled")

    with pytest.raises(ConfigError, match="FW_LOOKUP_PROVIDER must be off or casso"):
        Settings.from_env()


@pytest.mark.usefixtures("no_config_env")
def test_every_value_in_env_example_is_accepted_by_the_parser(
    monkeypatch: pytest.MonkeyPatch, hmac_key: bytes
) -> None:
    """The template is what operators copy: its non-empty settings must parse."""
    template: Mapping[str, str] = {}
    for line in (ROOT / ".env.example").read_text("utf-8").splitlines():
        text = line.strip()
        if text and not text.startswith("#") and "=" in text:
            name, _, value = text.partition("=")
            if value.strip():
                template = {**template, name.strip(): value.strip()}
    # Secrets are placeholders there: keep the ones this test supplies itself.
    for own in ("FW_HMAC_KEY", "DATABASE_URL", "API_KEYS", "POSTGRES_PASSWORD"):
        template = {k: v for k, v in template.items() if k != own}
    for name, value in template.items():
        monkeypatch.setenv(name, value)
    _environment(monkeypatch, hmac_key)

    assert Settings.from_env().lookup.provider in {"off", "casso"}
