"""T-35a: `FW_API_DOCS=off` hides the interactive docs; the contract export still works."""

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.config import ConfigError, api_docs_enabled

DOC_PATHS = ["/docs", "/redoc", "/openapi.json"]


@pytest.mark.parametrize("value", [None, "", "on", "ON"])
def test_docs_are_served_by_default(monkeypatch, no_config_env, value) -> None:
    if value is not None:
        monkeypatch.setenv("FW_API_DOCS", value)
    client = TestClient(create_app())

    assert [client.get(path).status_code for path in DOC_PATHS] == [200, 200, 200]


def test_off_removes_every_docs_route_but_not_health_or_the_schema(
    monkeypatch, no_config_env
) -> None:
    monkeypatch.setenv("FW_API_DOCS", "off")
    app = create_app()
    client = TestClient(app)

    assert [client.get(path).status_code for path in DOC_PATHS] == [404, 404, 404]
    assert client.get("/v1/health").status_code == 200
    assert "/v1/transfer-risk" in app.openapi()["paths"]  # export_openapi.py uses this


def test_an_unknown_value_is_refused() -> None:
    with pytest.raises(ConfigError):
        api_docs_enabled({"FW_API_DOCS": "maybe"})
