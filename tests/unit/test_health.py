from fastapi.testclient import TestClient

from fraudweave import __version__
from fraudweave.api.main import create_app


def test_health_returns_ok_and_app_version() -> None:
    client = TestClient(create_app())

    response = client.get("/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "app_version": __version__}


def test_health_is_only_served_under_versioned_prefix() -> None:
    client = TestClient(create_app())

    assert client.get("/health").status_code == 404
