from fastapi.testclient import TestClient

from fraudweave import __version__
from fraudweave.api.main import create_app
from fraudweave.common.contracts import CONTRACT_VERSION
from fraudweave.safetransfer.policy import POLICY_VERSION


def test_health_returns_ok_and_all_versions() -> None:
    client = TestClient(create_app())

    response = client.get("/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "app_version": __version__,
        "policy_version": POLICY_VERSION,
        "contract_version": CONTRACT_VERSION,
    }


def test_health_policy_version_is_the_one_verdicts_carry() -> None:
    # Gate G1 (SPEC s6): a client can tell which decision table it is talking to.
    assert TestClient(create_app()).get("/v1/health").json()["policy_version"] == "st-policy-0.2"


def test_health_needs_no_api_key_and_no_configuration() -> None:
    # create_app() without settings: health must not build settings, the DB or the service.
    response = TestClient(create_app()).get("/v1/health", headers={"X-API-Key": "wrong"})

    assert response.status_code == 200


def test_health_is_only_served_under_versioned_prefix() -> None:
    client = TestClient(create_app())

    assert client.get("/health").status_code == 404
