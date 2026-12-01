"""GET /v1/registry/orgs: auth, rate limit, query handling, response shape (T-22).

Stub service for the HTTP behaviour; the last test uses the seeded Postgres and is skipped without
FW_TEST_DATABASE_URL.
"""

from datetime import date

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.main import create_app
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.common.contracts import RegistryOrg, RegistryOrgsResponse
from fraudweave.config import Settings
from fraudweave.registry.service import OrgRegistryService
from fraudweave.storage.db import make_session_factory

KEY = "test-only-api-key-0123456789"
URL = "/v1/registry/orgs"


def _org() -> RegistryOrg:
    return RegistryOrg(
        org_id="evn_demo",
        name="EVN demo",
        aliases=["EVN demo"],
        domains=["evn.example.invalid"],
        hotlines=["19009000"],
        official_account_keys=["rk_" + "0" * 32],
        never_asks=["transfer"],
        source_url="https://example.invalid/evn",
        verified_at=date(2026, 11, 24),
        is_synthetic=True,
    )


class StubService:
    def __init__(self, outcome=None) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str | None, str]] = []

    def search(self, query, request_id):
        self.calls.append((query, request_id))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome or RegistryOrgsResponse(orgs=[_org()])


def _client(service, **kwargs) -> TestClient:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none", hmac_key=b"x" * 40, api_keys={"web": KEY}
    )
    app = create_app(settings=settings, registry_service=service, **kwargs)
    return TestClient(app, headers={"X-API-Key": KEY})


def test_the_registry_answers_with_the_records_and_a_request_id() -> None:
    service = StubService()

    response = _client(service).get(URL, params={"q": "evn"}, headers={"X-Request-Id": "req_abc"})

    assert response.status_code == 200
    assert response.headers["X-Request-Id"] == "req_abc"
    (org,) = response.json()["orgs"]
    assert org["org_id"] == "evn_demo" and org["is_synthetic"] is True
    assert org["official_account_keys"] == ["rk_" + "0" * 32]
    assert service.calls == [("evn", "req_abc")]


def test_q_is_optional() -> None:
    service = StubService()

    assert _client(service).get(URL).status_code == 200
    assert service.calls[0][0] is None


def test_an_over_long_q_is_a_400_envelope_that_does_not_echo_it() -> None:
    service = StubService()

    response = _client(service).get(URL, params={"q": "secret-" + "x" * 100})

    assert response.status_code == 400 and response.json()["error"]["code"] == "bad_request"
    assert "secret-" not in response.text and service.calls == []


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}])
def test_a_missing_or_wrong_api_key_is_401(headers) -> None:
    service = StubService()
    client = _client(service)
    client.headers.pop("X-API-Key")

    assert client.get(URL, headers=headers).status_code == 401
    assert service.calls == []


def test_the_rate_limit_applies_and_unauthenticated_calls_do_not_fill_it() -> None:
    client = _client(StubService(), rate_limiter=RateLimiter(limit=2))

    codes = [client.get(URL).status_code for _ in range(3)]
    client.headers.pop("X-API-Key")

    assert codes == [200, 200, 429]
    assert client.get(URL).status_code == 401


def test_a_storage_failure_is_a_503_envelope() -> None:
    client = _client(StubService(ApiError(503, ErrorCode.INTERNAL_ERROR, "down")))

    response = client.get(URL)

    assert response.status_code == 503 and response.json()["error"]["code"] == "internal_error"


def test_the_openapi_documents_the_registry_endpoint() -> None:
    schema = create_app().openapi()

    operation = schema["paths"]["/v1/registry/orgs"]["get"]
    assert {"200", "400", "401", "429", "503"} <= set(operation["responses"])
    assert "RegistryOrgsResponse" in schema["components"]["schemas"]


def test_the_endpoint_lists_the_seeded_orgs_without_any_account_number(
    test_database_url: str, hmac_key: bytes, seeded_db
) -> None:
    settings = Settings(database_url=test_database_url, hmac_key=hmac_key, api_keys={"web": KEY})
    service = OrgRegistryService(make_session_factory(seeded_db))
    client = TestClient(
        create_app(settings=settings, registry_service=service), headers={"X-API-Key": KEY}
    )

    response = client.get(URL, params={"q": "evn"})

    assert response.status_code == 200
    (org,) = response.json()["orgs"]
    assert org["org_id"] == "evn_demo" and org["is_synthetic"] is True
    assert all(key.startswith("rk_") for key in org["official_account_keys"])
    assert "999000" not in response.text
