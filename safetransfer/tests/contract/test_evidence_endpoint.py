"""POST /v1/evidence: auth, rate limit, status codes and error envelope (T-21, K05).

Most tests use a stub service so they need no database; the last one takes the `client`
fixture (Postgres) and is skipped without FW_TEST_DATABASE_URL.
"""

import json
import logging
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.main import create_app
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.common.contracts import EvidenceCreateResponse
from fraudweave.config import Settings
from fraudweave.evidence.ingestion import EvidenceIngestionService, IngestResult
from fraudweave.storage.db import make_session_factory

KEY = "test-only-api-key-0123456789"
LOADER_KEY = "test-only-loader-key-9876543210"
ACCOUNT = "9991000000042"
BODY = {
    "indicator_input": {"recipient": {"bank": "VCB", "account_no": ACCOUNT}},
    "scam_type": "impersonation_role",
    "source": "mod_confirmed",
    "reporter_hash": "r_aaaaaaaa01",
}


def _result(*, created: bool) -> IngestResult:
    return IngestResult(
        EvidenceCreateResponse(
            evidence_id=uuid4(), status="verified", merged=not created, distinct_reporters=1
        ),
        created=created,
    )


class StubService:
    def __init__(self, outcome=None) -> None:
        self.outcome = outcome or _result(created=True)
        self.calls: list[tuple[object, str, str]] = []

    def ingest(self, request, request_id, client):
        self.calls.append((request, request_id, client))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _client(service: StubService, **kwargs) -> TestClient:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"bot": KEY, "loader": LOADER_KEY},
    )
    app = create_app(settings=settings, evidence_service=service, **kwargs)  # type: ignore[arg-type]
    return TestClient(app, headers={"X-API-Key": KEY})


def test_a_new_report_is_201_with_the_contract_body_and_request_id() -> None:
    service = StubService()
    client = _client(service)

    response = client.post("/v1/evidence", json=BODY, headers={"X-Request-Id": "req_abc"})

    assert response.status_code == 201
    assert set(response.json()) == {"evidence_id", "status", "merged", "distinct_reporters"}
    assert response.headers["X-Request-Id"] == "req_abc"
    assert service.calls[0][1] == "req_abc"


def test_a_merge_is_200() -> None:
    client = _client(StubService(_result(created=False)))

    response = client.post("/v1/evidence", json=BODY)

    assert response.status_code == 200
    assert response.json()["merged"] is True


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}])
def test_a_missing_or_wrong_api_key_is_401_and_the_service_is_not_called(headers) -> None:
    service = StubService()
    client = _client(service)
    client.headers.pop("X-API-Key")

    response = client.post("/v1/evidence", json=BODY, headers=headers)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_api_key"
    assert service.calls == []


def test_the_rate_limit_applies_and_is_counted_after_auth() -> None:
    service = StubService()
    client = _client(service, rate_limiter=RateLimiter(limit=2))

    codes = [client.post("/v1/evidence", json=BODY).status_code for _ in range(3)]
    client.headers.pop("X-API-Key")
    unauthenticated = client.post("/v1/evidence", json=BODY).status_code

    assert codes == [201, 201, 429]
    assert unauthenticated == 401  # wrong keys never reach (or fill) the limiter
    assert len(service.calls) == 2


def test_the_429_carries_retry_after_and_the_error_envelope() -> None:
    client = _client(StubService(), rate_limiter=RateLimiter(limit=1))
    client.post("/v1/evidence", json=BODY)

    response = client.post("/v1/evidence", json=BODY)

    assert response.status_code == 429
    assert response.json()["error"]["code"] == "rate_limited"
    assert int(response.headers["Retry-After"]) >= 1


@pytest.mark.parametrize(
    "body",
    [
        {**BODY, "source": "admin"},  # not a known source
        {**BODY, "scam_type": "made_up"},
        {**BODY, "status": "verified"},  # the caller must not set the status
        {**BODY, "indicator_input": {}},
        {
            **BODY,
            "indicator_input": {"phone": "0900000000", "url": "https://scam.example.invalid"},
        },
        {k: v for k, v in BODY.items() if k != "scam_type"},
    ],
    ids=["source", "scam_type", "status", "no_indicator", "two_indicators", "missing"],
)
def test_a_malformed_body_is_a_400_envelope_that_never_echoes_input(body) -> None:
    service = StubService()
    client = _client(service)

    response = client.post("/v1/evidence", json=body)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"
    assert ACCOUNT not in response.text
    assert service.calls == []


def _unreachable_session():
    raise AssertionError("an unusable account must be rejected before any database work")


def test_an_unusable_account_is_422_like_transfer_risk() -> None:
    # the real service (not the stub) normalises the account, so it owns this 422
    service = EvidenceIngestionService(
        _unreachable_session,
        b"x" * 40,
        {"bot": frozenset({"mod_confirmed"})},  # type: ignore[arg-type]
    )
    body = {**BODY, "indicator_input": {"recipient": {"bank": "VCB", "account_no": "12"}}}
    client = _client(service)  # type: ignore[arg-type]

    response = client.post("/v1/evidence", json=body)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_recipient"


@pytest.mark.parametrize(
    ("error", "status", "code"),
    [
        (ApiError(503, ErrorCode.INTERNAL_ERROR, "down"), 503, "internal_error"),
        (ApiError(422, ErrorCode.UNKNOWN_BANK, "bank"), 422, "unknown_bank"),
        (RuntimeError("secret " + ACCOUNT), 500, "internal_error"),
    ],
)
def test_service_failures_use_the_envelope_and_never_leak(
    error, status, code, caplog: pytest.LogCaptureFixture
) -> None:
    client = _client(StubService(error))

    with caplog.at_level(logging.DEBUG):
        response = client.post("/v1/evidence", json=BODY)

    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert ACCOUNT not in response.text
    assert ACCOUNT not in caplog.text


def test_the_openapi_documents_201_200_and_the_error_responses() -> None:
    operation = create_app().openapi()["paths"]["/v1/evidence"]["post"]

    assert {"200", "201", "400", "401", "422", "429", "503"} <= set(operation["responses"])


# --- against the real database ---------------------------------------------------------------


def test_the_endpoint_creates_then_merges_on_postgres(
    test_database_url: str, hmac_key: bytes, clean_db
) -> None:

    settings = Settings(database_url=test_database_url, hmac_key=hmac_key, api_keys={"bot": KEY})
    grants = {"bot": frozenset({"mod_confirmed"})}
    app = create_app(
        settings=settings,
        evidence_service=EvidenceIngestionService(make_session_factory(clean_db), hmac_key, grants),
    )
    client = TestClient(app, headers={"X-API-Key": KEY})

    first = client.post("/v1/evidence", json=BODY)
    second = client.post("/v1/evidence", json={**BODY, "reporter_hash": "r_aaaaaaaa02"})

    assert (first.status_code, second.status_code) == (201, 200)
    assert second.json()["evidence_id"] == first.json()["evidence_id"]
    assert second.json()["distinct_reporters"] == 2


# --- reporter_hash values from the identity fixture (IH01) ------------------------------------

IH01 = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "identity"
IH01_REPORTERS = [
    v["expected"]
    for v in json.loads((IH01 / "ih01_identity_vectors.json").read_text(encoding="utf-8"))[
        "vectors"
    ]["reporter_hash"]
]


def test_ih01_reporter_hashes_are_distinct_r_values() -> None:
    assert len(set(IH01_REPORTERS)) >= 2
    assert all(h.startswith("r_") for h in IH01_REPORTERS)


@pytest.mark.parametrize("reporter", IH01_REPORTERS)
def test_an_ih01_reporter_hash_is_accepted_and_reaches_the_service(reporter: str) -> None:
    service = StubService()

    response = _client(service).post("/v1/evidence", json={**BODY, "reporter_hash": reporter})

    assert response.status_code == 201
    assert service.calls[0][0].reporter_hash == reporter


def test_two_ih01_reporters_count_as_two_and_a_repeat_does_not_on_postgres(
    test_database_url: str, hmac_key: bytes, clean_db
) -> None:
    first_reporter, second_reporter = IH01_REPORTERS[:2]
    settings = Settings(database_url=test_database_url, hmac_key=hmac_key, api_keys={"bot": KEY})
    app = create_app(
        settings=settings,
        evidence_service=EvidenceIngestionService(make_session_factory(clean_db), hmac_key, {}),
    )
    client = TestClient(app, headers={"X-API-Key": KEY})
    body = {**BODY, "source": "user_report"}  # real-range account, open to every client

    first = client.post("/v1/evidence", json={**body, "reporter_hash": first_reporter})
    second = client.post("/v1/evidence", json={**body, "reporter_hash": second_reporter})
    again = client.post("/v1/evidence", json={**body, "reporter_hash": first_reporter})

    assert first.status_code == 201
    assert (second.status_code, second.json()["merged"]) == (200, True)
    assert second.json()["distinct_reporters"] == 2
    assert again.json()["distinct_reporters"] == 2


# --- source authorization and client identity ---------------------------------------------------


def test_the_client_comes_from_the_api_key_not_the_body() -> None:
    service = StubService()
    client = _client(service)

    client.post("/v1/evidence", json=BODY)
    client.post("/v1/evidence", json=BODY, headers={"X-API-Key": LOADER_KEY})
    forged = client.post("/v1/evidence", json={**BODY, "client": "loader"})

    assert [call[2] for call in service.calls] == ["bot", "loader"]
    assert forged.status_code == 400  # extra fields are rejected, so identity cannot be claimed
    assert len(service.calls) == 2


def _real_service(grants) -> EvidenceIngestionService:
    def unreachable():
        raise AssertionError("authorization must stop the request before the database")

    return EvidenceIngestionService(unreachable, b"x" * 40, grants)  # type: ignore[arg-type]


@pytest.mark.parametrize("source", ["mod_confirmed", "curated_feed"])
def test_an_ungranted_client_gets_403_and_nothing_is_written(source) -> None:
    client = _client(_real_service({"loader": frozenset({"curated_feed"})}))  # type: ignore[arg-type]

    response = client.post("/v1/evidence", json={**BODY, "source": source})  # as "bot"

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "bad_request"
    assert ACCOUNT not in response.text


def test_a_403_still_counts_against_the_rate_limit() -> None:
    client = _client(_real_service({}), rate_limiter=RateLimiter(limit=1))  # type: ignore[arg-type]

    codes = [client.post("/v1/evidence", json=BODY).status_code for _ in range(2)]

    assert codes == [403, 429]


# --- error order for an unreadable body (N2) ---------------------------------------------------


def test_a_broken_json_body_is_handled_the_same_way_as_on_transfer_risk() -> None:
    """Pins today's order: FastAPI reads the body before it runs the API key check, so an
    unreadable body without a key is a 400 on both endpoints (not 401). Same on both, by design
    of the framework; revisit if the contract wants 401 first."""
    client = _client(StubService())
    client.headers.pop("X-API-Key")

    evidence = client.post("/v1/evidence", content=b"{not json", headers=_JSON)
    transfer = client.post("/v1/transfer-risk", content=b"{not json", headers=_JSON)
    valid_body_no_key = client.post("/v1/evidence", json=BODY)

    assert evidence.status_code == transfer.status_code == 400
    assert evidence.json()["error"]["code"] == transfer.json()["error"]["code"] == "bad_request"
    assert valid_body_no_key.status_code == 401


_JSON = {"Content-Type": "application/json"}


def test_the_lazily_built_service_receives_the_configured_grants() -> None:
    grants = {"loader": frozenset({"curated_feed"})}
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"bot": KEY, "loader": LOADER_KEY},
        evidence_grants=grants,
    )
    app = create_app(settings=settings)  # no injected service: deps builds it on first use
    client = TestClient(app, headers={"X-API-Key": KEY})

    denied = client.post("/v1/evidence", json=BODY)  # bot has no grant, stops before the database

    assert denied.status_code == 403
    assert app.state.evidence_service._grants == grants
