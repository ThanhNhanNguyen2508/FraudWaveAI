"""Rate limit 60 requests/minute per API key (contract v0.1 s7, T-25)."""

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.rate_limit import (
    DECODES_PER_CLIENT,
    RATE_LIMIT_PER_MINUTE,
    WINDOW_SECONDS,
    ConcurrencyGate,
    RateLimiter,
)
from fraudweave.common.contracts import NormalizedRecipient, TransferRiskResponse
from fraudweave.config import Settings
from fraudweave.safetransfer.policy import POLICY_VERSION

WEB_KEY = "test-only-web-key-0123456789"
SIM_KEY = "test-only-simulator-key-9876543210"
BODY = {
    "recipient": {"bank": "VCB", "account_no": "9990000000001"},
    "amount_band": "1m_10m",
}


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# --- RateLimiter ---------------------------------------------------------------------------


def test_contract_limit_is_60_per_minute() -> None:
    assert RATE_LIMIT_PER_MINUTE == 60
    assert WINDOW_SECONDS == 60.0


def test_allows_up_to_the_limit_then_rejects() -> None:
    limiter = RateLimiter(limit=3, clock=FakeClock())

    assert [limiter.acquire("web") for _ in range(3)] == [None, None, None]
    assert limiter.acquire("web") == 60


def test_default_limiter_allows_exactly_60_in_one_minute() -> None:
    limiter = RateLimiter(clock=FakeClock())

    assert all(limiter.acquire("web") is None for _ in range(60))
    assert limiter.acquire("web") is not None


def test_clients_are_counted_separately() -> None:
    limiter = RateLimiter(limit=1, clock=FakeClock())

    assert limiter.acquire("web") is None
    assert limiter.acquire("simulator") is None
    assert limiter.acquire("web") is not None


def test_window_slides_rather_than_resetting_on_a_boundary() -> None:
    clock = FakeClock()
    limiter = RateLimiter(limit=2, clock=clock)
    limiter.acquire("web")  # t=1000
    clock.now = 1030.0
    limiter.acquire("web")  # t=1030

    clock.now = 1059.9
    assert limiter.acquire("web") == 1  # the oldest hit leaves at t=1060
    clock.now = 1060.0
    assert limiter.acquire("web") is None  # t=1000 has left the window
    assert limiter.acquire("web") is not None  # t=1030 and t=1060 are still inside


def test_retry_after_counts_down_to_the_oldest_hit_and_is_never_zero() -> None:
    clock = FakeClock()
    limiter = RateLimiter(limit=1, clock=clock)
    limiter.acquire("web")

    clock.now = 1000.7
    assert limiter.acquire("web") == 60  # 59.3 s rounds up, not to nearest
    clock.now = 1059.99
    assert limiter.acquire("web") == 1


def test_rejected_requests_do_not_extend_the_wait() -> None:
    clock = FakeClock()
    limiter = RateLimiter(limit=1, clock=clock)
    limiter.acquire("web")
    for step in range(1, 60):
        clock.now = 1000.0 + step
        limiter.acquire("web")  # hammering while limited

    clock.now = 1060.0
    assert limiter.acquire("web") is None


@pytest.mark.parametrize(("limit", "window"), [(0, 60.0), (1, 0.0), (1, -1.0)])
def test_rejects_a_meaningless_configuration(limit: int, window: float) -> None:
    with pytest.raises(ValueError):
        RateLimiter(limit=limit, window_seconds=window)


# --- POST /v1/transfer-risk --------------------------------------------------------------


class StubService:
    def __init__(self) -> None:
        self.calls = 0

    def assess(self, request, request_id) -> TransferRiskResponse:
        self.calls += 1
        return TransferRiskResponse(
            verdict="grey",
            recommended_action="verify_by_call",
            recipient=NormalizedRecipient(
                bank_bin="970436",
                bank_short="VCB",
                account_masked="*********0001",
                recipient_key="rk_" + "0" * 32,
                kind="account",
                source="manual",
            ),
            reason_codes=["no_data"],
            policy_version=POLICY_VERSION,
            latency_ms=1,
        )


def _client(service: StubService, limiter: RateLimiter) -> TestClient:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"web": WEB_KEY, "simulator": SIM_KEY},
    )
    app = create_app(settings=settings, service=service, rate_limiter=limiter)  # type: ignore[arg-type]
    return TestClient(app)


def _post(client: TestClient, key: str, body: object = BODY):
    return client.post("/v1/transfer-risk", json=body, headers={"X-API-Key": key})


def test_over_the_limit_is_429_rate_limited_with_retry_after() -> None:
    service = StubService()
    client = _client(service, RateLimiter(limit=2, clock=FakeClock()))
    assert [_post(client, WEB_KEY).status_code for _ in range(2)] == [200, 200]

    response = _post(client, WEB_KEY)

    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"
    assert response.headers["Content-Type"] == "application/json"
    error = response.json()["error"]
    assert error["code"] == "rate_limited"
    assert error["request_id"] == response.headers["X-Request-Id"]
    assert service.calls == 2  # never a verdict once limited


def test_a_limited_response_carries_no_verdict_and_no_recipient_data() -> None:
    client = _client(StubService(), RateLimiter(limit=1, clock=FakeClock()))
    _post(client, WEB_KEY)

    response = _post(client, WEB_KEY)

    assert set(response.json()) == {"error"}
    assert "9990000000001" not in response.text


def test_one_client_over_the_limit_does_not_block_another() -> None:
    client = _client(StubService(), RateLimiter(limit=1, clock=FakeClock()))
    _post(client, WEB_KEY)

    assert _post(client, WEB_KEY).status_code == 429
    assert _post(client, SIM_KEY).status_code == 200


def test_unauthenticated_requests_get_401_and_are_not_counted() -> None:
    client = _client(StubService(), RateLimiter(limit=1, clock=FakeClock()))

    for _ in range(5):
        assert _post(client, "wrong-key").status_code == 401
    assert _post(client, WEB_KEY).status_code == 200


def test_invalid_bodies_count_against_the_limit() -> None:
    # Well-formed JSON that fails the schema still costs a request, so a broken client cannot
    # flood the API. (Non-JSON bodies are rejected with 400 before auth and are not counted.)
    service = StubService()
    client = _client(service, RateLimiter(limit=1, clock=FakeClock()))
    assert _post(client, WEB_KEY, body={"amount_band": "1m_10m"}).status_code == 400

    assert _post(client, WEB_KEY).status_code == 429
    assert service.calls == 0


def test_health_is_not_rate_limited() -> None:
    client = _client(StubService(), RateLimiter(limit=1, clock=FakeClock()))
    _post(client, WEB_KEY)

    assert all(client.get("/v1/health").status_code == 200 for _ in range(5))


def test_each_app_gets_its_own_default_limiter() -> None:
    # Module-level state would leak counts between apps (and between tests).
    assert create_app().state.rate_limiter is not create_app().state.rate_limiter


# --- ConcurrencyGate (D-054) ---------------------------------------------------------------


def test_the_gate_admits_the_limit_then_refuses_until_someone_leaves() -> None:
    gate = ConcurrencyGate(limit=2)

    assert [gate.try_enter("web") for _ in range(3)] == [True, True, False]
    gate.leave("web")
    assert gate.try_enter("web") is True
    assert gate.active("web") == 2


def test_the_default_gate_allows_one_decode_per_client() -> None:
    gate = ConcurrencyGate()

    assert DECODES_PER_CLIENT == 1
    assert gate.try_enter("web") is True
    assert gate.try_enter("web") is False
    assert gate.try_enter("simulator") is True  # another client is unaffected


def test_leaving_more_often_than_entering_never_goes_negative() -> None:
    gate = ConcurrencyGate()

    gate.leave("web")
    gate.leave("web")

    assert gate.active("web") == 0
    assert gate.try_enter("web") is True


def test_a_gate_without_a_positive_limit_is_rejected() -> None:
    with pytest.raises(ValueError):
        ConcurrencyGate(limit=0)
