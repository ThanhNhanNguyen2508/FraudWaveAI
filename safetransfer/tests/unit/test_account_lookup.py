"""T-40: account lookup provider layer. Fakes only: no network, no database."""

import base64
import json
import logging
import threading
import urllib.error
from collections.abc import Mapping

import pytest
from fastapi import Request

from fraudweave.api.deps import get_account_lookup
from fraudweave.api.main import create_app
from fraudweave.common.banks import Bank
from fraudweave.config import ConfigError, LookupSettings, Settings, parse_lookup_settings
from fraudweave.safetransfer.account_lookup import (
    AccountLookup,
    CassoAccountLookup,
    DisabledAccountLookup,
    GuardedAccountLookup,
    LookupLimits,
    LookupResult,
    MockAccountLookup,
    build_account_lookup,
)

BANK = Bank("970436", "VCB", "Vietcombank", lookup_supported=True)
NO_LOOKUP_BANK = Bank("970400", "XXX", "No Lookup Bank", lookup_supported=False)
ACCOUNT = "9991000000123"  # outside the synthetic 999000 range
NAME = "NGUYEN VAN TEST"
SECRET = "casso-secret-value-xyz"
APP_ID = "casso-app-id-abc"


def jwt(exp: float) -> str:
    def part(data: Mapping[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'none'})}.{part({'exp': exp})}.sig"


class Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


Response = tuple[int, bytes] | BaseException


class FakeHttp:
    """Scripted opener: token and lookup responses come from queues or callables."""

    def __init__(self, clock: Clock, *, expires_in: float | None = 900.0) -> None:
        self.clock = clock
        self.expires_in = expires_in
        self.tokens = 0
        self.token_responses: list[Response] = []
        self.lookup_responses: list[Response] = []
        self.calls: list[tuple[str, bytes, Mapping[str, str], float]] = []
        self.lock = threading.Lock()
        self.advance = 0.0  # seconds every call takes on the fake clock

    def __call__(
        self, url: str, body: bytes, headers: Mapping[str, str], timeout: float
    ) -> tuple[int, bytes]:
        with self.lock:
            self.calls.append((url, body, dict(headers), timeout))
            self.clock.now += self.advance
            if url.endswith("/oauth/token"):
                self.tokens += 1
                if self.token_responses:
                    return self._emit(self.token_responses.pop(0))
                data: dict[str, object] = {"access_token": f"token-{self.tokens}"}
                if self.expires_in is not None:
                    data["expires_in"] = self.expires_in
                return 200, json.dumps(data).encode()
            response = self.lookup_responses.pop(0) if self.lookup_responses else (200, ok_body())
            return self._emit(response)

    @staticmethod
    def _emit(response: Response) -> tuple[int, bytes]:
        if isinstance(response, BaseException):
            raise response
        return response

    @property
    def lookups(self) -> int:
        return sum(1 for c in self.calls if c[0].endswith("/paykit/v1/lookup"))


def ok_body(name: str = NAME) -> bytes:
    return json.dumps({"code": "00", "data": {"accountName": name}}).encode()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def http(clock: Clock) -> FakeHttp:
    return FakeHttp(clock)


def casso(http: FakeHttp, clock: Clock, **kwargs: object) -> CassoAccountLookup:
    return CassoAccountLookup(APP_ID, SECRET, opener=http, clock=clock, monotonic=clock, **kwargs)  # type: ignore[arg-type]


def status_of(lookup: AccountLookup, bank: Bank = BANK, account: str = ACCOUNT) -> str:
    return lookup.lookup(bank, account, client="web").status


# --- simple providers -------------------------------------------------------------------------


def test_result_holds_name_only_when_ok() -> None:
    with pytest.raises(ValueError):
        LookupResult("ok")
    with pytest.raises(ValueError):
        LookupResult("account_invalid", NAME)
    assert NAME not in repr(LookupResult("ok", NAME))


def test_disabled_always_disabled() -> None:
    assert status_of(DisabledAccountLookup()) == "disabled"


def test_mock_maps_name_status_and_unknown() -> None:
    mock = MockAccountLookup(
        {(BANK.bank_bin, "9991000000001"): NAME, (BANK.bank_bin, "9991000000002"): "timeout"}
    )

    found = mock.lookup(BANK, "9991000000001", client="c")
    assert (found.status, found.holder_name) == ("ok", NAME)
    assert status_of(mock, account="9991000000002") == "timeout"
    assert status_of(mock, account="9991000000003") == "account_invalid"


# --- Casso mapping ----------------------------------------------------------------------------


def test_ok_sends_documented_requests(http: FakeHttp, clock: Clock) -> None:
    provider = casso(http, clock)

    result = provider.lookup(BANK, ACCOUNT, client="web")

    assert (result.status, result.holder_name) == ("ok", NAME)
    token_call, lookup_call = http.calls
    assert token_call[0] == "https://openapi.casso.vn/oauth/token"
    assert json.loads(token_call[1]) == {"app_id": APP_ID, "app_secret": SECRET}
    assert lookup_call[0] == "https://openapi.casso.vn/paykit/v1/lookup"
    sent_body = json.loads(lookup_call[1])
    assert sent_body == {"bin": 970436, "accountNumber": ACCOUNT}
    assert type(sent_body["bin"]) is int and type(sent_body["accountNumber"]) is str
    assert b'"bin": 970436' in lookup_call[1]  # a JSON number, not a string
    assert lookup_call[2]["Authorization"] == "Bearer token-1"
    assert lookup_call[3] == 2.5


def test_timeout_is_applied_to_every_call(http: FakeHttp, clock: Clock) -> None:
    casso(http, clock, timeout_s=1.25).lookup(BANK, ACCOUNT, client="web")

    assert [call[3] for call in http.calls] == [1.25, 1.25]


def code_body(code: object) -> bytes:
    return json.dumps({"code": code, "data": None}).encode()


def test_code_42_is_account_invalid_and_cached(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, code_body("42"))]
    guarded = guard(casso(http, clock), clock)

    assert status_of(guarded) == "account_invalid"
    assert status_of(guarded) == "account_invalid"
    assert http.lookups == 1


def test_code_41_is_unsupported_bank_spent_and_not_cached(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, code_body("41")), (200, code_body("41"))]
    guarded = guard(casso(http, clock), clock, total_budget=2)

    assert casso(http, clock).lookup(BANK, ACCOUNT, client="x").sent is True
    http.calls.clear()
    http.lookup_responses = [(200, code_body("41")), (200, code_body("41"))]
    assert status_of(guarded) == "unsupported_bank"
    assert status_of(guarded) == "unsupported_bank"
    assert http.lookups == 2  # not cached
    assert status_of(guarded) == "quota_exhausted"  # and both counted against the budget


def test_code_21_is_account_invalid_and_cached(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, code_body("21"))]
    guarded = guard(casso(http, clock), clock)

    assert status_of(guarded) == "account_invalid"
    assert status_of(guarded) == "account_invalid"
    assert http.lookups == 1


def test_code_22_is_unsupported_bank_not_cached_and_counted(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, code_body("22")), (200, code_body("22"))]
    guarded = guard(casso(http, clock), clock, total_budget=2)

    assert status_of(guarded) == "unsupported_bank"
    assert status_of(guarded) == "unsupported_bank"
    assert http.lookups == 2
    assert status_of(guarded) == "quota_exhausted"


@pytest.mark.parametrize("code", ["10", "01", "", None, 42, ["42"]])
def test_other_codes_are_unavailable_without_retry_and_not_cached(
    http: FakeHttp, clock: Clock, code: object
) -> None:
    http.lookup_responses = [(200, code_body(code)), (200, code_body(code))]
    guarded = guard(casso(http, clock), clock)

    assert status_of(guarded) == "unavailable"
    assert status_of(guarded) == "unavailable"
    assert http.lookups == 2  # one request per call: no retry, no cache
    http.lookup_responses = [(200, ok_body())]
    assert status_of(guarded) == "ok"  # and no breaker was opened


@pytest.mark.parametrize(
    "transient",
    [(200, code_body("43")), (200, code_body("45")), (502, b'{"error":"upstream_unavailable"}')]
    + [(503, b'{"error":"upstream_unavailable"}'), (503, b"not json")],
)
def test_transient_error_gets_exactly_one_retry(
    http: FakeHttp, clock: Clock, transient: Response
) -> None:
    http.lookup_responses = [transient, (200, ok_body())]
    assert status_of(casso(http, clock)) == "ok"
    assert http.lookups == 2 and http.tokens == 1

    http.calls.clear()
    http.lookup_responses = [transient, transient, (200, ok_body())]
    guarded = guard(casso(http, clock), clock)
    assert status_of(guarded) == "unavailable"  # still transient: no third request
    assert http.lookups == 2
    http.lookup_responses = [(200, ok_body())]
    assert status_of(guarded) == "ok"  # nothing was cached, no breaker


def test_retry_needs_budget_and_deadline(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, code_body("45")), (200, ok_body())]
    assert status_of(guard(casso(http, clock), clock, total_budget=1)) == "unavailable"
    assert http.lookups == 1  # no slot left for the retry

    http.calls.clear()
    http.lookup_responses = [(200, code_body("45")), (200, ok_body())]
    assert status_of(guard(casso(http, clock), clock, per_client_per_min=1)) == "unavailable"
    assert http.lookups == 1

    http.calls.clear()
    http.lookup_responses = [(200, code_body("45")), (200, ok_body())]
    http.advance = 1.2  # token 1.2 s + lookup 1.2 s: 0.1 s left, under the retry window
    assert status_of(casso(http, clock)) == "unavailable"
    assert http.lookups == 1


def test_retry_counts_against_every_budget(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, code_body("45")), (200, ok_body()), (200, ok_body())]
    guarded = guard(casso(http, clock), clock, total_budget=2, global_per_day=99)

    assert status_of(guarded) == "ok"  # first call: transient + retry (2 slots)
    assert http.lookups == 2
    assert status_of(guarded) == "quota_exhausted"  # the budget of 2 is gone
    assert http.lookups == 2


def test_token_calls_do_not_count_against_the_lookup_budget(http: FakeHttp, clock: Clock) -> None:
    guarded = guard(casso(http, clock), clock, total_budget=3, per_client_per_min=99)
    http.expires_in = 61.0  # usable for 1 s: every call fetches a token
    for _ in range(3):
        clock.now += 5
        assert status_of(guarded, account="9991000000" + f"{_:03d}") == "ok"

    assert http.tokens == 3 and http.lookups == 3
    assert status_of(guarded) == "quota_exhausted"


def test_parallel_retries_never_exceed_the_budget(clock: Clock) -> None:
    http = FakeHttp(clock)
    http.lookup_responses = [(200, code_body("45"))] * 200
    guarded = guard(
        casso(http, clock),
        clock,
        total_budget=7,
        global_per_day=99,
        per_client_per_min=99,
        per_client_per_day=99,
    )
    gate = threading.Barrier(20)

    def work(i: int) -> None:
        gate.wait()
        guarded.lookup(BANK, f"99910000{i:05d}", client=f"c{i}")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert http.lookups == 7


def test_503_upstream_not_configured_opens_the_breaker(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(503, b'{"error":"upstream_not_configured","message":"x"}')]
    guarded = guard(casso(http, clock), clock, breaker_cooldown_s=900)

    assert status_of(guarded) == "unavailable"
    assert http.lookups == 1  # not retried
    assert status_of(guarded, account="9991000000555") == "unavailable"
    assert http.lookups == 1  # breaker open: no call
    clock.now += 901
    http.lookup_responses = [(200, ok_body())]
    assert status_of(guarded) == "ok"


def test_401_invalid_token_refreshes_once_and_the_retry_is_counted(
    http: FakeHttp, clock: Clock
) -> None:
    http.lookup_responses = [(401, b'{"error":"invalid_token"}'), (200, ok_body())]
    guarded = guard(casso(http, clock), clock, total_budget=2)

    assert status_of(guarded) == "ok"
    assert http.tokens == 2 and http.lookups == 2
    assert status_of(guarded) == "quota_exhausted"


def test_leading_zero_or_odd_bin_is_unsupported_without_a_call(
    http: FakeHttp, clock: Clock
) -> None:
    provider = casso(http, clock)
    for bank_bin in ("012345", "97043", "9704360", "97043a", "٩٧٠٤٣٦"):
        bank = Bank(bank_bin, "X", "X", lookup_supported=True)
        assert provider.lookup(bank, ACCOUNT, client="web").status == "unsupported_bank"
    assert http.calls == []


@pytest.mark.parametrize("account", ["12345", "1" * 20, "12345a", "", "12 3456", "١٢٣٤٥٦٧"])
def test_invalid_account_shape_is_not_applicable_without_a_call(
    http: FakeHttp, clock: Clock, account: str
) -> None:
    assert casso(http, clock).lookup(BANK, account, client="web").status == "not_applicable"
    assert http.calls == []


def test_account_number_keeps_leading_zeros_as_a_string(http: FakeHttp, clock: Clock) -> None:
    casso(http, clock).lookup(BANK, "0012345678", client="web")

    assert b'"accountNumber": "0012345678"' in http.calls[-1][1]
    assert type(json.loads(http.calls[-1][1])["accountNumber"]) is str


def test_missing_code_is_unavailable(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(200, json.dumps({"data": {"accountName": NAME}}).encode())]

    assert status_of(casso(http, clock)) == "unavailable"


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        ((403, b"{}"), "auth_error"),
        ((429, b"{}"), "quota_exhausted"),
        ((400, b"{}"), "unavailable"),  # never "not found"
        ((404, b"{}"), "unavailable"),
        ((500, b"{}"), "unavailable"),
        ((302, b""), "unavailable"),
        ((200, b"not json"), "unavailable"),
        ((200, b"[]"), "unavailable"),
        ((200, json.dumps({"code": "00", "data": {"accountName": "  "}}).encode()), "unavailable"),
        ((200, json.dumps({"code": "00", "data": None}).encode()), "unavailable"),
        (TimeoutError(), "timeout"),
        (urllib.error.URLError(TimeoutError()), "timeout"),
        (urllib.error.URLError(ConnectionRefusedError()), "unavailable"),
        (ConnectionResetError(), "unavailable"),
        (RuntimeError(f"boom {ACCOUNT} {NAME}"), "unavailable"),
    ],
)
def test_status_mapping_without_retry(
    http: FakeHttp, clock: Clock, response: Response, expected: str
) -> None:
    http.lookup_responses = [response, (200, ok_body())]

    assert status_of(casso(http, clock)) == expected
    assert http.lookups == 1  # a single attempt, no retry


def test_401_refreshes_token_once_and_retries_once(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(401, b"{}"), (200, ok_body())]

    result = casso(http, clock).lookup(BANK, ACCOUNT, client="web")

    assert result.status == "ok"
    assert http.tokens == 2 and http.lookups == 2
    assert http.calls[-1][2]["Authorization"] == "Bearer token-2"


def test_second_401_is_auth_error_without_third_attempt(http: FakeHttp, clock: Clock) -> None:
    http.lookup_responses = [(401, b"{}"), (401, b"{}"), (200, ok_body())]

    assert status_of(casso(http, clock)) == "auth_error"
    assert http.tokens == 2 and http.lookups == 2


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        ((401, b"{}"), "auth_error"),
        ((400, b"{}"), "auth_error"),
        ((429, b"{}"), "quota_exhausted"),
        ((500, b"{}"), "unavailable"),
        ((200, b"{}"), "unavailable"),  # no access_token
        (TimeoutError(), "timeout"),
    ],
)
def test_token_endpoint_failures(
    http: FakeHttp, clock: Clock, response: Response, expected: str
) -> None:
    http.token_responses = [response]

    assert status_of(casso(http, clock)) == expected
    assert http.lookups == 0


def test_deadline_covers_token_and_lookup_together(http: FakeHttp, clock: Clock) -> None:
    http.advance = 1.5

    result = casso(http, clock).lookup(BANK, ACCOUNT, client="web")

    assert result.status == "ok"
    assert [call[3] for call in http.calls] == [2.5, 1.0]  # the lookup gets what is left


def test_exhausted_deadline_is_timeout_without_another_call(http: FakeHttp, clock: Clock) -> None:
    http.advance = 3.0  # the token fetch alone uses more than the whole deadline

    assert status_of(casso(http, clock)) == "timeout"
    assert http.lookups == 0


def test_failed_token_fetch_is_remembered_briefly(http: FakeHttp, clock: Clock) -> None:
    http.token_responses = [(500, b"{}")]
    provider = casso(http, clock)

    assert status_of(provider) == "unavailable"
    assert status_of(provider) == "unavailable"  # queued callers do not re-fetch
    assert http.tokens == 1

    clock.now += 6
    assert status_of(provider) == "ok"
    assert http.tokens == 2


def test_timed_out_token_fetch_makes_followers_fail_fast(http: FakeHttp, clock: Clock) -> None:
    http.token_responses = [TimeoutError()]
    provider = casso(http, clock)

    assert status_of(provider) == "timeout"
    assert status_of(provider) == "timeout"
    assert http.tokens == 1


def test_huge_expires_in_is_capped_at_one_hour(clock: Clock) -> None:
    http = FakeHttp(clock, expires_in=1e12)
    provider = casso(http, clock)

    provider.lookup(BANK, ACCOUNT, client="web")
    clock.now += 3539
    provider.lookup(BANK, ACCOUNT, client="web")
    assert http.tokens == 1
    clock.now += 2
    provider.lookup(BANK, ACCOUNT, client="web")
    assert http.tokens == 2


def test_nan_token_lifetime_falls_back_to_default_without_refetching_each_call(
    clock: Clock,
) -> None:
    http = FakeHttp(clock, expires_in=float("nan"))
    provider = casso(http, clock)

    for _ in range(3):
        provider.lookup(BANK, ACCOUNT, client="web")

    assert http.tokens == 1


def test_unsupported_bank_makes_no_http_call(http: FakeHttp, clock: Clock) -> None:
    assert status_of(casso(http, clock), bank=NO_LOOKUP_BANK) == "unsupported_bank"
    assert http.calls == []


def test_base_url_must_be_https(http: FakeHttp, clock: Clock) -> None:
    with pytest.raises(ValueError):
        CassoAccountLookup(APP_ID, SECRET, base_url="http://openapi.casso.vn", opener=http)


# --- token cache ------------------------------------------------------------------------------


def test_token_is_cached_until_expiry_minus_margin(http: FakeHttp, clock: Clock) -> None:
    provider = casso(http, clock)  # expires_in = 900 -> usable for 840 s

    provider.lookup(BANK, ACCOUNT, client="web")
    clock.now += 839
    provider.lookup(BANK, ACCOUNT, client="web")
    assert http.tokens == 1

    clock.now += 2
    provider.lookup(BANK, ACCOUNT, client="web")
    assert http.tokens == 2


def test_token_expiry_falls_back_to_jwt_exp(clock: Clock) -> None:
    http = FakeHttp(clock, expires_in=None)
    http.token_responses = [
        (200, json.dumps({"access_token": jwt(clock.now + 200)}).encode()),
        (200, json.dumps({"access_token": jwt(clock.now + 5000)}).encode()),
    ]
    provider = casso(http, clock)

    provider.lookup(BANK, ACCOUNT, client="web")
    clock.now += 100  # still before exp - 60
    provider.lookup(BANK, ACCOUNT, client="web")
    assert http.tokens == 1

    clock.now += 50  # past exp - 60
    provider.lookup(BANK, ACCOUNT, client="web")
    assert http.tokens == 2


def test_concurrent_callers_fetch_the_token_once(http: FakeHttp, clock: Clock) -> None:
    provider = casso(http, clock)
    results: list[str] = []

    def work() -> None:
        results.append(provider.lookup(BANK, ACCOUNT, client="web").status)

    threads = [threading.Thread(target=work) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results == ["ok"] * 16
    assert http.tokens == 1


# --- guard ------------------------------------------------------------------------------------


class CountingInner:
    def __init__(self, status: str = "ok", name: str | None = NAME) -> None:
        self.status = status
        self.name = name
        self.calls = 0
        self.lock = threading.Lock()

    def lookup(
        self, bank: Bank, account_no: str, *, client: str, retry_permit: object = None
    ) -> LookupResult:
        with self.lock:
            self.calls += 1
        return LookupResult(self.status, self.name if self.status == "ok" else None)  # type: ignore[arg-type]


def guard(inner: AccountLookup, clock: Clock, **limits: object) -> GuardedAccountLookup:
    return GuardedAccountLookup(inner, LookupLimits(**limits), clock)  # type: ignore[arg-type]


def test_synthetic_range_is_never_sent(clock: Clock) -> None:
    inner = CountingInner()

    assert status_of(guard(inner, clock), account="9990000000001") == "not_applicable"
    assert inner.calls == 0


def test_guard_passes_ok_through_and_never_caches_names(clock: Clock) -> None:
    inner = CountingInner()
    guarded = guard(inner, clock)

    first = guarded.lookup(BANK, ACCOUNT, client="web")
    second = guarded.lookup(BANK, ACCOUNT, client="web")

    assert (first.status, first.holder_name) == ("ok", NAME)
    assert second.holder_name == NAME
    assert inner.calls == 2  # no name cache: the provider is asked every time


def test_account_invalid_is_cached_for_its_ttl(clock: Clock) -> None:
    inner = CountingInner("account_invalid")
    guarded = guard(inner, clock, negative_ttl_s=600)

    assert status_of(guarded) == "account_invalid"
    clock.now += 599
    assert status_of(guarded) == "account_invalid"
    assert inner.calls == 1

    clock.now += 2
    assert status_of(guarded) == "account_invalid"
    assert inner.calls == 2
    assert status_of(guarded, account="9991000000999") == "account_invalid"
    assert inner.calls == 3  # another account is a different key


@pytest.mark.parametrize("status", ["timeout", "unavailable", "auth_error", "quota_exhausted"])
def test_failures_are_never_cached_as_account_invalid(clock: Clock, status: str) -> None:
    inner = CountingInner(status)
    guarded = guard(inner, clock, breaker_cooldown_s=0)  # breaker off, to see the cache alone

    assert status_of(guarded) == status
    assert status_of(guarded) == status
    assert inner.calls == 2


@pytest.mark.parametrize("status", ["quota_exhausted", "auth_error"])
def test_breaker_opens_then_closes_after_cooldown(clock: Clock, status: str) -> None:
    inner = CountingInner(status)
    guarded = guard(inner, clock, breaker_cooldown_s=900)

    assert status_of(guarded) == status
    assert status_of(guarded, account="9991000000555") == status  # other account, no call
    assert inner.calls == 1

    clock.now += 901
    assert status_of(guarded) == status
    assert inner.calls == 2


def test_timeout_and_unavailable_do_not_open_the_breaker(clock: Clock) -> None:
    inner = CountingInner("timeout")
    guarded = guard(inner, clock)

    status_of(guarded)
    status_of(guarded)

    assert inner.calls == 2


def test_per_client_minute_and_day_limits(clock: Clock) -> None:
    inner = CountingInner()
    guarded = guard(inner, clock, per_client_per_min=2, per_client_per_day=3, global_per_day=99)

    assert [guarded.lookup(BANK, ACCOUNT, client="a").status for _ in range(3)] == [
        "ok",
        "ok",
        "quota_exhausted",
    ]
    assert guarded.lookup(BANK, ACCOUNT, client="b").status == "ok"  # another client
    clock.now += 61
    assert guarded.lookup(BANK, ACCOUNT, client="a").status == "ok"  # minute window moved on
    clock.now += 61
    assert guarded.lookup(BANK, ACCOUNT, client="a").status == "quota_exhausted"  # day cap 3
    clock.now += 86_400
    assert guarded.lookup(BANK, ACCOUNT, client="a").status == "ok"
    assert inner.calls == 5


def test_limit_hit_does_not_open_the_breaker(clock: Clock) -> None:
    inner = CountingInner()
    guarded = guard(inner, clock, per_client_per_min=1)

    guarded.lookup(BANK, ACCOUNT, client="a")
    assert guarded.lookup(BANK, ACCOUNT, client="a").status == "quota_exhausted"
    assert guarded.lookup(BANK, ACCOUNT, client="b").status == "ok"


def test_global_daily_cap(clock: Clock) -> None:
    inner = CountingInner()
    guarded = guard(inner, clock, global_per_day=2, per_client_per_min=99, per_client_per_day=99)

    statuses = [guarded.lookup(BANK, ACCOUNT, client=f"c{i}").status for i in range(3)]

    assert statuses == ["ok", "ok", "quota_exhausted"]
    clock.now += 86_401
    assert guarded.lookup(BANK, ACCOUNT, client="c9").status == "ok"


def test_total_budget_and_reserved_switch(clock: Clock) -> None:
    kwargs = dict(
        global_per_day=999,
        per_client_per_min=99,
        per_client_per_day=999,
        total_budget=5,
        reserved=2,
    )
    inner = CountingInner()
    guarded = guard(inner, clock, **kwargs)

    assert [status_of(guarded) for _ in range(4)] == ["ok", "ok", "ok", "quota_exhausted"]
    assert inner.calls == 3  # 5 - 2 reserved

    inner = CountingInner()
    guarded = guard(inner, clock, **kwargs, use_reserved=True)
    assert [status_of(guarded) for _ in range(6)] == ["ok"] * 5 + ["quota_exhausted"]
    assert inner.calls == 5


def test_sent_flag_tells_local_answers_from_provider_answers(http: FakeHttp, clock: Clock) -> None:
    provider = casso(http, clock)

    assert provider.lookup(NO_LOOKUP_BANK, ACCOUNT, client="web").sent is False
    assert DisabledAccountLookup().lookup(BANK, ACCOUNT, client="web").sent is False
    assert provider.lookup(BANK, ACCOUNT, client="web").sent is True
    http.lookup_responses = [(500, b"{}")]
    assert provider.lookup(BANK, ACCOUNT, client="web").sent is True


@pytest.mark.parametrize(
    "account",
    [
        "12345",
        "1" * 20,
        "99910000012x",
        "9991000000 12",
        "",
        "٩٩٩١٠٠٠٠٠٠١٢٣",
        "999-1000",
        "９９９１０００００１２３",
    ],
)
def test_guard_refuses_accounts_that_are_not_plain_digits(clock: Clock, account: str) -> None:
    inner = CountingInner()

    assert status_of(guard(inner, clock), account=account) == "not_applicable"
    assert inner.calls == 0


def test_unnormalised_synthetic_account_cannot_slip_through(clock: Clock) -> None:
    inner = CountingInner()

    assert status_of(guard(inner, clock), account=" 9990000000001") == "not_applicable"
    assert status_of(guard(inner, clock), account="9990-000000001") == "not_applicable"
    assert inner.calls == 0


def test_idle_clients_are_swept_when_many_are_tracked(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("fraudweave.safetransfer.account_lookup.MAX_TRACKED_CLIENTS", 3)
    guarded = guard(CountingInner(), clock, per_client_per_min=99, per_client_per_day=99)
    for i in range(6):
        guarded.lookup(BANK, ACCOUNT, client=f"c{i}")
    assert len(guarded._client_calls) == 6  # noqa: SLF001 - checking bounded memory

    clock.now += 86_401
    guarded.lookup(BANK, ACCOUNT, client="fresh")

    assert list(guarded._client_calls) == ["fresh"]  # noqa: SLF001


def test_budget_is_not_spent_by_calls_that_never_go_out(http: FakeHttp, clock: Clock) -> None:
    guarded = guard(casso(http, clock), clock, total_budget=1, per_client_per_min=1)

    assert status_of(guarded, bank=NO_LOOKUP_BANK) == "unsupported_bank"
    assert status_of(guarded, bank=NO_LOOKUP_BANK) == "unsupported_bank"
    assert status_of(guarded, account="9990000000001") == "not_applicable"
    assert status_of(guarded) == "ok"  # the single slot is still there
    assert status_of(guarded, account="9991000000777") == "quota_exhausted"


def test_limits_validate_reserved() -> None:
    with pytest.raises(ValueError):
        LookupLimits(total_budget=3, reserved=4)
    with pytest.raises(ValueError):
        LookupLimits(reserved=1)


def test_parallel_calls_never_exceed_caps() -> None:
    clock = Clock()
    inner = CountingInner()
    guarded = guard(
        inner,
        clock,
        global_per_day=20,
        per_client_per_min=99,
        per_client_per_day=99,
        total_budget=12,
    )
    statuses: list[str] = []
    gate = threading.Barrier(40)

    def work(i: int) -> None:
        gate.wait()
        statuses.append(guarded.lookup(BANK, f"99910000{i:05d}", client=f"c{i % 4}").status)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert inner.calls == 12
    assert statuses.count("ok") == 12 and statuses.count("quota_exhausted") == 28


def test_inner_exception_becomes_unavailable_without_leaking(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    class Broken:
        def lookup(
            self, bank: Bank, account_no: str, *, client: str, retry_permit: object = None
        ) -> LookupResult:
            raise RuntimeError(f"{account_no} {NAME}")

    with caplog.at_level(logging.DEBUG):
        assert status_of(guard(Broken(), clock)) == "unavailable"

    assert ACCOUNT not in caplog.text and NAME not in caplog.text


# --- privacy ----------------------------------------------------------------------------------


def test_nothing_sensitive_in_logs_repr_or_results(
    http: FakeHttp, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    http.lookup_responses = [(500, f"{ACCOUNT} {NAME}".encode()), (200, ok_body())]
    guarded = GuardedAccountLookup(casso(http, clock), LookupLimits(), clock)
    sensitive = (ACCOUNT, NAME, SECRET, "token-1", "token-2")

    with caplog.at_level(logging.DEBUG):
        failed = guarded.lookup(BANK, ACCOUNT, client="web")
        ok = guarded.lookup(BANK, ACCOUNT, client="web")

    texts = [caplog.text, repr(guarded), repr(failed), repr(ok), repr(casso(http, clock))]
    settings = LookupSettings(provider="casso", app_id=APP_ID, app_secret=SECRET, total_budget=9)
    texts.append(repr(settings))
    for text in texts:
        for value in (*sensitive, APP_ID):
            assert value not in text


def test_guard_cache_keys_are_not_the_raw_account(clock: Clock) -> None:
    guarded = guard(CountingInner("account_invalid"), clock)
    status_of(guarded)

    keys = list(guarded._invalid_until)  # noqa: SLF001 - checking what is stored
    assert len(keys) == 1 and ACCOUNT.encode() not in keys[0]
    assert ACCOUNT not in repr(vars(guarded))


# --- config -----------------------------------------------------------------------------------

CASSO_ENV = {
    "FW_LOOKUP_PROVIDER": "casso",
    "FW_CASSO_APP_ID": APP_ID,
    "FW_CASSO_APP_SECRET": SECRET,
    "FW_LOOKUP_TOTAL_BUDGET": "300",
}


def test_config_defaults_are_off() -> None:
    settings = parse_lookup_settings({})

    assert settings.provider == "off" and settings.show_name is False
    assert settings.base_url == "https://openapi.casso.vn"
    assert (settings.timeout_ms, settings.per_client_per_min, settings.per_client_per_day) == (
        2500,
        5,
        30,
    )
    assert (settings.global_per_day, settings.total_budget, settings.reserved) == (50, None, 0)
    assert settings.use_reserved is False


def test_config_casso_full() -> None:
    env = {
        **CASSO_ENV,
        "FW_CASSO_BASE_URL": "https://example.test/api/",
        "FW_LOOKUP_TIMEOUT_MS": "1500",
        "FW_LOOKUP_PER_CLIENT_PER_MIN": "2",
        "FW_LOOKUP_PER_CLIENT_PER_DAY": "7",
        "FW_LOOKUP_GLOBAL_PER_DAY": "40",
        "FW_LOOKUP_RESERVED": "50",
        "FW_LOOKUP_USE_RESERVED": "1",
        "FW_LOOKUP_SHOW_NAME": "on",
    }

    settings = parse_lookup_settings(env)

    assert settings.provider == "casso" and settings.base_url == "https://example.test/api"
    assert (settings.timeout_ms, settings.per_client_per_min, settings.per_client_per_day) == (
        1500,
        2,
        7,
    )
    assert (settings.global_per_day, settings.total_budget, settings.reserved) == (40, 300, 50)
    assert settings.use_reserved is True and settings.show_name is True


@pytest.mark.parametrize(
    "override",
    [
        {"FW_LOOKUP_PROVIDER": "other"},
        {"FW_CASSO_APP_ID": ""},
        {"FW_CASSO_APP_SECRET": ""},
        {"FW_LOOKUP_TOTAL_BUDGET": ""},
        {"FW_LOOKUP_TOTAL_BUDGET": "0"},
        {"FW_LOOKUP_TOTAL_BUDGET": "-5"},
        {"FW_LOOKUP_TOTAL_BUDGET": "abc"},
        {"FW_LOOKUP_RESERVED": "301"},
        {"FW_LOOKUP_RESERVED": "-1"},
        {"FW_CASSO_BASE_URL": "http://openapi.casso.vn"},
        {"FW_CASSO_BASE_URL": "https://user:pw@openapi.casso.vn"},
        {"FW_CASSO_BASE_URL": "https://openapi.casso.vn/x?token=1"},
        {"FW_LOOKUP_TIMEOUT_MS": "50"},
        {"FW_LOOKUP_TIMEOUT_MS": "99999"},
        {"FW_LOOKUP_PER_CLIENT_PER_MIN": "0"},
        {"FW_LOOKUP_USE_RESERVED": "yes"},
        {"FW_LOOKUP_SHOW_NAME": "true"},
    ],
)
def test_config_rejects_bad_values_without_echoing_secrets(override: dict[str, str]) -> None:
    with pytest.raises(ConfigError) as error:
        parse_lookup_settings({**CASSO_ENV, **override})

    message = str(error.value)
    assert SECRET not in message and APP_ID not in message


def test_config_budget_not_required_when_off() -> None:
    assert parse_lookup_settings({"FW_LOOKUP_PROVIDER": "off"}).total_budget is None


def test_reserved_without_budget_is_rejected_even_when_off() -> None:
    with pytest.raises(ConfigError):
        parse_lookup_settings({"FW_LOOKUP_RESERVED": "5"})


def test_settings_from_env_reads_lookup() -> None:
    env = {
        "API_KEYS": "dev:fake-key-0123456789",
        "DATABASE_URL": "postgresql://u:p@127.0.0.1:1/fake_test",
        "FW_HMAC_KEY": "fake-terminal-hmac-key-0123456789abcdef",
        **CASSO_ENV,
    }

    settings = Settings.from_env(env)

    assert settings.lookup.provider == "casso" and settings.lookup.total_budget == 300
    assert SECRET not in repr(settings)


# --- wiring -----------------------------------------------------------------------------------


def _settings(**lookup: object) -> Settings:
    return Settings(
        database_url="postgresql://u:p@127.0.0.1:1/fake_test",
        hmac_key=b"fake-hmac-key-0123456789abcdef-0123456789",
        api_keys={"dev": "fake-key-0123456789"},
        lookup=LookupSettings(**lookup),  # type: ignore[arg-type]
    )


def _request(app: object) -> Request:
    return Request({"type": "http", "app": app, "headers": []})


def test_app_wiring_is_disabled_by_default_and_shared() -> None:
    app = create_app(_settings())
    assert app.state.account_lookup is None  # lazy, like the other services

    first = get_account_lookup(_request(app))

    assert isinstance(first, GuardedAccountLookup)
    assert first.lookup(BANK, ACCOUNT, client="web").status == "disabled"
    assert get_account_lookup(_request(app)) is first


def test_app_wiring_builds_casso_when_configured(http: FakeHttp) -> None:
    settings = LookupSettings(provider="casso", app_id=APP_ID, app_secret=SECRET, total_budget=9)

    provider = build_account_lookup(settings, opener=http)

    assert provider.lookup(BANK, ACCOUNT, client="web").status == "ok"
    assert http.lookups == 1


def test_app_accepts_an_injected_lookup() -> None:
    mock = MockAccountLookup({})
    app = create_app(_settings(), account_lookup=mock)

    assert get_account_lookup(_request(app)) is mock
