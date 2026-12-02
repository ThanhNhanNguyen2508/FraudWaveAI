"""Account lookup provider layer (T-40, D-104(G)): who holds this bank account?

This module only answers "what name does the bank give for this account"; nothing here changes a
verdict or a response (wiring into the verdict and the UI is T-41/T-42). Privacy rules: the account
number and the holder name exist only in memory for the duration of one call. They are never
logged, never part of an exception message or a `repr`, and the name is never cached.

State and limits:
- Counters, the circuit breaker and the negative cache live in process memory: a restart resets
  them, and with them the budget (set `FW_LOOKUP_TOTAL_BUDGET` with that in mind).
- The "per day" windows are rolling 24 hours measured on a monotonic clock, not calendar days.
- `lookup()` is blocking (HTTP, locks): call it from a worker thread, never directly from an
  `async def` handler (T-41).
- `account_invalid` (Casso codes 42/21) means the provider rejected the account number. It is NOT
  proof the account does not exist and must never be used as fraud evidence.
- Budget rules: every outbound lookup request counts against the per-client, global and total
  budgets, including the one allowed retry (the guard grants it through a permit that re-checks
  the limits). Token-endpoint calls do not count (Casso's quota is for lookups); they stay
  bounded by the token cache, the single 401 refresh and the 5 s token failure memory.
- At most two lookup requests per `lookup()`: a retry after 401 (new token) or after a transient
  error (codes 43/45, HTTP 502/503), only when the deadline and the budget allow it.
- Every lookup has one overall deadline (default: the configured timeout) that covers the token
  fetch or refresh as well as the lookup itself. A failed token fetch is remembered for a few
  seconds so callers queued behind it fail fast instead of each hammering the token endpoint. A
  breaker for repeated timeouts was considered and left out: the per-client and global limits
  already bound how many callers can wait.
"""

import base64
import hashlib
import hmac
import json
import math
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from fraudweave.common.banks import Bank
from fraudweave.common.golden import SYNTHETIC_ACCOUNT_PREFIX
from fraudweave.config import LookupSettings

LookupStatus = Literal[
    "ok",
    "account_invalid",
    "unsupported_bank",
    "not_applicable",
    "timeout",
    "quota_exhausted",
    "unavailable",
    "auth_error",
    "disabled",
]

TOKEN_SAFETY_MARGIN_S = 60.0
MAX_TOKEN_TTL_S = 3600.0
DEFAULT_TOKEN_TTL_S = 300.0  # used only when the token carries no usable expiry information
TOKEN_FAILURE_MEMORY_S = 5.0
MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_TIMEOUT_S = 2.5
MAX_NEGATIVE_ENTRIES = 10_000
MAX_TRACKED_CLIENTS = 1_000  # above this, idle clients are swept out of the per-client table
_MINUTE_S = 60.0
_DAY_S = 86_400.0

# Casso lookup business codes (HTTP 200), from the official contract:
#   00 success; 42 / 21 account number invalid; 41 / 22 bank (BIN) not supported;
#   10 missing parameter (our bug); 43 unknown error and 45 provider busy (both retryable).
CODE_OK = "00"
CODES_ACCOUNT_INVALID = frozenset({"42", "21"})
CODES_UNSUPPORTED_BANK = frozenset({"41", "22"})
CODES_TRANSIENT = frozenset({"43", "45"})
MIN_RETRY_WINDOW_S = 0.25  # a retry needs at least this much of the deadline left
MIN_ACCOUNT_DIGITS = 6
MAX_ACCOUNT_DIGITS = 19
BIN_DIGITS = 6
RetryPermit = Callable[[], bool]


@dataclass(frozen=True, slots=True)
class LookupResult:
    status: LookupStatus
    # Only set when status == "ok". repr=False so a stray log line of the result stays name-free.
    holder_name: str | None = field(default=None, repr=False)
    # Internal: did a request really go to the provider? The guard refunds budget when it did not.
    # Providers that do not set it count as having sent (the safe side for a metered budget).
    sent: bool = field(default=True, repr=False, compare=False)
    # Internal: the provider looks misconfigured, so the guard opens its circuit breaker.
    trip_breaker: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if (self.status == "ok") != (self.holder_name is not None):
            raise ValueError("holder_name is set if and only if status is ok")


def valid_account_number(account_no: str) -> bool:
    """6-19 ASCII digits (leading zeros kept): the only shape ever sent to a provider."""
    return (
        account_no.isascii()
        and account_no.isdigit()
        and MIN_ACCOUNT_DIGITS <= len(account_no) <= MAX_ACCOUNT_DIGITS
    )


def bin_as_number(bank_bin: str) -> int | None:
    """The BIN as the JSON number Casso expects; None if it cannot be one (not 6 digits, or a
    leading zero, which a number would silently drop)."""
    if len(bank_bin) != BIN_DIGITS or not (bank_bin.isascii() and bank_bin.isdigit()):
        return None
    return None if bank_bin[0] == "0" else int(bank_bin)


def _local(status: LookupStatus) -> LookupResult:
    """A result produced without contacting any provider."""
    return LookupResult(status, sent=False)


class AccountLookup(Protocol):
    def lookup(
        self,
        bank: Bank,
        account_no: str,
        *,
        client: str,
        retry_permit: RetryPermit | None = None,
    ) -> LookupResult:
        """`account_no` is the normalised digits (memory only); `client` is the rate-limit id.

        `retry_permit` is asked before any retry request; it returns False when the budget or a
        limit does not allow one more outbound lookup (None = retry freely).
        """
        ...


class DisabledAccountLookup:
    """The default provider: no lookup happens."""

    def lookup(
        self,
        bank: Bank,
        account_no: str,
        *,
        client: str,
        retry_permit: RetryPermit | None = None,
    ) -> LookupResult:
        return _local("disabled")


class MockAccountLookup:
    """Synthetic-scope provider for tests: `(bank_bin, account_no) -> name or a LookupStatus`.

    Never selected automatically as a fallback for the real provider.
    """

    _STATUSES = frozenset(
        {
            "account_invalid",
            "unsupported_bank",
            "not_applicable",
            "timeout",
            "quota_exhausted",
            "unavailable",
            "auth_error",
            "disabled",
        }
    )

    def __init__(self, entries: Mapping[tuple[str, str], str]) -> None:
        self._entries = dict(entries)

    def lookup(
        self,
        bank: Bank,
        account_no: str,
        *,
        client: str,
        retry_permit: RetryPermit | None = None,
    ) -> LookupResult:
        entry = self._entries.get((bank.bank_bin, account_no))
        if entry is None:
            return _local("account_invalid")
        if entry in self._STATUSES:
            return _local(entry)  # type: ignore[arg-type]  # checked against the set above
        return LookupResult("ok", entry, sent=False)

    def __repr__(self) -> str:
        return "MockAccountLookup()"


# --- Casso ------------------------------------------------------------------------------------

# (url, body, headers, timeout_seconds) -> (http_status, response_body)
Opener = Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would resend the bearer token to another host: surface it as a 3xx instead."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def urllib_opener(
    url: str, body: bytes, headers: Mapping[str, str], timeout: float
) -> tuple[int, bytes]:
    """POST with an explicit timeout, no proxy from the environment and no redirects."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as error:
        try:
            return error.code, error.read(MAX_RESPONSE_BYTES)
        finally:
            error.close()


class _Failure(Exception):
    """Internal: a provider call ended with this status. Carries no message on purpose."""

    def __init__(self, status: LookupStatus, *, trip: bool = False) -> None:
        super().__init__(status)
        self.status = status
        self.trip = trip  # also open the guard's circuit breaker


_REFRESH = "refresh"
_TRANSIENT = "transient"


def _error_field(raw: bytes) -> str | None:
    """The `error` field of an HTTP error body, if it is JSON with one."""
    try:
        body = json.loads(raw)
    except ValueError:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    return error if isinstance(error, str) else None


def _is_timeout(error: BaseException) -> bool:
    if isinstance(error, TimeoutError | socket.timeout):
        return True
    return isinstance(error, urllib.error.URLError) and isinstance(
        error.reason, TimeoutError | socket.timeout
    )


def _number(value: object) -> float | None:
    """A finite float from a JSON number (not a bool), else None; huge ints do not overflow."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _jwt_expiry(token: str) -> float | None:
    """The `exp` claim of a JWT (payload is decoded, the signature is not checked: not our job)."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except ValueError:
        return None
    return _number(claims.get("exp")) if isinstance(claims, dict) else None


def _json_dict(raw: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise _Failure("unavailable") from None
    if not isinstance(parsed, dict):
        raise _Failure("unavailable")
    return parsed


class CassoAccountLookup:
    """Casso Open Platform account lookup (open.casso.vn/api-tra-cuu-stk).

    One attempt per call, except a single token refresh when a lookup answers 401. The response
    shape of the token endpoint is [CHƯA KIỂM CHỨNG]: the token is read from the top level or from
    `data`. Blocking: see the module docstring.
    """

    def __init__(
        self,
        app_id: str,
        app_secret: str,
        *,
        base_url: str = "https://openapi.casso.vn",
        timeout_s: float = DEFAULT_TIMEOUT_S,
        deadline_s: float | None = None,
        opener: Opener = urllib_opener,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not base_url.startswith("https://"):
            raise ValueError("Casso base URL must use https")
        if not app_id or not app_secret:
            raise ValueError("Casso credentials are required")
        if timeout_s <= 0 or (deadline_s is not None and deadline_s <= 0):
            raise ValueError("timeout must be positive")
        self._app_id = app_id
        self._app_secret = app_secret
        self._base = base_url.rstrip("/")
        self._timeout = timeout_s
        self._deadline_s = deadline_s if deadline_s is not None else timeout_s
        self._opener = opener
        self._clock = clock  # wall clock: token expiry is an absolute time
        self._monotonic = monotonic  # deadlines and failure memory
        self._token: str | None = None
        self._token_expiry = 0.0
        self._token_failure: tuple[LookupStatus, float] | None = None
        self._token_lock = threading.Lock()

    def __repr__(self) -> str:
        return "CassoAccountLookup()"

    def lookup(
        self,
        bank: Bank,
        account_no: str,
        *,
        client: str,
        retry_permit: RetryPermit | None = None,
    ) -> LookupResult:
        if not bank.lookup_supported:
            return _local("unsupported_bank")  # no request is made, so no budget is spent
        bin_number = bin_as_number(bank.bank_bin)
        if bin_number is None:
            return _local("unsupported_bank")  # a leading-zero BIN cannot be a JSON number
        if not valid_account_number(account_no):
            return _local("not_applicable")
        deadline = self._monotonic() + self._deadline_s
        try:
            return self._lookup(bin_number, account_no, deadline, retry_permit)
        except _Failure as failure:
            return LookupResult(failure.status, trip_breaker=failure.trip)
        except Exception:  # noqa: BLE001 - fail closed: nothing may escape with data attached
            return LookupResult("unavailable")

    def _lookup(
        self, bin_number: int, account_no: str, deadline: float, retry_permit: RetryPermit | None
    ) -> LookupResult:
        # `bin` is a JSON number and `accountNumber` a string, as the contract says.
        body = json.dumps({"bin": bin_number, "accountNumber": account_no}).encode()
        token = self._get_token(None, deadline)
        for attempt in (1, 2):
            status, raw = self._post_lookup(body, token, deadline)
            outcome = self._interpret(status, raw)
            if isinstance(outcome, LookupResult):
                return outcome
            if attempt == 2 or not self._may_retry(deadline, retry_permit):
                # Out of attempts, time or budget. A second 401 is a real auth problem.
                raise _Failure(
                    "auth_error" if outcome == _REFRESH and attempt == 2 else "unavailable"
                )
            if outcome == _REFRESH:  # the token may have been revoked early
                token = self._get_token(token, deadline)
        raise _Failure("unavailable")  # unreachable: the loop always returns or raises

    def _may_retry(self, deadline: float, retry_permit: RetryPermit | None) -> bool:
        if deadline - self._monotonic() < MIN_RETRY_WINDOW_S:
            return False
        return retry_permit is None or retry_permit()

    def _post_lookup(self, body: bytes, token: str, deadline: float) -> tuple[int, bytes]:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        return self._call(f"{self._base}/paykit/v1/lookup", body, headers, deadline)

    def _call(
        self, url: str, body: bytes, headers: Mapping[str, str], deadline: float
    ) -> tuple[int, bytes]:
        remaining = deadline - self._monotonic()
        if remaining <= 0:
            raise _Failure("timeout")
        try:
            return self._opener(url, body, headers, min(self._timeout, remaining))
        except Exception as error:  # noqa: BLE001 - classified, then dropped without details
            raise _Failure("timeout" if _is_timeout(error) else "unavailable") from None

    @staticmethod
    def _interpret(status: int, raw: bytes) -> "LookupResult | str":
        """A result, or `_REFRESH` / `_TRANSIENT` (retry candidates); raises on hard failures."""
        if status == 401:
            return _REFRESH  # unauthorized / invalid_token: refresh the token once
        if status == 403:
            raise _Failure("auth_error")  # insufficient_scope
        if status == 429:
            raise _Failure("quota_exhausted")
        if status == 503:
            if _error_field(raw) == "upstream_not_configured":
                raise _Failure("unavailable", trip=True)  # provider misconfigured: stop calling
            return _TRANSIENT
        if status == 502:
            return _TRANSIENT  # upstream_unavailable
        if status != 200:  # includes 400: our input is pre-validated, so never "account invalid"
            raise _Failure("unavailable")
        body = _json_dict(raw)
        code = body.get("code")
        if code in CODES_ACCOUNT_INVALID:
            return LookupResult("account_invalid")
        if code in CODES_UNSUPPORTED_BANK:
            return LookupResult("unsupported_bank")  # the provider was asked: budget is spent
        if code in CODES_TRANSIENT:
            return _TRANSIENT
        if code != CODE_OK:
            raise _Failure("unavailable")  # 10 (our bug), unknown or missing code: no retry
        data = body.get("data")
        name = data.get("accountName") if isinstance(data, dict) else None
        if not isinstance(name, str) or not name.strip():
            raise _Failure("unavailable")  # success code without a name: malformed, not "absent"
        return LookupResult("ok", name.strip())

    def _get_token(self, stale: str | None, deadline: float) -> str:
        """A cached token, or a new one. `stale` = a token that just got 401, never reuse it."""
        if not self._token_lock.acquire(timeout=max(0.0, deadline - self._monotonic())):
            raise _Failure("timeout")  # queued behind a slow fetch past our own deadline
        try:
            now = self._clock()
            if self._token and self._token != stale and now < self._token_expiry:
                return self._token
            self._token = None
            failure = self._token_failure
            if failure is not None:
                if self._monotonic() < failure[1]:
                    raise _Failure(failure[0])  # fail fast: do not re-fetch for every queued caller
                self._token_failure = None
            try:
                token, expiry = self._fetch_token(now, deadline)
            except _Failure as error:
                self._token_failure = (error.status, self._monotonic() + TOKEN_FAILURE_MEMORY_S)
                raise
            self._token, self._token_expiry = token, expiry
            return token
        finally:
            self._token_lock.release()

    def _fetch_token(self, now: float, deadline: float) -> tuple[str, float]:
        body = json.dumps({"app_id": self._app_id, "app_secret": self._app_secret}).encode()
        status, raw = self._call(
            f"{self._base}/oauth/token", body, {"Content-Type": "application/json"}, deadline
        )
        if status in (400, 401, 403):
            raise _Failure("auth_error")
        if status == 429:
            raise _Failure("quota_exhausted")
        if status != 200:
            raise _Failure("unavailable")
        payload = _json_dict(raw)
        nested = payload.get("data")
        source = nested if isinstance(nested, dict) else payload
        token = source.get("access_token")
        if not isinstance(token, str) or not token:
            raise _Failure("unavailable")
        ttl = _number(source.get("expires_in"))
        if ttl is None:
            jwt_exp = _jwt_expiry(token)
            ttl = jwt_exp - now if jwt_exp is not None else DEFAULT_TOKEN_TTL_S
        ttl = min(max(ttl, 0.0), MAX_TOKEN_TTL_S)  # clamp to [now, now + 1 h]
        return token, now + ttl - TOKEN_SAFETY_MARGIN_S


# --- Guard ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LookupLimits:
    per_client_per_min: int = 5
    per_client_per_day: int = 30
    global_per_day: int = 50
    # Calls the provider will ever be sent by this process; None = no total cap (non-metered).
    total_budget: int | None = None
    reserved: int = 0  # part of total_budget usable only when `use_reserved` is on (TechDay)
    use_reserved: bool = False
    breaker_cooldown_s: float = 900.0
    negative_ttl_s: float = 600.0

    def __post_init__(self) -> None:
        if self.total_budget is None and self.reserved:
            raise ValueError("reserved needs a total_budget")
        if self.total_budget is not None and not 0 <= self.reserved <= self.total_budget:
            raise ValueError("reserved must be between 0 and total_budget")


class GuardedAccountLookup:
    """Protects the provider (quota, cost, privacy) in a fixed order before `inner` is called.

    Order: synthetic or malformed account, circuit breaker, negative cache, per-client limits,
    global daily cap and total budget. Only requests really sent to the provider count: a result
    with `sent=False` (a bank without lookup support, a disabled provider) gives its slot back.
    """

    def __init__(
        self,
        inner: AccountLookup,
        limits: LookupLimits | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._inner = inner
        self._limits = limits or LookupLimits()
        self._clock = clock
        self._lock = threading.Lock()
        self._salt = secrets.token_bytes(32)  # per process: cache keys are useless elsewhere
        self._invalid_until: dict[bytes, float] = {}
        self._breaker: tuple[LookupStatus, float] | None = None
        self._client_calls: dict[str, deque[float]] = {}
        self._global_calls: deque[float] = deque()
        self._total_used = 0

    def __repr__(self) -> str:
        return "GuardedAccountLookup()"

    def lookup(self, bank: Bank, account_no: str, *, client: str) -> LookupResult:
        # Not 6-19 plain digits means it was not normalised, so the synthetic-prefix test below
        # could be dodged (e.g. with a separator or a full-width digit): refuse to send it anywhere.
        if not valid_account_number(account_no):
            return _local("not_applicable")
        if account_no.startswith(SYNTHETIC_ACCOUNT_PREFIX):
            return _local("not_applicable")  # synthetic data never leaves the process
        identity = f"{bank.bank_bin}:{account_no}".encode()
        key = hmac.new(self._salt, identity, hashlib.sha256).digest()
        with self._lock:
            now = self._clock()
            blocked = self._blocked(key, client, now)
            if blocked is not None:
                return blocked
            self._reserve(client, now)
        result = self._call_inner(bank, account_no, client)
        self._settle(key, client, result)
        return result

    def _permit_retry(self, client: str) -> bool:
        """Reserve one more outbound lookup for a retry, or refuse. Race-free: it runs under the
        lock and re-checks the breaker and every limit, so a retry can never exceed a budget."""
        with self._lock:
            now = self._clock()
            if self._breaker is not None and now < self._breaker[1]:
                return False
            if self._over_limits(client, now):
                return False
            self._reserve(client, now)
            return True

    def _call_inner(self, bank: Bank, account_no: str, client: str) -> LookupResult:
        try:
            return self._inner.lookup(
                bank, account_no, client=client, retry_permit=lambda: self._permit_retry(client)
            )
        except Exception:  # noqa: BLE001 - a provider bug must not become a verdict or a leak
            return LookupResult("unavailable")

    # The helpers below run with `self._lock` held (except `_settle`, which takes it).

    def _blocked(self, key: bytes, client: str, now: float) -> LookupResult | None:
        if self._breaker is not None:
            status, until = self._breaker
            if now < until:
                return _local(status)
            self._breaker = None
        if self._invalid_until.get(key, 0.0) > now:
            return _local("account_invalid")
        if self._over_limits(client, now):
            return _local("quota_exhausted")
        return None

    def _over_limits(self, client: str, now: float) -> bool:
        limits = self._limits
        self._sweep_clients(now)
        calls = self._client_calls.get(client)
        if calls is not None:
            while calls and calls[0] <= now - _DAY_S:
                calls.popleft()
            if not calls:
                del self._client_calls[client]
                calls = None
        if calls is not None:
            last_minute = sum(1 for t in calls if t > now - _MINUTE_S)
            if last_minute >= limits.per_client_per_min or len(calls) >= limits.per_client_per_day:
                return True
        while self._global_calls and self._global_calls[0] <= now - _DAY_S:
            self._global_calls.popleft()
        if len(self._global_calls) >= limits.global_per_day:
            return True
        if limits.total_budget is not None:
            usable = limits.total_budget - (0 if limits.use_reserved else limits.reserved)
            if self._total_used >= usable:
                return True
        return False

    def _sweep_clients(self, now: float) -> None:
        """Bound memory: once many clients are tracked, drop those idle for over a day."""
        if len(self._client_calls) <= MAX_TRACKED_CLIENTS:
            return
        for name in [n for n, calls in self._client_calls.items() if calls[-1] <= now - _DAY_S]:
            del self._client_calls[name]

    def _reserve(self, client: str, now: float) -> None:
        self._client_calls.setdefault(client, deque()).append(now)
        self._global_calls.append(now)
        self._total_used += 1

    def _settle(self, key: bytes, client: str, result: LookupResult) -> None:
        with self._lock:
            now = self._clock()
            if not result.sent:
                self._refund(client)
            if result.status in ("quota_exhausted", "auth_error") or result.trip_breaker:
                self._breaker = (result.status, now + self._limits.breaker_cooldown_s)
            elif result.status == "account_invalid" and result.sent:
                self._remember_invalid(key, now)

    def _refund(self, client: str) -> None:
        calls = self._client_calls.get(client)
        if calls:
            calls.pop()  # the newest slot; a concurrent caller's slot is equivalent
            if not calls:
                del self._client_calls[client]
        if self._global_calls:
            self._global_calls.pop()
        self._total_used = max(0, self._total_used - 1)

    def _remember_invalid(self, key: bytes, now: float) -> None:
        if len(self._invalid_until) >= MAX_NEGATIVE_ENTRIES:
            for stale in [k for k, until in self._invalid_until.items() if until <= now]:
                del self._invalid_until[stale]
        if len(self._invalid_until) >= MAX_NEGATIVE_ENTRIES:
            del self._invalid_until[next(iter(self._invalid_until))]  # oldest inserted
        self._invalid_until[key] = now + self._limits.negative_ttl_s


def build_account_lookup(
    settings: LookupSettings, *, opener: Opener = urllib_opener
) -> AccountLookup:
    """The guarded provider the app uses: Disabled when off, Casso when configured."""
    if settings.provider != "casso":
        return GuardedAccountLookup(DisabledAccountLookup())
    limits = LookupLimits(
        per_client_per_min=settings.per_client_per_min,
        per_client_per_day=settings.per_client_per_day,
        global_per_day=settings.global_per_day,
        total_budget=settings.total_budget,
        reserved=settings.reserved,
        use_reserved=settings.use_reserved,
    )
    inner = CassoAccountLookup(
        settings.app_id,
        settings.app_secret,
        base_url=settings.base_url,
        timeout_s=settings.timeout_ms / 1000,
        opener=opener,
    )
    return GuardedAccountLookup(inner, limits)
