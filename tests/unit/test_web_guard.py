"""Visitor identity and the limiter's memory bounds for the web page (T-23, D-064). No database."""

import hashlib
import hmac

import pytest

from fraudweave.api.rate_limit import RateLimiter
from fraudweave.api.web_guard import (
    VISITOR_DOMAIN,
    _origin_is_trusted,
    visitor_id,
)
from fraudweave.config import normalize_origin

KEY = b"unit-test-only-hmac-key-0123456789abcdef"
IP = "203.0.113.9"


def test_a_visitor_id_is_stable_opaque_and_per_address() -> None:
    first = visitor_id(IP, KEY)

    assert first == visitor_id(IP, KEY)
    assert first != visitor_id("203.0.113.10", KEY)
    assert first.startswith("web:") and IP not in first


def test_a_visitor_id_depends_on_the_server_key() -> None:
    assert visitor_id(IP, KEY) != visitor_id(IP, b"another-test-only-key-0123456789abcdef")


def test_a_visitor_id_has_its_own_domain_so_it_is_not_a_plain_hmac_of_the_address() -> None:
    plain = hmac.new(KEY, IP.encode(), hashlib.sha256).hexdigest()[:24]

    assert visitor_id(IP, KEY) != f"web:{plain}"
    assert VISITOR_DOMAIN.startswith(b"fraudweave/web-visitor/")


def test_no_address_shares_one_anonymous_id() -> None:
    assert visitor_id(None, KEY) == visitor_id("", KEY) == "web:unknown"


@pytest.mark.parametrize(
    "origin",
    ["http://localhost:8000", "http://127.0.0.1:5173", "http://[::1]:9000", "http://localhost"],
)
def test_loopback_origins_are_trusted_when_nothing_is_configured(origin) -> None:
    assert _origin_is_trusted(origin, frozenset()) is True


@pytest.mark.parametrize(
    "origin",
    [
        "https://localhost:8000",  # not plain http
        "http://localhost.evil.example",
        "http://evil.example",
        "http://127.0.0.1.evil.example",
        "null",
        "",
        "http://[bad",
    ],
)
def test_other_origins_are_not_trusted_by_default(origin) -> None:
    assert _origin_is_trusted(origin, frozenset()) is False


def test_configured_origins_replace_the_loopback_default() -> None:
    trusted = frozenset({"https://check.example.org"})

    assert _origin_is_trusted("https://check.example.org", trusted) is True
    assert _origin_is_trusted("https://check.example.org/", trusted) is True
    assert _origin_is_trusted("HTTPS://CHECK.EXAMPLE.ORG", trusted) is True
    assert _origin_is_trusted("http://localhost:8000", trusted) is False


# --- the limiter does not grow without bound -----------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_a_full_table_refuses_new_visitors_instead_of_growing() -> None:
    clock = Clock()
    limiter = RateLimiter(5, 60.0, clock, max_clients=3)

    assert [limiter.acquire(f"v{n}") for n in range(3)] == [None, None, None]
    refused = limiter.acquire("v-new")

    assert refused is not None and refused >= 1
    assert limiter.tracked_clients() == 3
    assert limiter.acquire("v0") is None  # a visitor already in the table is still served


def test_expired_buckets_are_swept_so_new_visitors_get_in_again() -> None:
    clock = Clock()
    limiter = RateLimiter(5, 60.0, clock, max_clients=3)
    for n in range(3):
        limiter.acquire(f"v{n}")

    clock.now += 61.0

    assert limiter.acquire("v-new") is None
    assert limiter.tracked_clients() == 1  # the three expired buckets are gone


def test_a_bucket_that_is_still_active_survives_the_sweep() -> None:
    clock = Clock()
    limiter = RateLimiter(5, 60.0, clock, max_clients=3)
    limiter.acquire("old")
    clock.now += 40.0
    limiter.acquire("recent")
    limiter.acquire("recent2")
    clock.now += 30.0  # "old" is expired (70 s), the others are not (30 s)

    assert limiter.acquire("new") is None
    assert limiter.tracked_clients() == 3  # old swept; recent, recent2, new kept


def test_the_sweep_runs_at_most_once_per_window() -> None:
    clock = Clock()
    limiter = RateLimiter(5, 60.0, clock, max_clients=2)
    limiter.acquire("a")
    limiter.acquire("b")
    clock.now += 61.0
    assert limiter.acquire("c") is None  # sweeps a and b
    clock.now += 1.0

    limiter.acquire("d")  # table: c, d (full again)

    assert limiter.acquire("e") is not None  # no sweep yet (only 1 s since the last): refused


def test_a_limiter_without_a_cap_behaves_as_before() -> None:
    limiter = RateLimiter(1, 60.0, Clock())

    assert limiter.acquire("a") is None
    assert limiter.acquire("a") is not None
    assert [limiter.acquire(f"c{n}") for n in range(50)] == [None] * 50


def test_the_cap_must_be_positive() -> None:
    with pytest.raises(ValueError):
        RateLimiter(5, 60.0, max_clients=0)


# --- who counts as one visitor -----------------------------------------------------------


def test_every_address_of_one_ipv6_subnet_is_one_visitor() -> None:
    one = visitor_id("2001:db8:1:2:aaaa:bbbb:cccc:dddd", KEY)
    same_subnet = visitor_id("2001:db8:1:2:1111:2222:3333:4444", KEY)
    other_subnet = visitor_id("2001:db8:1:3:aaaa:bbbb:cccc:dddd", KEY)

    assert one == same_subnet
    assert one != other_subnet


def test_an_ipv4_mapped_address_is_the_same_visitor_as_the_ipv4_address() -> None:
    assert visitor_id("::ffff:203.0.113.9", KEY) == visitor_id("203.0.113.9", KEY)


def test_an_unparseable_address_still_gets_a_stable_id() -> None:
    assert visitor_id("not-an-ip", KEY) == visitor_id("not-an-ip", KEY)
    assert visitor_id("not-an-ip", KEY).startswith("web:")


def test_a_default_port_does_not_change_which_origin_is_trusted() -> None:
    trusted = frozenset({normalize_origin("https://check.example.org:443")})

    assert _origin_is_trusted("https://check.example.org", trusted) is True
    assert _origin_is_trusted("https://check.example.org:8443", trusted) is False
