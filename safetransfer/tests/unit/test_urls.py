"""Shared public-link check (used by evidence ingestion and the public-warning importer)."""

import pytest

from fraudweave.common.urls import MAX_SOURCE_URL, is_acceptable_public_url


@pytest.mark.parametrize(
    "url", ["https://example.org/a/b", "http://example.org/a", "https://example.org:8443/x"]
)
def test_plain_links_are_accepted(url: str) -> None:
    assert is_acceptable_public_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.org/x",
        "https://",
        "https://user:pw@example.org/x",
        "https://example.org/x?a=1",
        "https://example.org/x?",
        "https://example.org/x#f",
        "https://example.org:notaport/x",
        "https://example.org/a b",
        "https://example.org/\u202ex",
        "https://exa%6dple.org/x",
        "https://example.org/" + "a" * MAX_SOURCE_URL,
    ],
)
def test_risky_or_malformed_links_are_rejected(url: str) -> None:
    assert not is_acceptable_public_url(url)


def test_https_only_rejects_plain_http() -> None:
    assert not is_acceptable_public_url("http://example.org/x", https_only=True)
    assert is_acceptable_public_url("https://example.org/x", https_only=True)
