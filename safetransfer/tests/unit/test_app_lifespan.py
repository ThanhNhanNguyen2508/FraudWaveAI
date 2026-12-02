"""Leaving the app lifespan disposes the lazily opened DB engine (T-29 leak guard).

The T-29 web tests once built an app that opened a real engine on its first request and never
entered the `TestClient` context, so nothing disposed the pool. The pooled psycopg connection was
then garbage-collected in an unrelated test and failed it under `-W error`. The fix and its
regression check live in the `sid_page` fixture of tests/golden/test_web_check.py (Postgres); this
file only pins the lifespan behaviour that fixture relies on. No database here: the engine is a
fake that only counts `dispose()` calls.
"""

from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.config import Settings


class _FakeEngine:
    def __init__(self) -> None:
        self.dispose_calls = 0

    def dispose(self) -> None:
        self.dispose_calls += 1


def _settings(hmac_key: bytes) -> Settings:
    return Settings(
        database_url="postgresql://u:p@localhost:1/none", hmac_key=hmac_key, api_keys={"t": "k"}
    )


def test_leaving_the_app_context_disposes_the_engine_exactly_once(hmac_key: bytes) -> None:
    app = create_app(settings=_settings(hmac_key))
    fake = _FakeEngine()
    app.state.engine = fake

    with TestClient(app):
        assert fake.dispose_calls == 0  # still serving

    assert fake.dispose_calls == 1


def test_an_app_that_never_opened_an_engine_starts_and_stops_cleanly(hmac_key: bytes) -> None:
    app = create_app(settings=_settings(hmac_key))
    assert app.state.engine is None

    with TestClient(app):
        pass

    assert app.state.engine is None
