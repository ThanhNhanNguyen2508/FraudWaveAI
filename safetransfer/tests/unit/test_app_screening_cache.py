"""One screening cache per app (T-31, D-095 Q2, X3): Guardian writes it, transfer-risk reads it.

No database: the service is built lazily, and building it opens no connection.
"""

from pathlib import Path
from types import SimpleNamespace

from fraudweave.api import deps
from fraudweave.api.main import create_app
from fraudweave.config import Settings
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache

SRC = Path(__file__).resolve().parents[2] / "src" / "fraudweave"


def _settings(hmac_key: bytes) -> Settings:
    return Settings(
        database_url="postgresql://u:p@localhost:1/fw_unit", hmac_key=hmac_key, api_keys={"t": "k"}
    )


def _built_service_cache(app):
    service = deps.get_service(SimpleNamespace(app=app))
    return service._screening  # noqa: SLF001 - identity of the lookup is the property


def test_an_app_has_exactly_one_screening_cache() -> None:
    app = create_app()
    assert isinstance(app.state.screening_cache, InMemoryScreeningCache)


def test_two_apps_get_different_caches() -> None:
    assert create_app().state.screening_cache is not create_app().state.screening_cache


def test_an_injected_cache_is_used() -> None:
    cache = InMemoryScreeningCache()
    assert create_app(screening_cache=cache).state.screening_cache is cache


def test_the_lazy_service_reads_the_app_cache(hmac_key: bytes) -> None:
    app = create_app(settings=_settings(hmac_key))
    try:
        assert _built_service_cache(app) is app.state.screening_cache
    finally:
        deps.dispose_app_state(app)


def test_a_cache_replaced_before_the_first_request_is_the_one_used(hmac_key: bytes) -> None:
    app = create_app(settings=_settings(hmac_key))
    replacement = InMemoryScreeningCache()
    app.state.screening_cache = replacement  # what Guardian's install_guardian may do
    try:
        assert _built_service_cache(app) is replacement
    finally:
        deps.dispose_app_state(app)


def test_safetransfer_source_does_not_import_guardian_or_torch() -> None:
    for path in SRC.rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")):
                assert "fraudweave_guardian" not in stripped, path
                assert not stripped.startswith(("import torch", "from torch")), path
