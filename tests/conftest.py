"""Shared test fixtures. Keys here are fake and must never be reused outside tests."""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

from fraudweave.storage.db import to_sqlalchemy_url
from fraudweave.storage.models import Base

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def hmac_key() -> bytes:
    """A fake FW_HMAC_KEY (UTF-8 bytes of a 40-character string) for recipient_key tests."""
    return b"unit-test-only-hmac-key-0123456789abcdef"


@pytest.fixture(scope="session")
def test_database_url() -> str:
    """URL of the throwaway Postgres database; skips the test if it is not configured.

    Reads `FW_TEST_DATABASE_URL`, never `DATABASE_URL`, and insists on a database name ending in
    `_test`: tests drop and truncate tables, so a developer's data must be out of reach.
    """
    url = os.environ.get("FW_TEST_DATABASE_URL", "").strip()
    if not url:
        pytest.skip("FW_TEST_DATABASE_URL is not set (needs a local Postgres, see AGENTS.md)")
    database = make_url(to_sqlalchemy_url(url)).database or ""
    if not database.endswith("_test"):
        pytest.fail("FW_TEST_DATABASE_URL must name a database ending in _test")
    return to_sqlalchemy_url(url)


@pytest.fixture(scope="session")
def alembic_config(test_database_url: str) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("sqlalchemy.url", test_database_url.replace("%", "%%"))
    return config


@pytest.fixture
def clean_db(test_database_url: str, alembic_config: Config) -> Iterator[Engine]:
    """An engine on a database at the latest schema with every table emptied."""
    command.upgrade(alembic_config, "head")  # no-op when already at head
    engine = create_engine(test_database_url)
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with engine.begin() as connection:
        connection.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))
    yield engine
    engine.dispose()
