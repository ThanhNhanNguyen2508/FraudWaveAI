"""Database URL helpers and model hygiene that need no running database (T-14)."""

import typing

import pytest

from fraudweave.common import contracts
from fraudweave.storage import models
from fraudweave.storage.db import (
    DatabaseUrlError,
    database_url_from_env,
    make_engine,
    to_sqlalchemy_url,
)

# Column names that would hold a raw identifier or exact amount (privacy-security rule).
FORBIDDEN_COLUMN_WORDS = (
    "account_no",
    "account_number",
    "message",
    "memo",
    "user_id",
    "guild_id",
    "discord",
    "amount",
    "phone_number",
)


@pytest.mark.parametrize(
    "url",
    ["postgresql://u:p@localhost:5432/db", "postgres://u:p@localhost:5432/db"],
)
def test_plain_postgres_urls_move_to_the_psycopg_driver(url: str) -> None:
    assert to_sqlalchemy_url(url) == "postgresql+psycopg://u:p@localhost:5432/db"


def test_a_url_already_on_psycopg_is_unchanged() -> None:
    url = "postgresql+psycopg://u:p@localhost/db"

    assert to_sqlalchemy_url(url) == url


@pytest.mark.parametrize("url", ["mysql://u:p@h/db", "sqlite:///x.db", "", "localhost"])
def test_non_postgres_urls_are_rejected_without_echoing_them(url: str) -> None:
    with pytest.raises(DatabaseUrlError) as error:
        to_sqlalchemy_url(url)

    assert url not in str(error.value) or url == ""


def test_database_url_from_env_requires_the_variable() -> None:
    with pytest.raises(DatabaseUrlError, match="DATABASE_URL is not set"):
        database_url_from_env({})
    with pytest.raises(DatabaseUrlError):
        database_url_from_env({"DATABASE_URL": "   "})


def test_database_url_from_env_converts_the_scheme() -> None:
    env = {"DATABASE_URL": "postgresql://u:p@localhost/db"}

    assert database_url_from_env(env).startswith("postgresql+psycopg://")


def test_make_engine_does_not_connect() -> None:
    # create_engine is lazy: no server is needed to build one
    engine = make_engine("postgresql://u:p@localhost:1/db")

    assert engine.dialect.driver == "psycopg"
    engine.dispose()


def test_models_have_the_expected_tables() -> None:
    assert set(models.Base.metadata.tables) == {
        "orgs",
        "org_official_accounts",
        "groups",
        "group_anchors",
        "group_fund_accounts",
        "evidence",
        "evidence_reporters",
        "audit_log",
    }


def test_no_column_can_hold_a_raw_identifier_or_exact_amount() -> None:
    for table in models.Base.metadata.tables.values():
        for column in table.columns:
            for word in FORBIDDEN_COLUMN_WORDS:
                assert word not in column.name, f"{table.name}.{column.name}"


@pytest.mark.parametrize(
    ("db_values", "contract_type"),
    [
        (models.EVIDENCE_STATUSES, contracts.EvidenceStatus),
        (models.EVIDENCE_SOURCES, contracts.EvidenceSource),
        (models.SCAM_TYPES, contracts.ScamType),
        (models.VERDICTS, contracts.Verdict),
        (models.GROUP_ROLES, contracts.ClaimedRole),
    ],
)
def test_db_enums_match_the_contract_models(db_values: tuple[str, ...], contract_type) -> None:
    assert set(db_values) == set(typing.get_args(contract_type))


def test_every_table_with_a_recipient_key_checks_the_rk_prefix() -> None:
    for name in ("org_official_accounts", "group_fund_accounts"):
        checks = {c.name for c in models.Base.metadata.tables[name].constraints if c.name}
        assert "ck_" + name + "_recipient_key_prefix" in checks


def test_a_statement_timeout_can_be_set_on_the_engine(test_database_url: str) -> None:
    from sqlalchemy import text

    engine = make_engine(test_database_url, statement_timeout_ms=1500)
    with engine.connect() as connection:
        assert connection.execute(text("SHOW statement_timeout")).scalar_one() == "1500ms"
    engine.dispose()


def test_the_engine_gives_up_connecting_quickly() -> None:
    import time

    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError

    engine = make_engine("postgresql://nobody:nothing@127.0.0.1:1/none")
    started = time.monotonic()
    with pytest.raises(OperationalError), engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    assert time.monotonic() - started < 10
    engine.dispose()
