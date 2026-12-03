"""Alembic migrations on a real local Postgres (T-14, D-029).

These tests need `FW_TEST_DATABASE_URL`, pointing at a database whose name ends in `_test`
(they run `downgrade base`, which drops every table). `DATABASE_URL` is deliberately not used,
so a developer's data can never be wiped by running the suite. Without the variable the tests
are skipped and say so. Start the database with `docker compose up -d db`, create it once with
`CREATE DATABASE fraudweave_test;`, then run:

    FW_TEST_DATABASE_URL=postgresql://fraudweave:<password>@localhost:5432/fraudweave_test
"""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import CheckConstraint, Engine, create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from fraudweave.storage.models import Base

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_TABLES = {
    "alembic_version",
    "audit_log",
    "evidence",
    "evidence_reporters",
    "group_anchors",
    "group_fund_accounts",
    "groups",
    "org_official_accounts",
    "orgs",
}
NOW = datetime(2026, 11, 27, tzinfo=UTC)
RK = "rk_" + "0" * 32


@pytest.fixture
def db_url(test_database_url: str, alembic_config: Config) -> Iterator[str]:
    command.downgrade(alembic_config, "base")
    yield test_database_url
    command.downgrade(alembic_config, "base")


@pytest.fixture
def engine(db_url: str, alembic_config: Config) -> Iterator[Engine]:
    command.upgrade(alembic_config, "head")
    engine = create_engine(db_url)
    yield engine
    engine.dispose()


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names())


def test_upgrade_creates_every_table_and_downgrade_removes_them(
    db_url: str, alembic_config: Config
) -> None:
    config = alembic_config
    engine = create_engine(db_url)

    command.upgrade(config, "head")
    assert _tables(engine) == EXPECTED_TABLES

    command.downgrade(config, "base")
    assert _tables(engine) == {"alembic_version"}

    command.upgrade(config, "head")  # upgrade works again after a downgrade
    assert _tables(engine) == EXPECTED_TABLES
    engine.dispose()


def test_migration_matches_the_models(engine: Engine) -> None:
    with engine.connect() as connection:
        context = MigrationContext.configure(connection)
        assert compare_metadata(context, Base.metadata) == []


def test_row_level_security_is_on_for_every_table(engine: Engine) -> None:
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT relname, relrowsecurity FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace"
            )
        ).all()

    flags = {name: enabled for name, enabled in rows if name != "alembic_version"}
    assert set(flags) == EXPECTED_TABLES - {"alembic_version"}
    assert all(flags.values()), flags


def _insert_evidence(engine: Engine, **overrides: object) -> None:
    values: dict[str, object] = {
        "indicator_type": "account",
        "indicator_key": RK,
        "indicator_display": "******1234",
        "scam_type": "impersonation_org",
        "source": "mod_confirmed",
        "status": "verified",
        "source_url": None,
        "first_seen": NOW,
        "last_seen": NOW,
        "expires_at": NOW + timedelta(days=180),
        "is_synthetic": False,
    }
    values.update(overrides)
    columns = ", ".join(values)
    params = ", ".join(f":{name}" for name in values)
    with engine.begin() as connection:
        connection.execute(text(f"INSERT INTO evidence ({columns}) VALUES ({params})"), values)


def test_evidence_defaults_and_generated_id(engine: Engine) -> None:
    _insert_evidence(engine)

    with engine.connect() as connection:
        row = connection.execute(text("SELECT evidence_id, distinct_reporters FROM evidence")).one()

    assert isinstance(row.evidence_id, uuid.UUID)
    assert row.distinct_reporters == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"status": "confirmed"},
        {"source": "rumour"},
        {"scam_type": "unknown_scam"},
        {"indicator_type": "email"},
        {"distinct_reporters": -1},
        {"source": "public_warning", "source_url": None},
        {"source": "public_warning", "source_url": ""},
        {"source": "simulation", "status": "verified"},
        {"source": "mod_confirmed", "status": "simulation"},
    ],
    ids=lambda o: "-".join(f"{k}={v}" for k, v in o.items()),
)
def test_evidence_rejects_invalid_rows(engine: Engine, overrides: dict) -> None:
    with pytest.raises(IntegrityError):
        _insert_evidence(engine, **overrides)


def test_evidence_accepts_a_public_warning_with_a_source_and_simulation_rows(
    engine: Engine,
) -> None:
    _insert_evidence(
        engine,
        source="public_warning",
        source_url="https://example.invalid/warning",
        status="verified",
    )
    _insert_evidence(
        engine,
        indicator_key="rk_" + "1" * 32,
        source="simulation",
        status="simulation",
        is_synthetic=True,
    )
    _insert_evidence(
        engine, indicator_key="rk_" + "2" * 32, source="simulation", status="retracted"
    )


def test_evidence_dedups_on_indicator_and_scam_type(engine: Engine) -> None:
    _insert_evidence(engine)

    with pytest.raises(IntegrityError):
        _insert_evidence(engine)
    _insert_evidence(engine, scam_type="investment")  # same indicator, other scam type


def test_reporters_are_counted_by_hash_and_removed_with_the_evidence(engine: Engine) -> None:
    _insert_evidence(engine)
    with engine.begin() as connection:
        evidence_id = connection.execute(text("SELECT evidence_id FROM evidence")).scalar_one()
        connection.execute(
            text("INSERT INTO evidence_reporters VALUES (:e, 'r_aaa'), (:e, 'r_bbb')"),
            {"e": evidence_id},
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("INSERT INTO evidence_reporters VALUES (:e, 'r_aaa')"), {"e": evidence_id}
        )

    with engine.begin() as connection:
        connection.execute(text("DELETE FROM evidence"))
        left = connection.execute(text("SELECT count(*) FROM evidence_reporters")).scalar_one()
    assert left == 0


def test_org_requires_a_source_url_and_official_accounts_need_an_rk_key(engine: Engine) -> None:
    org = {"id": "evn_demo", "name": "EVN-demo", "url": "https://example.invalid/evn"}
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO orgs (org_id, name, source_url, verified_at, is_synthetic) VALUES (:id, :name, :url, '2026-11-27', true)"
            ),
            org,
        )
        connection.execute(
            text("INSERT INTO org_official_accounts VALUES ('evn_demo', :k, '******1234')"),
            {"k": RK},
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO orgs (org_id, name, source_url, verified_at, is_synthetic) VALUES ('x', 'X', '', '2026-11-27', true)"
            )
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO org_official_accounts VALUES ('evn_demo', '9990000000010', '******0010')"
            )
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("INSERT INTO org_official_accounts VALUES ('missing_org', :k, '******1234')"),
            {"k": RK},
        )


def test_org_array_columns_default_to_empty_and_cascade_on_delete(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO orgs (org_id, name, source_url, verified_at, is_synthetic) VALUES ('o', 'O', 'https://example.invalid', '2026-11-27', true)"
            )
        )
        connection.execute(
            text("INSERT INTO org_official_accounts VALUES ('o', :k, '******1234')"), {"k": RK}
        )
        row = connection.execute(text("SELECT aliases, never_asks FROM orgs")).one()
        connection.execute(text("DELETE FROM orgs"))
        left = connection.execute(text("SELECT count(*) FROM org_official_accounts")).scalar_one()

    assert (row.aliases, row.never_asks) == ([], [])
    assert left == 0


def test_group_trust_policy_roles_and_cascade(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO groups (guild_hash, payment_policy, is_synthetic) VALUES ('g_demo', 'declared_accounts_only', true)"
            )
        )
        connection.execute(
            text("INSERT INTO group_anchors VALUES ('g_demo', 'm_1', 'treasurer', 'Co Lan')")
        )
        connection.execute(
            text("INSERT INTO group_fund_accounts VALUES ('g_demo', :k, '******1234')"), {"k": RK}
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO groups (guild_hash, payment_policy, is_synthetic) VALUES ('g2', 'anything', true)"
            )
        )
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("INSERT INTO group_anchors VALUES ('g_demo', 'm_2', 'wizard', NULL)")
        )

    with engine.begin() as connection:
        policy = connection.execute(text("SELECT payment_policy FROM groups")).scalar_one()
        connection.execute(text("DELETE FROM groups"))
        left = connection.execute(
            text(
                "SELECT (SELECT count(*) FROM group_anchors) + (SELECT count(*) FROM group_fund_accounts)"
            )
        ).scalar_one()
    assert policy == "declared_accounts_only"
    assert left == 0


def test_group_payment_policy_defaults_to_none(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text("INSERT INTO groups (guild_hash, is_synthetic) VALUES ('g_default', true)")
        )
        policy = connection.execute(text("SELECT payment_policy FROM groups")).scalar_one()

    assert policy == "none"


def test_audit_log_accepts_a_verdict_row_and_rejects_bad_ones(engine: Engine) -> None:
    insert = text(
        "INSERT INTO audit_log (request_id, recipient_key, verdict, reason_codes, policy_version, latency_ms)"
        " VALUES (:r, :k, :v, :c, 'st-policy-0.2', :ms)"
    )
    good = {"r": "req-1", "k": RK, "v": "green", "c": ["matches_official_account"], "ms": 12}
    with engine.begin() as connection:
        connection.execute(insert, good)
        row = connection.execute(text("SELECT id, reason_codes, created_at FROM audit_log")).one()
    assert row.reason_codes == ["matches_official_account"]
    assert row.created_at is not None

    for bad in ({**good, "v": "safe"}, {**good, "ms": -1}):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(insert, bad)


def test_is_synthetic_has_no_default_so_writers_must_choose(engine: Engine) -> None:
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(text("INSERT INTO groups (guild_hash) VALUES ('g_no_flag')"))
    with pytest.raises(IntegrityError):
        _insert_evidence(engine, is_synthetic=None)


@pytest.mark.parametrize(
    "overrides",
    [
        {"indicator_key": "9990000000010"},  # raw account number instead of a key
        {"indicator_display": "9990000000010"},  # unmasked display
        {"indicator_display": "****12"},  # wrong mask shape
    ],
    ids=lambda o: "-".join(f"{k}={v}" for k, v in o.items()),
)
def test_evidence_never_stores_a_raw_account_number(engine: Engine, overrides: dict) -> None:
    with pytest.raises(IntegrityError):
        _insert_evidence(engine, **overrides)


def test_evidence_non_account_indicators_are_not_forced_into_the_key_format(engine: Engine) -> None:
    _insert_evidence(
        engine,
        indicator_type="domain",
        indicator_key="scam.example.invalid",
        indicator_display="scam.example.invalid",
    )


@pytest.mark.parametrize("masked", ["9990000000010", "******12", "1234", "****abcd", ""])
def test_account_tables_reject_a_malformed_masked_number(engine: Engine, masked: str) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO orgs (org_id, name, source_url, verified_at, is_synthetic)"
                " VALUES ('o', 'O', 'https://example.invalid', '2026-11-27', true)"
            )
        )
        connection.execute(text("INSERT INTO groups (guild_hash, is_synthetic) VALUES ('g', true)"))
    for table, owner in (("org_official_accounts", "o"), ("group_fund_accounts", "g")):
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(
                text(f"INSERT INTO {table} VALUES (:owner, :k, :m)"),
                {"owner": owner, "k": RK, "m": masked},
            )


def test_group_fund_accounts_need_an_rk_key(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO groups (guild_hash, is_synthetic) VALUES ('g', true)"))
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text("INSERT INTO group_fund_accounts VALUES ('g', '9990000000010', '******0010')")
        )


def test_audit_log_recipient_key_must_be_a_key_or_null(engine: Engine) -> None:
    insert = text(
        "INSERT INTO audit_log (request_id, recipient_key, verdict, policy_version, latency_ms)"
        " VALUES ('r', :k, 'grey', 'st-policy-0.2', 1)"
    )
    with engine.begin() as connection:
        connection.execute(insert, {"k": None})
        connection.execute(insert, {"k": RK})
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(insert, {"k": "9990000000010"})


def test_every_check_constraint_in_the_models_exists_in_the_database(engine: Engine) -> None:
    # compare_metadata does not compare CHECK constraints, so a migration that lost one would
    # otherwise pass (T-14 review).
    expected = {
        constraint.name
        for table in Base.metadata.tables.values()
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }
    with engine.connect() as connection:
        actual = set(
            connection.execute(
                text("SELECT conname FROM pg_constraint WHERE contype = 'c' AND conrelid <> 0")
            ).scalars()
        )

    assert expected  # the models do declare CHECK constraints
    assert expected == actual


# --- 0003: provenance columns (T-43) -----------------------------------------------------------

PROVENANCE_COLUMNS = {
    "dataset_id",
    "dataset_record_id",
    "dataset_source_url",
    "authority",
    "published_on",
}


def _evidence_columns(engine: Engine) -> set[str]:
    return {column["name"] for column in inspect(engine).get_columns("evidence")}


def test_provenance_columns_are_added_and_old_rows_keep_their_data(
    db_url: str, alembic_config: Config
) -> None:
    command.upgrade(alembic_config, "0002")
    engine = create_engine(db_url)
    assert not PROVENANCE_COLUMNS & _evidence_columns(engine)
    _insert_evidence(engine, source="mod_confirmed", status="verified")

    command.upgrade(alembic_config, "head")

    with engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT source, status, dataset_id, dataset_record_id, authority, published_on "
                "FROM evidence"
            )
        ).one()
    assert _evidence_columns(engine) >= PROVENANCE_COLUMNS
    assert (row.source, row.status) == ("mod_confirmed", "verified")
    assert (row.dataset_id, row.dataset_record_id, row.authority, row.published_on) == (
        None,
        None,
        None,
        None,
    )
    engine.dispose()


def test_provenance_downgrade_drops_the_columns_and_keeps_the_rows(
    engine: Engine, alembic_config: Config
) -> None:
    _insert_evidence(engine, source="mod_confirmed", status="verified")

    command.downgrade(alembic_config, "0002")

    assert not PROVENANCE_COLUMNS & _evidence_columns(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM evidence")).scalar() == 1


def test_dataset_id_and_record_id_go_together(engine: Engine) -> None:
    link = "https://example.invalid/n"
    _insert_evidence(engine, dataset_id="ds-1", dataset_record_id="R-1", dataset_source_url=link)
    _insert_evidence(engine, indicator_key="rk_" + "1" * 32)  # all null is fine
    with pytest.raises(IntegrityError):
        _insert_evidence(engine, indicator_key="rk_" + "2" * 32, dataset_id="ds-1")
    with pytest.raises(IntegrityError):
        _insert_evidence(engine, indicator_key="rk_" + "3" * 32, dataset_record_id="R-1")
    with pytest.raises(IntegrityError):  # the link is part of the group too
        _insert_evidence(
            engine, indicator_key="rk_" + "4" * 32, dataset_id="ds-1", dataset_record_id="R-2"
        )
    with pytest.raises(IntegrityError):
        _insert_evidence(engine, indicator_key="rk_" + "5" * 32, dataset_source_url=link)
