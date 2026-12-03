"""T-35a: bootstrap a database from an encrypted bundle (synthetic datasets, 999100, Postgres)."""

import json
import runpy
import zipfile
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import Engine, create_engine, func, select, text
from sqlalchemy.orm import Session

from conftest import warning_approval, warning_record, write_warning_staging
from fraudweave.dataset import bootstrap, bundle
from fraudweave.storage.models import Evidence, Org, OrgOfficialAccount

ROOT = Path(__file__).resolve().parents[2]
PASSPHRASE = "synthetic-test-passphrase-0001"
OTHER_KEY = b"another-unit-test-only-hmac-key-0123456789"
build = runpy.run_path(str(ROOT / "scripts" / "build_deploy_bundle.py"))["main"]


@pytest.fixture
def archive(tmp_path, importable_handoff_content, handoff_writer, monkeypatch) -> Path:
    handoff = handoff_writer(tmp_path / "t34", importable_handoff_content)
    t34_approval = tmp_path / "t34.json"
    t34_approval.write_text(
        json.dumps(
            {
                "dataset_version": "synthetic-test",
                "approved_by": "TV3",
                "approved_at": "2026-11-30",
                "records": [
                    {"record_id": "S-01"},
                    {"record_id": "S-02"},
                    {"record_id": "S-03", "source_exception_accepted": True},
                ],
            }
        ),
        encoding="utf-8",
    )
    staging = write_warning_staging(
        tmp_path / "t43",
        [
            warning_record("T43-F01-001", "9991007000001"),
            warning_record("T43-F01-002", "9991007000002", published_on="2025-10-01"),
            warning_record("T43-F09-001", "9991007000009", group="F09"),
        ],
    )
    t43_approval = tmp_path / "t43.json"
    t43_approval.write_text(
        json.dumps(warning_approval("T43-F01-001", "T43-F01-002")), encoding="utf-8"
    )
    monkeypatch.setenv("FW_DATA_BUNDLE_KEY", PASSPHRASE)
    out = tmp_path / "bundle.zip"
    code = build(
        [
            "--t34-staging",
            str(handoff),
            "--t34-approval",
            str(t34_approval),
            "--t43-staging",
            str(staging),
            "--t43-approval",
            str(t43_approval),
            "--out",
            str(out),
            "--allow-any-counts",
        ]
    )
    assert code == 0
    return out


@pytest.fixture
def empty_db(test_database_url: str):
    """The `_test` database with no table at all; restored to an empty schema afterwards."""
    engine = create_engine(test_database_url)

    def wipe() -> None:
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))

    wipe()
    yield engine
    wipe()
    engine.dispose()


def _run(archive, url, engine, key, tmp_path, *, apply, passphrase=PASSPHRASE) -> list[str]:
    lines: list[str] = []
    bootstrap.run(
        archive=archive,
        passphrase=passphrase,
        database_url=url,
        hmac_key=key,
        repo_root=ROOT,
        workdir=tmp_path / "work",
        engine=engine,
        apply=apply,
        report=lines.append,
    )
    return lines


def _tables(engine: Engine) -> int:
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
        ).scalar_one()


def _count(engine: Engine, model, *where) -> int:
    with Session(engine) as session:
        return session.scalar(select(func.count()).select_from(model).where(*where))


def test_the_dry_run_reads_only(archive, test_database_url, empty_db, hmac_key, tmp_path) -> None:
    before = sorted(tmp_path.rglob("*"))

    lines = _run(archive, test_database_url, empty_db, hmac_key, tmp_path, apply=False)

    assert _tables(empty_db) == 0
    assert sorted(tmp_path.rglob("*")) == before
    assert any("DRY RUN" in line for line in lines)


def test_apply_builds_verifies_and_can_run_again(
    archive, test_database_url, empty_db, hmac_key, tmp_path
) -> None:
    lines = _run(archive, test_database_url, empty_db, hmac_key, tmp_path, apply=True)
    again = _run(archive, test_database_url, empty_db, hmac_key, tmp_path, apply=True)

    assert not (tmp_path / "work").exists()  # decrypted files are removed
    assert _count(empty_db, Org, Org.is_synthetic.is_(True)) == 3
    assert _count(empty_db, Evidence, Evidence.is_synthetic.is_(True)) == 5
    assert _count(empty_db, Evidence, Evidence.is_synthetic.is_(False)) == 2
    assert _count(empty_db, Evidence, Evidence.dataset_record_id.like("T43-F09%")) == 0
    for output in (lines, again):
        joined = "\n".join(output)
        assert "warnings active=1 historical=1" in joined
        assert "parity=" in joined and "new=0 unchanged=2 conflict=0" in joined
        assert "999100" not in joined and str(tmp_path) not in joined


def test_a_new_hmac_key_gives_new_keys_and_refuses_the_old_database(
    archive, test_database_url, empty_db, hmac_key, tmp_path
) -> None:
    _run(archive, test_database_url, empty_db, hmac_key, tmp_path, apply=True)
    with Session(empty_db) as session:
        first = set(session.scalars(select(OrgOfficialAccount.recipient_key)))

    with pytest.raises(bootstrap.BootstrapError, match="did not create"):
        _run(archive, test_database_url, empty_db, OTHER_KEY, tmp_path, apply=True)

    with empty_db.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    _run(archive, test_database_url, empty_db, OTHER_KEY, tmp_path, apply=True)
    with Session(empty_db) as session:
        second = set(session.scalars(select(OrgOfficialAccount.recipient_key)))
    assert first and second and not first & second


@pytest.mark.parametrize("damage", ["passphrase", "payload"])
def test_a_bad_bundle_changes_nothing(
    archive, test_database_url, empty_db, hmac_key, tmp_path, damage
) -> None:
    passphrase = PASSPHRASE
    if damage == "passphrase":
        passphrase = "synthetic-test-passphrase-9999"
    else:
        with zipfile.ZipFile(archive) as source:
            entries = {name: source.read(name) for name in source.namelist()}
        blob = bytearray(entries[bundle.PAYLOAD_NAME])
        blob[-5] ^= 1
        entries[bundle.PAYLOAD_NAME] = bytes(blob)
        with zipfile.ZipFile(archive, "w") as target:
            for name, data in entries.items():
                target.writestr(name, data)

    with pytest.raises(bundle.BundleError):
        _run(
            archive,
            test_database_url,
            empty_db,
            hmac_key,
            tmp_path,
            apply=True,
            passphrase=passphrase,
        )

    assert _tables(empty_db) == 0 and not (tmp_path / "work").exists()


def test_a_database_with_foreign_tables_is_refused(
    archive, test_database_url, empty_db, hmac_key, tmp_path
) -> None:
    with empty_db.begin() as connection:
        connection.execute(text("CREATE TABLE someone_elses (id int)"))

    with pytest.raises(bootstrap.BootstrapError, match="not from this project"):
        _run(archive, test_database_url, empty_db, hmac_key, tmp_path, apply=True)

    assert _tables(empty_db) == 1


def test_the_public_part_of_the_archive_names_no_account(archive) -> None:
    with zipfile.ZipFile(archive) as source:
        public = source.read(bundle.MANIFEST_NAME) + source.read(bundle.README_NAME)

    assert b"999100" not in public and PASSPHRASE.encode() not in archive.read_bytes()


def test_the_alembic_config_points_at_this_project() -> None:
    config: Config = bootstrap.alembic_config(ROOT, "postgresql://u:p%40@localhost/db_test")

    assert bootstrap.head_revision(config) == "0003"
