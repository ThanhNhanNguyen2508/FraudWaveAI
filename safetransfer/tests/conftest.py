"""Shared test fixtures. Keys here are fake and must never be reused outside tests."""

import io
import os
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import qrcode
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from PIL import Image
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

from fraudweave import config as fw_config
from fraudweave.common.hashing import HMAC_KEY_ENV
from fraudweave.storage.db import URL_ENV, to_sqlalchemy_url
from fraudweave.storage.models import Base

ROOT = Path(__file__).resolve().parents[1]


def config_env_names() -> frozenset[str]:
    """Every environment variable `Settings.from_env` and its helpers read.

    Names come from the config modules, so a new `*_ENV` setting is covered without editing this;
    `test_config_env_names_cover_every_variable_from_env_reads` catches one that is not.
    """
    names = {HMAC_KEY_ENV, URL_ENV, *fw_config.WEB_LIMIT_ENVS.values()}
    names |= {v for k, v in vars(fw_config).items() if k.endswith("_ENV") and isinstance(v, str)}
    return frozenset(names)


def clear_config_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in config_env_names():
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def no_config_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No configuration from the developer's terminal can leak into the test."""
    clear_config_env(monkeypatch)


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


def _current_revision(engine: Engine) -> str | None:
    try:
        with engine.connect() as connection:
            return connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception:  # noqa: BLE001  (no table yet means the schema is not installed)
        return None


@pytest.fixture
def clean_db(test_database_url: str, alembic_config: Config) -> Iterator[Engine]:
    """An engine on a database at the latest schema with every table emptied."""
    engine = create_engine(test_database_url)
    if _current_revision(engine) != ScriptDirectory.from_config(alembic_config).get_current_head():
        command.upgrade(alembic_config, "head")  # skipped when already at head: it costs ~1 s
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with engine.begin() as connection:
        connection.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))
    yield engine
    engine.dispose()


# --- seeded database and the transfer-risk service (T-19) ------------------------------------

API_KEY = "test-only-api-key-0123456789"
NAME_INQUIRY_FILE = ROOT / "data" / "mock" / "name_inquiry.json"
SEED_DIR = ROOT / "data" / "seed"


@pytest.fixture
def seeded_db(clean_db: Engine, hmac_key: bytes) -> Engine:
    """The clean database loaded with the synthetic golden seed (real clock for expiry)."""
    from sqlalchemy.orm import Session

    from fraudweave.storage.seed import apply_seed, load_seed

    with Session(clean_db) as session, session.begin():
        apply_seed(session, load_seed(SEED_DIR), hmac_key)
    return clean_db


@pytest.fixture
def screening_cache():
    from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache

    return InMemoryScreeningCache()


@pytest.fixture
def make_service(seeded_db: Engine, hmac_key: bytes, screening_cache):
    """Factory for a TransferRiskService on the seeded database; `clock` can be injected."""
    from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
    from fraudweave.safetransfer.service import TransferRiskService
    from fraudweave.storage.db import make_session_factory

    def build(**kwargs):
        return TransferRiskService(
            make_session_factory(seeded_db),
            hmac_key,
            NameInquiryMock.from_file(NAME_INQUIRY_FILE, hmac_key),
            kwargs.pop("screening", screening_cache),
            **kwargs,
        )

    return build


@pytest.fixture
def service(make_service):
    return make_service()


@pytest.fixture
def client(service, test_database_url: str, hmac_key: bytes):
    """A TestClient on the real service and Postgres, authenticated with API_KEY."""
    from fastapi.testclient import TestClient

    from fraudweave.api.main import create_app
    from fraudweave.config import Settings

    settings = Settings(
        database_url=test_database_url, hmac_key=hmac_key, api_keys={"test": API_KEY}
    )
    return TestClient(
        create_app(settings=settings, service=service), headers={"X-API-Key": API_KEY}
    )


def _qr_picture(text: str, box_size: int, *, optimize: int = 0) -> Image.Image:
    # optimize=0 keeps the text in one plain byte-mode segment, as most generators do; the default
    # (20) mixes numeric and byte segments, which OpenCV cannot read when the text is not ASCII.
    code = qrcode.QRCode(box_size=box_size, border=4)
    code.add_data(text, optimize=optimize)
    code.make(fit=True)
    return code.make_image().convert("RGB")


@pytest.fixture
def qr_image() -> Callable[..., bytes]:
    """Factory for QR code images (synthetic payloads only): `qr_image(text, fmt="JPEG")`."""

    def make(text: str, *, fmt: str = "PNG", box_size: int = 8, optimize: int = 0) -> bytes:
        image = _qr_picture(text, box_size, optimize=optimize)
        buffer = io.BytesIO()
        image.save(buffer, fmt)
        return buffer.getvalue()

    return make


@pytest.fixture
def two_codes_image() -> Callable[..., bytes]:
    """Factory for one PNG that shows two QR codes side by side."""

    def make(left: str, right: str, *, optimize: int = 0) -> bytes:
        canvas = Image.new("RGB", (900, 400), "white")
        canvas.paste(_qr_picture(left, 8, optimize=optimize), (0, 0))
        canvas.paste(_qr_picture(right, 8, optimize=optimize), (450, 0))
        buffer = io.BytesIO()
        canvas.save(buffer, "PNG")
        return buffer.getvalue()

    return make


@pytest.fixture(scope="session")
def adversarial_png() -> bytes:
    """A 1200 px PNG tiled with hundreds of tiny QR codes: about 23 KB that keep OpenCV busy for
    ~15 s (measured with OpenCV 5.1.0.95), far past the time budget. Used to prove that a decode
    over its budget is killed."""
    code = qrcode.QRCode(box_size=3, border=4)
    code.add_data("0002010102119999", optimize=0)
    code.make(fit=True)
    tile = code.make_image().convert("RGB")
    side, step = 1200, tile.size[0]
    canvas = Image.new("RGB", (side, side), "white")
    for x in range(0, side - step + 1, step):
        for y in range(0, side - step + 1, step):
            canvas.paste(tile, (x, y))
    buffer = io.BytesIO()
    canvas.save(buffer, "PNG")
    return buffer.getvalue()
