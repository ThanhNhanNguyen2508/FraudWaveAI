"""Shared test fixtures. Keys here are fake and must never be reused outside tests."""

import hashlib
import io
import json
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


LOOKUP_LIVE_TEST_PATH = Path("tests") / "integration" / "test_casso_live.py"


def lookup_env_names() -> frozenset[str]:
    """Every variable that can switch on a real account-lookup provider (T-40)."""
    return frozenset(
        v
        for k, v in vars(fw_config).items()
        if isinstance(v, str) and k.endswith("_ENV") and v.startswith(("FW_LOOKUP_", "FW_CASSO_"))
    )


@pytest.fixture(autouse=True)
def _no_real_lookup_env(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """A developer's `.env` that enables Casso can never reach a test (D-116).

    Only the opt-in live test file keeps the variables; everything else starts without them.
    """
    if request.node.path == ROOT / LOOKUP_LIVE_TEST_PATH:
        return
    scrub_lookup_env(monkeypatch)


LOOKUP_ENV_PREFIXES = ("FW_LOOKUP_", "FW_CASSO_")


def scrub_lookup_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # The config names, plus any other variable with a lookup prefix that is set (for example the
    # live test's own FW_CASSO_LIVE_TEST* switches, which are not config settings).
    present = {name for name in os.environ if name.startswith(LOOKUP_ENV_PREFIXES)}
    for name in lookup_env_names() | present:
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


def _raw_vietqr(bank_bin: str, account_no: str) -> str:
    # Built by hand (not encode_vietqr) so unsupported BINs and invalid accounts can be encoded.
    from fraudweave.common.vietqr.crc import append_crc
    from fraudweave.common.vietqr.tlv import encode_tlv

    beneficiary = encode_tlv([("00", bank_bin), ("01", account_no)])
    template = encode_tlv([("00", "A000000727"), ("01", beneficiary), ("02", "QRIBFTTA")])
    body = encode_tlv([("00", "01"), ("01", "11"), ("38", template), ("53", "704"), ("58", "VN")])
    return append_crc(body)


# Synthetic stand-in for the T-34 handoff (D-073): same file layout, synthetic accounts only.
# (record_id, org_id, curation_class, bank label, BIN, account, source_id)
SYNTHETIC_HANDOFF_RECORDS = (
    ("S-01", "org_a", "standard_scoped_candidate", "VCB", "970436", "9990003000001", "SRC-A"),
    ("S-02", "org_a", "restricted_campaign", "BIDV", "970418", "9990003000002", "SRC-A"),
    ("S-03", "org_b", "standard_scoped_candidate", "ACB", "970416", "0999000300003", "SRC-B"),
    # S-04: KEB Hana HCM is in the VietQR snapshot but decode_supported=false (D-104(C)).
    (
        "S-04",
        "org_c",
        "standard_scoped_candidate",
        "KEBHANAHCM",
        "970466",
        "9990003000004",
        "SRC-C",
    ),
    ("S-05", "org_c", "restricted_campaign", "MB", "970422", "9990", "SRC-C"),
    ("S-06", "org_d", "excluded_known_campaign_end", "VCB", "970436", "9990003000006", "SRC-C"),
)
SYNTHETIC_HANDOFF_SOURCES = {
    "SRC-A": ("https://org-a.example.invalid/donate", "official_web"),
    "SRC-B": ("https://mirror.example.invalid/doc.pdf", "official_document_mirror"),
    "SRC-C": ("https://org-c.example.invalid/pay", "official_organization_website"),
}


def _handoff_content(qr_png: Callable[[str], bytes], prefix: str = "999000") -> dict[str, object]:
    records, pngs = [], {}
    for (
        record_id,
        org_id,
        curation,
        bank,
        bank_bin,
        account,
        source_id,
    ) in SYNTHETIC_HANDOFF_RECORDS:
        account = account.replace("999000", prefix, 1)
        payload = _raw_vietqr(bank_bin, account)
        pngs[f"qr_fixtures/{record_id}.png"] = qr_png(payload)
        excluded = curation.startswith("excluded")
        records.append(
            {
                "record_id": record_id,
                "org_id": org_id,
                "source_id": source_id,
                "organization": org_id,
                "category": "charity",
                "account_holder_published": org_id,
                "bank": bank,
                "bank_bin": bank_bin,
                "account_number": account,
                "currency": "VND",
                "source_url": SYNTHETIC_HANDOFF_SOURCES[source_id][0],
                "source_date": None,
                "source_type": SYNTHETIC_HANDOFF_SOURCES[source_id][1],
                "source_checked_at": "2026-11-30",
                "verified_at": None,
                "valid_until": None,
                "purpose": "test",
                "notes": "synthetic",
                "review_status": "pending_human_review",
                "allow_green": False,
                "bank_name_inquiry_verified": False,
                "qr_origin": "generated",
                "org_key_candidate": org_id,
                "qr_payload": payload,
                "qr_file": f"qr_fixtures/{record_id}.png",
                "qr_roundtrip_ok": True,
                "curation_class": curation,
                "curation_reason": "test",
                "approval_status": "excluded" if excluded else "pending",
                "import_target": "historical_fixture_only" if excluded else "staging_only",
            }
        )
    orgs = []
    for org_id, name, aliases, parent in (
        ("org_a", "Synthetic Org A", ["Org A"], None),
        ("org_b", "Synthetic Org B", ["Org B"], None),
        ("org_c", "Synthetic Org C", ["Org C"], "org_a"),
        ("org_d", "Synthetic Org D", [], None),
    ):
        mine = [r for r in records if r["org_id"] == org_id]
        orgs.append(
            {
                "org_id": org_id,
                "canonical_name": name,
                "category": "charity",
                "aliases": aliases,
                "alias_status": "proposed",
                "parent_org_id": parent,
                "parent_relation_status": "proposed" if parent else None,
                "official_domains": [],
                "domain_candidates": [],
                "domain_trust_enabled": False,
                "source_ids": sorted({r["source_id"] for r in mine}),
                "recipient_record_ids": [r["record_id"] for r in mine],
                "identity_status": "candidate",
                "verified_at": None,
            }
        )
    sources = [
        {
            "source_id": sid,
            "source_url": url,
            "source_type": kind,
            "source_host": url.split("/")[2],
            "source_checked_at_original": "2026-11-30",
            "source_date_original": None,
            "review_status": "carried_forward",
            "record_ids": [r["record_id"] for r in records if r["source_id"] == sid],
        }
        for sid, (url, kind) in SYNTHETIC_HANDOFF_SOURCES.items()
    ]
    return {
        "organizations.json": orgs,
        "recipient_accounts.json": records,
        "source_manifest.json": sources,
        "bank_directory.json": [
            {
                "bank": "VIETCOMBANK",
                "bank_bin": "970436",
                "in_identity_shortlist": True,
                "bin_source_url": "https://bins.example.invalid",
                "mvp_supported": None,
            }
        ],
        "bank_identity_shortlist.json": [
            {
                "bank": "VIETCOMBANK",
                "bank_bin": "970436",
                "scope": "identity_only_no_general_payee",
                "bank_own_candidate_ids": [],
                "source_url": "https://bank.example.invalid",
                "bin_source_url": "https://bins.example.invalid",
            }
        ],
        "approval_template.json": {
            "dataset_version": "synthetic-test",
            "approved_by": None,
            "approved_record_ids": [],
            "notes": "empty",
        },
        "_pngs": pngs,
    }


def write_handoff(root: Path, content: dict[str, object]) -> Path:
    """Write handoff files plus a manifest that matches them."""
    root.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {
        name: json.dumps(data, ensure_ascii=False, indent=1).encode("utf-8")
        for name, data in content.items()
        if not name.startswith("_")
    }
    files.update(content["_pngs"])  # type: ignore[arg-type]
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    records = content["recipient_accounts.json"]
    manifest = {
        "dataset_version": "synthetic-test",
        "status": "frozen_candidate_input_not_approved_registry",
        "input_archive_sha256": "0" * 64,
        "record_count": len(records),  # type: ignore[arg-type]
        "recipient_org_count": len(content["organizations.json"]),  # type: ignore[arg-type]
        "approved_count": 0,
        "files_sha256": {
            name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())
        },
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return root


@pytest.fixture
def handoff_content(qr_image) -> dict[str, object]:
    """Editable content of a synthetic handoff; write it with `write_handoff(tmp_path, content)`."""
    return _handoff_content(lambda payload: qr_image(payload))


@pytest.fixture
def importable_handoff_content(qr_image) -> dict[str, object]:
    """Same handoff, accounts moved to 999100: the importer refuses the reserved seed range
    999000 (D-066 guard), so its tests use another obviously synthetic range."""
    return _handoff_content(lambda payload: qr_image(payload), prefix="999100")


@pytest.fixture
def synthetic_handoff(tmp_path: Path, handoff_content) -> Path:
    return write_handoff(tmp_path / "handoff", handoff_content)


@pytest.fixture
def handoff_writer() -> Callable[[Path, dict[str, object]], Path]:
    return write_handoff


# --- public-warning staging (T-43) -----------------------------------------------------------

WARNING_VERSION = "warnings-synthetic-test"
WARNING_APPROVED_AT = "2026-12-01"


def warning_record(record_id: str, account: str, **overrides: object) -> dict[str, object]:
    """One synthetic record in the warning staging format (accounts in the 999100 range)."""
    record: dict[str, object] = {
        "record_id": record_id,
        "group": "F01",
        "bank_label": "Vietcombank",
        "bank_bin": "970436",
        "account_number": account,
        "published_on": "2026-11-01",
        "authority": "Synthetic Authority",
        "publisher": None,
        "official_notice": None,
        "scam_category_candidate": "investment_fraud",
        "source_urls": [f"https://example.invalid/notice/{record_id}"],
        "import_target": "evidence",
        "approval_status": "pending",
        "bank_resolved": True,
        "bank_resolution": "exact",
        "account_valid": True,
    }
    record.update(overrides)
    return record


def write_warning_staging(
    root: Path, records: list[dict[str, object]], *, version: str = WARNING_VERSION
) -> Path:
    """Write warning_records.json, the files that are only hashed, and a matching manifest."""
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "warning_records.json": json.dumps(records, indent=1).encode("utf-8"),
        "source_manifest.json": b"{}",
        "validation_report.json": b"{}",
        "original_section6.md": b"synthetic\n",
        "README.md": b"synthetic\n",
    }
    for name, data in files.items():
        (root / name).write_bytes(data)
    manifest = {
        "dataset_version": version,
        "status": "candidate_not_approved",
        "extracted_on": "2026-12-01",
        "source": {"note": "synthetic"},
        "record_count": len(records),
        "unique_pairs": len(records),
        "files_sha256": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(files.items())},
    }
    (root / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return root


def warning_approval(*record_ids: str, version: str = WARNING_VERSION) -> dict[str, object]:
    return {
        "dataset_version": version,
        "approved_by": "TV3",
        "approved_at": WARNING_APPROVED_AT,
        "records": [{"record_id": i} for i in record_ids],
    }
