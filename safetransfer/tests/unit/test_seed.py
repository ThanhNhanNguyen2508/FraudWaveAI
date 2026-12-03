"""Synthetic seed data and the idempotent loader (T-15)."""

import json
import shutil
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from fraudweave.common.banks import resolve_bank
from fraudweave.common.hashing import recipient_key
from fraudweave.common.text import normalize_text
from fraudweave.evidence.lifecycle import SIMULATION_EXPIRES_AT
from fraudweave.storage.models import Evidence, Group, Org, OrgOfficialAccount
from fraudweave.storage.seed import (
    SEED_FILES,
    SeedBundle,
    SeedConflictError,
    apply_seed,
    load_seed,
)

ROOT = Path(__file__).resolve().parents[2]
SEED_DIR = ROOT / "data" / "seed"
TRANSFER_DIR = ROOT / "contracts" / "fixtures" / "transfer"
NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)

# Account numbers of the golden requests (contracts/fixtures/transfer): G1 A, G2 B, R1 C, ...
ACCOUNT = {
    "A": "9990000000001",
    "B": "9990000000002",
    "C": "9990000000003",
    "F": "9990000000006",
    "G": "9990000000007",
    "H": "9990000000008",
    "A_PRIME": "9990000000010",
    "J": "9990000000011",
}
TABLES = (
    "orgs",
    "org_official_accounts",
    "groups",
    "group_anchors",
    "group_fund_accounts",
    "evidence",
)


@pytest.fixture
def bundle() -> SeedBundle:
    return load_seed(SEED_DIR)


def _edited_copy(tmp_path: Path, name: str, edit) -> Path:
    target = tmp_path / "seed"
    shutil.copytree(SEED_DIR, target)
    path = target / name
    data = json.loads(path.read_text("utf-8"))
    edit(data)
    path.write_text(json.dumps(data), encoding="utf-8")
    return target


# --- the files themselves (no database) ----------------------------------------------------


def test_seed_files_load_and_validate(bundle: SeedBundle) -> None:
    assert {o.org_id for o in bundle.orgs} == {"evn_demo", "vcb_demo", "cong_an_demo"}
    assert {g.guild_hash for g in bundle.groups} == {"g_demo_lop5a"}
    assert len(bundle.evidence) == 5


def test_every_record_is_flagged_synthetic(bundle: SeedBundle) -> None:
    records = [*bundle.orgs, *bundle.groups, *bundle.evidence]

    assert all(r.synthetic is True for r in records)


@pytest.mark.parametrize(
    ("file", "edit"),
    [
        ("orgs.json", lambda d: d["orgs"][0].update(synthetic=False)),
        ("groups.json", lambda d: d["groups"][0].update(synthetic=False)),
        ("evidence.json", lambda d: d["evidence"][0].update(synthetic=False)),
        ("orgs.json", lambda d: d["orgs"][0].pop("synthetic")),
        ("orgs.json", lambda d: d["orgs"][0].update(source_url="")),
        ("orgs.json", lambda d: d["orgs"][0].update(surprise="x")),
        ("evidence.json", lambda d: d["evidence"][0].update(account_no="123456789012")),
        ("evidence.json", lambda d: d["evidence"][0].update(bank="NoSuchBank")),
        ("evidence.json", lambda d: d["evidence"][0].update(status="confirmed")),
        ("groups.json", lambda d: d["groups"][0].update(payment_policy="anything")),
        ("evidence.json", lambda d: d["evidence"][0].update(source="user_report")),
        ("evidence.json", lambda d: d["evidence"][0].update(source="simulation")),
    ],
    ids=[
        "org-not-synthetic",
        "group-not-synthetic",
        "evidence-not-synthetic",
        "org-flag-missing",
        "org-empty-source-url",
        "unknown-field",
        "real-looking-account",
        "unknown-bank",
        "bad-status",
        "bad-policy",
        "user-report-cannot-be-verified",
        "simulation-source-needs-simulation-status",
    ],
)
def test_a_bad_seed_record_is_rejected_before_any_write(tmp_path: Path, file, edit) -> None:
    seed_dir = _edited_copy(tmp_path, file, edit)

    with pytest.raises(ValidationError):
        load_seed(seed_dir)


def test_aliases_do_not_collide_after_normalisation(bundle: SeedBundle) -> None:
    labels = [normalize_text(label) for org in bundle.orgs for label in (org.name, *org.aliases)]

    assert [label for label, n in Counter(labels).items() if n > 1] == []


def test_org_never_asks_only_uses_supported_tokens(bundle: SeedBundle) -> None:
    tokens = {t for org in bundle.orgs for t in org.never_asks}

    assert tokens <= {"transfer"}  # D-038: the only token the MVP supports


def test_seed_covers_the_golden_setups(bundle: SeedBundle) -> None:
    evn = next(o for o in bundle.orgs if o.org_id == "evn_demo")
    cong_an = next(o for o in bundle.orgs if o.org_id == "cong_an_demo")
    official = {a.account_no for a in evn.official_accounts}
    # The two synthetic public warnings (D-126 Q7) are for the TestKit, not for the golden setups.
    golden = [e for e in bundle.evidence if e.source != "public_warning"]
    verified = {e.account_no for e in golden if e.status == "verified"}
    unverified = {e.account_no for e in golden if e.status == "unverified"}
    warned = {e.account_no for e in bundle.evidence if e.source == "public_warning"}
    assert warned == {"9990000000501", "9990000000502"} and not warned & set(ACCOUNT.values())
    declared = {a.account_no for g in bundle.groups for a in g.fund_accounts}
    seeded = official | verified | unverified | declared

    assert official == {ACCOUNT["A"], ACCOUNT["A_PRIME"]}  # G1, A3
    assert verified == {ACCOUNT["C"], ACCOUNT["A_PRIME"]}  # R1, A3
    assert unverified == {ACCOUNT["F"]}  # A1
    assert declared == {ACCOUNT["B"]}  # G2
    assert cong_an.never_asks == ["transfer"]  # R4
    assert not {ACCOUNT["H"], ACCOUNT["G"], ACCOUNT["J"]} & seeded  # Y1, A2, A4 stay unknown


def test_account_table_matches_the_golden_fixtures() -> None:
    # ACCOUNT above is hand-copied from the fixtures: keep it honest
    by_id = {
        data["id"]: data["request"]["recipient"]["account_no"]
        for data in (json.loads(p.read_text("utf-8")) for p in TRANSFER_DIR.glob("*.json"))
    }

    assert by_id["G1"] == ACCOUNT["A"]
    assert by_id["G2"] == ACCOUNT["B"]
    assert by_id["R1"] == ACCOUNT["C"]
    assert by_id["A1"] == ACCOUNT["F"]
    assert by_id["A2"] == ACCOUNT["G"]
    assert by_id["Y1"] == ACCOUNT["H"]
    assert by_id["A3"] == ACCOUNT["A_PRIME"]
    assert by_id["A4"] == ACCOUNT["J"]


def test_every_seed_file_is_listed() -> None:
    assert {p.name for p in SEED_DIR.glob("*.json")} == set(SEED_FILES)


# --- applying the seed to Postgres ---------------------------------------------------------


def _counts(engine: Engine) -> dict[str, int]:
    with engine.connect() as connection:
        return {
            t: connection.execute(text(f"SELECT count(*) FROM {t}")).scalar_one() for t in TABLES
        }


def _seed(engine: Engine, bundle: SeedBundle, hmac_key: bytes, now: datetime = NOW) -> None:
    with Session(engine) as session, session.begin():
        apply_seed(session, bundle, hmac_key, now=now)


def test_seed_creates_the_expected_rows(clean_db: Engine, bundle, hmac_key: bytes) -> None:
    _seed(clean_db, bundle, hmac_key)

    assert _counts(clean_db) == {
        "orgs": 3,
        "org_official_accounts": 2,
        "groups": 1,
        "group_anchors": 2,
        "group_fund_accounts": 1,
        "evidence": 5,
    }


def test_seeding_twice_does_not_duplicate_anything(clean_db: Engine, bundle, hmac_key) -> None:
    _seed(clean_db, bundle, hmac_key)
    first = _counts(clean_db)

    _seed(clean_db, bundle, hmac_key, NOW + timedelta(days=1))

    assert _counts(clean_db) == first


def test_every_seeded_row_is_flagged_synthetic(clean_db: Engine, bundle, hmac_key: bytes) -> None:
    _seed(clean_db, bundle, hmac_key)

    with Session(clean_db) as session:
        for model in (Org, Group, Evidence):
            flags = session.scalars(select(model.is_synthetic)).all()
            assert flags
            assert all(flags), model.__tablename__


def test_stored_keys_are_the_hmac_keys_of_the_seed_accounts(clean_db, bundle, hmac_key) -> None:
    _seed(clean_db, bundle, hmac_key)
    bank_bin = resolve_bank("VCB").bank_bin

    with Session(clean_db) as session:
        keys = set(session.scalars(select(OrgOfficialAccount.recipient_key)))
        masked = set(session.scalars(select(OrgOfficialAccount.account_masked)))

    assert keys == {
        recipient_key(bank_bin, ACCOUNT["A"], hmac_key),
        recipient_key(bank_bin, ACCOUNT["A_PRIME"], hmac_key),
    }
    assert masked == {"*********0001", "*********0010"}


def test_no_raw_account_number_reaches_the_database(clean_db: Engine, bundle, hmac_key) -> None:
    _seed(clean_db, bundle, hmac_key)

    with clean_db.connect() as connection:
        tables = connection.execute(
            text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        ).scalars()
        dump = "\n".join(
            row[0]
            for table in tables
            for row in connection.execute(text(f"SELECT t::text FROM {table} t"))
        )

    assert dump
    assert not any(number in dump for number in ACCOUNT.values())
    assert "999000" not in dump  # the synthetic range as a whole, not only the known numbers


def test_reseeding_replaces_the_child_rows_of_a_listed_org(clean_db, bundle, hmac_key) -> None:
    _seed(clean_db, bundle, hmac_key)
    evn = next(o for o in bundle.orgs if o.org_id == "evn_demo")
    trimmed = evn.model_copy(update={"official_accounts": evn.official_accounts[:1]})
    smaller = bundle.model_copy(
        update={"orgs": [trimmed if o.org_id == "evn_demo" else o for o in bundle.orgs]}
    )

    _seed(clean_db, smaller, hmac_key)

    assert _counts(clean_db)["org_official_accounts"] == 1


def test_reseeding_refreshes_expiry_but_keeps_first_seen(clean_db, bundle, hmac_key) -> None:
    _seed(clean_db, bundle, hmac_key)
    later = NOW + timedelta(days=10)

    _seed(clean_db, bundle, hmac_key, later)

    with Session(clean_db) as session:
        rows = session.scalars(
            select(Evidence).where(
                Evidence.status == "verified", Evidence.source != "public_warning"
            )
        ).all()
    assert rows
    assert all(r.first_seen == NOW and r.last_seen == later for r in rows)
    assert all(r.expires_at == later + timedelta(days=180) for r in rows)


def test_expiry_follows_the_status_ttl(clean_db: Engine, bundle, hmac_key: bytes) -> None:
    extra = bundle.evidence[0].model_copy(
        update={"account_no": ACCOUNT["G"], "source": "simulation", "status": "simulation"}
    )
    with_simulation = bundle.model_copy(update={"evidence": [*bundle.evidence, extra]})

    _seed(clean_db, with_simulation, hmac_key)

    with Session(clean_db) as session:
        fresh = select(Evidence).where(Evidence.source != "public_warning")
        expiry = {r.status: r.expires_at for r in session.scalars(fresh)}
    assert expiry["simulation"] == SIMULATION_EXPIRES_AT
    assert expiry["unverified"] == NOW + timedelta(days=30)
    assert expiry["verified"] == NOW + timedelta(days=180)


def test_seed_refuses_to_overwrite_a_real_evidence_row(
    clean_db: Engine, bundle, hmac_key: bytes
) -> None:
    _seed(clean_db, bundle, hmac_key)
    with Session(clean_db) as session, session.begin():
        row = session.scalars(select(Evidence).where(Evidence.status == "verified")).first()
        row.is_synthetic = False  # now a real report on a seed key
        row.source, row.distinct_reporters = "curated_feed", 7
        evidence_id = row.evidence_id

    with pytest.raises(SeedConflictError):
        _seed(clean_db, bundle, hmac_key)

    with Session(clean_db) as session:
        row = session.get(Evidence, evidence_id)
        assert (row.is_synthetic, row.source, row.distinct_reporters) == (False, "curated_feed", 7)


def test_seed_refuses_to_overwrite_a_real_org_or_group(clean_db: Engine, bundle, hmac_key) -> None:
    _seed(clean_db, bundle, hmac_key)
    with Session(clean_db) as session, session.begin():
        session.get(Org, "evn_demo").is_synthetic = False  # now "real"
    with pytest.raises(SeedConflictError):
        _seed(clean_db, bundle, hmac_key)

    with Session(clean_db) as session, session.begin():
        session.get(Org, "evn_demo").is_synthetic = True
        session.get(Group, "g_demo_lop5a").is_synthetic = False
    with pytest.raises(SeedConflictError):
        _seed(clean_db, bundle, hmac_key)

    with Session(clean_db) as session:
        assert session.get(Group, "g_demo_lop5a").is_synthetic is False  # untouched


def test_the_two_synthetic_warnings_are_one_active_and_one_historical(
    clean_db: Engine, bundle, hmac_key: bytes
) -> None:
    _seed(clean_db, bundle, hmac_key)

    with Session(clean_db) as session:
        warnings = session.scalars(
            select(Evidence).where(Evidence.source == "public_warning")
        ).all()

    assert len(warnings) == 2
    assert sorted(w.expires_at > NOW for w in warnings) == [False, True]
    assert all(w.status == "verified" and w.is_synthetic for w in warnings)
    assert all(w.source_url.startswith("https://example.invalid/") for w in warnings)
    assert all(NOW - w.first_seen < timedelta(days=730) for w in warnings)
