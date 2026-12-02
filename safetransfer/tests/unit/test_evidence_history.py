"""Historical verified evidence (T-41, SPEC s4b.2 and the s4b.5 boundary table, D-110).

The repository counts `historical_verified`: verified rows whose verified period ended in
`(now - 730 days, now]`. The boundary table runs for `mod_confirmed` and `public_warning` on the
throwaway Postgres (skipped without FW_TEST_DATABASE_URL). Fixed clock, no real data.
"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from fraudweave.evidence.lifecycle import HISTORY_WINDOW
from fraudweave.evidence.repository import lookup_account_evidence
from fraudweave.storage.models import Evidence

NOW = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
KEY = "rk_" + "a" * 32
OTHER_KEY = "rk_" + "b" * 32
SECOND = timedelta(seconds=1)


def _row(
    *,
    source: str = "mod_confirmed",
    status: str = "verified",
    expires_at: datetime,
    key: str = KEY,
    scam_type: str = "impersonation_role",
    synthetic: bool = False,
    history_until: datetime | None = None,
) -> Evidence:
    return Evidence(
        indicator_type="account",
        indicator_key=key,
        indicator_display="*********0001",
        scam_type=scam_type,
        source=source,
        status=status,
        source_url="https://example.invalid/w" if source == "public_warning" else None,
        distinct_reporters=1,
        first_seen=NOW - timedelta(days=900),
        last_seen=NOW - timedelta(days=900),
        expires_at=expires_at,
        is_synthetic=synthetic,
        verified_history_until=history_until,
    )


def _count(engine: Engine, *rows: Evidence, mode: str = "live", key: str = KEY):
    with Session(engine) as session, session.begin():
        session.add_all(rows)
    with Session(engine) as session:
        return lookup_account_evidence(session, key, mode=mode, now=NOW)  # type: ignore[arg-type]


BOUNDARY = [
    ("expires_at - 1 s: still active", SECOND, (1, 0)),
    ("exactly expires_at: history", timedelta(0), (0, 1)),
    ("expires_at + 730 d - 1 s: history", -(HISTORY_WINDOW - SECOND), (0, 1)),
    ("exactly expires_at + 730 d: outside the window", -HISTORY_WINDOW, (0, 0)),
]


@pytest.mark.parametrize("source", ["mod_confirmed", "public_warning"])
@pytest.mark.parametrize(("label", "expires_after_now", "expected"), BOUNDARY)
def test_the_history_window_boundaries(
    clean_db: Engine, source: str, label: str, expires_after_now: timedelta, expected: tuple
) -> None:
    seen = _count(clean_db, _row(source=source, expires_at=NOW + expires_after_now))

    assert (seen.verified, seen.historical_verified) == expected, label


@pytest.mark.parametrize("source", ["mod_confirmed", "public_warning"])
@pytest.mark.parametrize("offset", [SECOND, timedelta(0), -timedelta(days=100), -HISTORY_WINDOW])
def test_a_retracted_row_is_ignored_at_any_moment(
    clean_db: Engine, source: str, offset: timedelta
) -> None:
    seen = _count(clean_db, _row(source=source, status="retracted", expires_at=NOW + offset))

    assert (seen.verified, seen.unverified, seen.historical_verified) == (0, 0, 0)


@pytest.mark.parametrize("source", ["user_report", "mod_confirmed"])
def test_an_expired_unverified_row_has_no_history(clean_db: Engine, source: str) -> None:
    seen = _count(clean_db, _row(source=source, status="unverified", expires_at=NOW))

    assert (seen.unverified, seen.historical_verified) == (0, 0)


def test_curated_feed_history_counts_like_any_verified_source(clean_db: Engine) -> None:
    seen = _count(clean_db, _row(source="curated_feed", expires_at=NOW - timedelta(days=20)))

    assert seen.historical_verified == 1


def test_simulation_is_never_history(clean_db: Engine) -> None:
    row = _row(
        source="simulation", status="simulation", expires_at=NOW - timedelta(days=5), synthetic=True
    )

    seen = _count(clean_db, row, mode="demo")

    assert seen.historical_verified == 0


@pytest.mark.parametrize(
    ("mode", "expected"), [("live", 0), ("demo", 1)], ids=["live ignores synthetic", "demo counts"]
)
def test_history_follows_the_scope_of_active_evidence(
    clean_db: Engine, mode: str, expected: int
) -> None:
    seen = _count(clean_db, _row(expires_at=NOW - timedelta(days=20), synthetic=True), mode=mode)

    assert seen.historical_verified == expected


def test_history_is_per_recipient(clean_db: Engine) -> None:
    seen = _count(clean_db, _row(expires_at=NOW - timedelta(days=20), key=OTHER_KEY))

    assert seen.historical_verified == 0


def test_two_scam_types_are_two_rows(clean_db: Engine) -> None:
    seen = _count(
        clean_db,
        _row(expires_at=NOW - timedelta(days=20), scam_type="impersonation_role"),
        _row(expires_at=NOW - timedelta(days=30), scam_type="fake_fundraising"),
    )

    assert seen.historical_verified == 2


def test_history_never_appears_in_the_active_results(clean_db: Engine) -> None:
    seen = _count(clean_db, _row(expires_at=NOW - timedelta(days=20)))

    assert seen.historical_verified == 1
    assert (seen.verified, seen.unverified, seen.records) == (0, 0, ())
    assert seen.summary().scam_types == [] and seen.demo_data_used is False


def test_a_restarted_row_is_history_through_verified_history_until(clean_db: Engine) -> None:
    seen = _count(
        clean_db,
        _row(
            source="user_report",
            status="unverified",
            expires_at=NOW + timedelta(days=10),
            history_until=NOW - timedelta(days=20),
        ),
    )

    assert (seen.unverified, seen.historical_verified) == (1, 1)


@pytest.mark.parametrize(
    ("until", "expected"),
    [(NOW, 1), (NOW + SECOND, 0), (NOW - HISTORY_WINDOW + SECOND, 1), (NOW - HISTORY_WINDOW, 0)],
)
def test_verified_history_until_uses_the_same_window(
    clean_db: Engine, until: datetime, expected: int
) -> None:
    seen = _count(
        clean_db,
        _row(
            source="user_report",
            status="unverified",
            expires_at=NOW + timedelta(days=10),
            history_until=until,
        ),
    )

    assert seen.historical_verified == expected


def test_an_active_verified_row_with_a_stale_history_marker_is_not_history(
    clean_db: Engine,
) -> None:
    seen = _count(
        clean_db,
        _row(expires_at=NOW + timedelta(days=30), history_until=NOW - timedelta(days=20)),
    )

    assert (seen.verified, seen.historical_verified) == (1, 0)


def test_a_row_matching_both_clauses_counts_once(clean_db: Engine) -> None:
    seen = _count(
        clean_db,
        _row(expires_at=NOW - timedelta(days=20), history_until=NOW - timedelta(days=20)),
    )

    assert seen.historical_verified == 1
