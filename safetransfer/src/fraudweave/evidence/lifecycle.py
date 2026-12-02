"""Evidence lifetime rules shared by the seed loader and ingestion (contract v0.1 s7)."""

from datetime import UTC, datetime, timedelta

VERIFIED_TTL = timedelta(days=180)
UNVERIFIED_TTL = timedelta(days=30)
# D-110: how long after a verified record expires it still counts as history (policy rule 3b).
HISTORY_WINDOW = timedelta(days=730)
# "never expires", but the column is NOT NULL
SIMULATION_EXPIRES_AT = datetime(2999, 12, 31, tzinfo=UTC)


def expires_at(status: str, now: datetime) -> datetime:
    if status == "simulation":
        return SIMULATION_EXPIRES_AT
    return now + (VERIFIED_TTL if status == "verified" else UNVERIFIED_TTL)
