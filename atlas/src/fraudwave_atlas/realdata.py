"""Real public police warnings (the T-43 dataset) projected as `public_warning` events.

Loaded only when `FW_HMAC_KEY` is set, so the graph names accounts exactly as SafeTransfer does.
The raw number lives in a local variable while it is hashed and masked; nothing raw is kept,
logged or sent to the page.
"""

import json
import logging
import os
from collections import defaultdict
from datetime import UTC, datetime, time, timedelta, timezone
from pathlib import Path

from fraudwave_atlas import keys
from fraudwave_atlas.contracts import AtlasEvent, Indicator

log = logging.getLogger("atlas.realdata")
VN = timezone(timedelta(hours=7))
WARNINGS_ENV = "ATLAS_WARNINGS_FILE"
DEFAULT_WARNINGS = (
    Path(__file__).resolve().parents[3] / "data/Data_staging/FraudWeave_Public_Warnings_Scam/warning_records.json"
)
SCAM_TYPES = {"charity_impersonation": "fake_fundraising", "investment_fraud": "investment"}


def load_public_warnings(key: bytes | None, path: Path | None = None) -> list[AtlasEvent]:
    if key is None:
        return []
    path = path or Path(os.environ.get(WARNINGS_ENV) or DEFAULT_WARNINGS)
    if not path.exists():
        return []
    groups: dict[str, list[dict]] = defaultdict(list)
    for record in json.loads(path.read_text(encoding="utf-8")):
        # the same gate as the Evidence Store import: staging-only rows are not evidence
        if record.get("import_target") == "evidence" and record.get("account_valid"):
            groups[record["group"]].append(record)
    events, skipped = [], 0
    for index, (_, rows) in enumerate(sorted(groups.items()), start=1):
        try:
            events.append(_notice(f"t43_{index:04d}", rows, key))
        except Exception:  # noqa: BLE001  (never echo a record: it holds a raw account number)
            skipped += 1
    if skipped:
        log.warning("skipped %d public notice(s) that did not fit the contract", skipped)
    return events


def _notice(event_id: str, rows: list[dict], key: bytes) -> AtlasEvent:
    first = rows[0]
    day = datetime.fromisoformat(first["published_on"]).date()
    category = first.get("scam_category_candidate") or "other"
    return AtlasEvent(
        event_id=event_id,
        ts=datetime.combine(day, time(8, 0), VN).astimezone(UTC),
        kind="public_warning",
        source="authority",
        indicators=[
            Indicator(
                type="account",
                key=keys.recipient_key(r["bank_bin"], r["account_number"], key),
                display=keys.mask_account(r["account_number"]),
                bank=r["bank_label"],
            )
            for r in rows
        ],
        scam_type=SCAM_TYPES.get(category, category)[:40],
        authority=first["authority"],
        source_url=(first.get("source_urls") or [None])[0],
        is_synthetic=False,
    )
