"""Append-only JSONL log of the events received from outside.

Only external events are written: the synthetic history is rebuilt from its seed at every start,
and simulator traffic is throw-away. Everything on disk has passed the Zero-PII contract first,
and the one transient field (`join_key`) is excluded from serialisation.
"""

import logging
from pathlib import Path

from pydantic import ValidationError

from fraudwave_atlas.contracts import AtlasEvent

log = logging.getLogger("atlas.eventlog")


class EventLog:
    def __init__(self, path: Path | None) -> None:
        self.path = path

    def append(self, ev: AtlasEvent) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(ev.model_dump_json() + "\n")

    def load(self) -> list[AtlasEvent]:
        if self.path is None or not self.path.exists():
            return []
        events, bad = [], 0
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                events.append(AtlasEvent.model_validate_json(line))
            except ValidationError:
                bad += 1  # never log the line: it failed the privacy contract
        if bad:
            log.warning("skipped %d unreadable event log line(s)", bad)
        return events
