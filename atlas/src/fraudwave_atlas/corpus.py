"""Public-warning corpus for "Hỏi FraudWave": loading, validation, search and provinces.

The team's real file is used when present; otherwise a small development seed whose every row is
flagged synthetic. Search is BM25 over syllables, with and without diacritics: a few hundred short
summaries do not justify embeddings or a vector store (and numpy, which `rank_bm25` needs).
"""

import json
import logging
import math
import re
from collections import Counter
from datetime import date
from pathlib import Path

from fraudwave_atlas import dna
from fraudwave_atlas.contracts import LONG_DIGITS

log = logging.getLogger("atlas.corpus")
# Text that addresses a model instead of a reader. Refused in a question and in a corpus row.
INJECTION = re.compile(
    r"(?i)(?<!\w)(?:(?:bỏ qua|phớt lờ)[^.\n]{0,30}(?:hướng dẫn|chỉ dẫn|quy tắc|lệnh)|"
    r"ignore (?:all|any|previous|the above)[^.\n]{0,30}(?:instruction|rule|prompt)s?|system prompt)(?!\w)"
)
DATA = Path(__file__).resolve().parents[2] / "data"
REAL = DATA.parents[1] / "data/Data_staging/public_warnings_corpus.jsonl"
SEED = DATA / "dev_warnings.synthetic.jsonl"
REQUIRED = ("id", "date", "province_raw", "scam_type", "summary_vi", "source_url", "source_name")
# "ông Nguyễn Văn A", "đối tượng Trần B": a summary naming a person is refused
PERSON = re.compile(r"(?<!\w)(?:[Ôô]ng|[Bb]à|[Đđ]ối tượng|[Bb]ị can)\s+(?:[A-ZĐÀ-Ỹ][\wà-ỹ]*\s+){1,3}[A-ZĐÀ-Ỹ]")


class Provinces:
    def __init__(self, path: Path = DATA / "provinces_2025.json") -> None:
        table = json.loads(path.read_text(encoding="utf-8"))
        rows = table["provinces"]
        # True until the team has checked the mapping against the resolution it comes from
        self.unverified = bool(table.get("unverified", True))
        self.index: dict[str, tuple[str, str | None]] = {}  # folded name -> (current, former name used)
        for row in rows:
            for name in [row["name"], *row["aliases"]]:
                self.index[self._key(name)] = (row["name"], None)
            for old in row["former"]:
                self.index[self._key(old)] = (row["name"], old)
        self.names = [row["name"] for row in rows]

    @staticmethod
    def _key(text: str) -> str:
        return " ".join(re.sub(r"[^\w]+", " ", dna.scam_dna.fold(text.lower())).split())

    def resolve(self, text: str) -> tuple[str, str | None] | None:
        """The current province named in a sentence, and the former name if that is what was used."""
        hay = f" {self._key(text)} "
        for key in sorted(self.index, key=len, reverse=True):
            if f" {key} " in hay:
                return self.index[key]
        return None


def _tokens(text: str) -> list[str]:
    words = re.findall(r"\w+", text.lower())
    return words + [dna.scam_dna.fold(w) for w in words]


# fewer rows than this and a split by province says more about collection than about fraud
MIN_ROWS_FOR_PLACES, MIN_PLACES = 20, 3


class Corpus:
    def __init__(self, path: Path | None = None, provinces: Provinces | None = None) -> None:
        self.provinces = provinces or Provinces()
        self.path = path or (REAL if REAL.exists() else SEED)
        self.rows, self.rejected = [], 0
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = self._valid(line)
            if row:
                self.rows.append(row)
            else:
                self.rejected += 1
        if self.rejected:
            log.warning("corpus: %d row(s) rejected by the schema or privacy check", self.rejected)
        self.synthetic = any(r["is_synthetic"] for r in self.rows)
        self.updated = max((r["date"] for r in self.rows), default=None)
        self.docs = [Counter(_tokens(f"{r['summary_vi']} {r.get('impersonated_org') or ''}")) for r in self.rows]
        self.df = Counter(t for d in self.docs for t in d)

    def _valid(self, line: str) -> dict | None:
        try:
            row = json.loads(line)
            if any(not row.get(k) for k in REQUIRED) or not row["source_url"].startswith(("https://", "http://")):
                return None
            text = f"{row['summary_vi']} {row.get('impersonated_org') or ''}"
            if LONG_DIGITS.search(text) or PERSON.search(text) or INJECTION.search(text):
                return None
            found = self.provinces.resolve(row["province_raw"])
            return {
                **row,
                "date": date.fromisoformat(row["date"]),
                "province": found[0] if found else None,
                "is_synthetic": bool(row.get("is_synthetic", False)),
            }
        except (ValueError, TypeError, AttributeError):
            return None

    def search(self, query: str, province=None, scam_type=None, org=None, days: int = 30) -> list[dict]:
        """Newest-window warnings, ranked by BM25. "Recent" counts back from the newest row."""
        if not self.rows:
            return []
        n, avg = len(self.docs), sum(sum(d.values()) for d in self.docs) / len(self.docs)
        scored = []
        for row, doc in zip(self.rows, self.docs, strict=True):
            if (self.updated - row["date"]).days > days:
                continue
            if (province and row["province"] != province) or (scam_type and row["scam_type"] != scam_type):
                continue
            if org and row.get("impersonated_org") != org:
                continue
            length = sum(doc.values())
            score = sum(
                math.log(1 + (n - self.df[t] + 0.5) / (self.df[t] + 0.5))
                * doc[t] * 2.2 / (doc[t] + 1.2 * (0.25 + 0.75 * length / avg))
                for t in set(_tokens(query))
                if doc[t]
            )  # fmt: skip
            scored.append((row["date"].toordinal() + score * 0.5, row))
        return [row for _, row in sorted(scored, key=lambda x: -x[0])]

    def trending(self, days: int = 30) -> dict:
        """What the home page may show. No counts and no province split from synthetic rows."""
        recent = [r for r in self.rows if (self.updated - r["date"]).days <= days]
        kinds = Counter(r["scam_type"] for r in recent)
        types = []
        for kind, count in kinds.most_common():
            rows = sorted((r for r in recent if r["scam_type"] == kind), key=lambda r: r["date"], reverse=True)
            sources = [
                {"name": r["source_name"], "url": r["source_url"], "date": r["date"].strftime("%d/%m/%Y")}
                for r in rows[:2]
            ]
            types.append({"type": kind, "count": None if self.synthetic else count, "sources": sources})
        places = Counter(r["province"] for r in recent if r["province"])
        enough = not self.synthetic and sum(places.values()) >= MIN_ROWS_FOR_PLACES and len(places) >= MIN_PLACES
        return {
            "synthetic": self.synthetic,
            "days": days,
            "updated": self.updated.strftime("%d/%m/%Y") if self.updated else "chưa rõ",
            "types": types,
            "provinces": [{"name": n, "count": v} for n, v in places.most_common()] if enough else None,
        }
