"""Files of the eval set and their validation (T-24).

Layout of `contracts/fixtures/eval/`:
- `cases.json`: inputs only (id, description, request). This is what the labelers saw.
- `design.json`: authoring intent (input noise kinds, coverage topics). Never shown to labelers.
- `seed/<batch>/`: synthetic orgs, groups and evidence; each batch is seeded at a fixed age before
  the evaluation instant, so evidence expiry is reproducible.
- `holders.json`: Name Inquiry Mock for the eval accounts.
- `labels.json`: adjudicated expected outcome per case, with each labeler's vote.
- `FREEZE.json`: the evaluation instant, policy version and the SHA-256 of every file above.
"""

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fraudweave.common.contracts import (
    ContradictionCode,
    RecommendedAction,
    TransferRiskRequest,
    Verdict,
)
from fraudweave.common.golden import GoldenErrorCode

FREEZE_FILE = "FREEZE.json"
REPO_ROOT = Path(__file__).resolve().parents[3]
EVAL_DIR = REPO_ROOT / "contracts" / "fixtures" / "eval"
# Immutable snapshots of superseded freezes (labels, FREEZE.json, baseline report).
EVAL_HISTORY_DIR = REPO_ROOT / "contracts" / "fixtures" / "eval_history"
# Product data outside the eval folder that the labels depend on. A change does not block a run
# (T-34 adds banks, D-067 keeps the v0.2 labels): the report lists it as drift instead.
EXTERNAL_FILES = ("src/fraudweave/common/data/bank_aliases.json",)
FROZEN_POLICY_VERSION = "st-policy-0.2"  # D-067: the eval set is frozen on the v0.2 table
MIN_CASES = 150
MIN_NOISE_SHARE = 0.30  # D-027
# Authoring default for the seed batches: how many days before the evaluation instant their
# records were first seen. The runner never reads this: it uses the ages frozen in FREEZE.json.
SEED_AGES_DAYS: dict[str, int] = {"current": 0, "aged_45d": 45, "aged_200d": 200}
NoiseKind = Literal[
    "whitespace",
    "separators",
    "bank_alias",
    "case",
    "no_diacritics",
    "typo_org",
    "wrong_bank",
    "bad_length",
    "qr_bad_crc",
]
LABELERS = ("L1", "L2")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EvalCase(_Model):
    id: str = Field(pattern=r"^EV-\d{3}$")
    description: str
    synthetic: Literal[True]
    request: TransferRiskRequest


class CaseFile(_Model):
    synthetic: Literal[True]
    policy_version: Literal["st-policy-0.2"]
    cases: list[EvalCase]


class DesignEntry(_Model):
    noise: list[NoiseKind]
    topics: list[str]


class DesignFile(_Model):
    note: str
    cases: dict[str, DesignEntry]


class Outcome(_Model):
    """One expected outcome: HTTP status, then a verdict (200) or an error code (422)."""

    http_status: Literal[200, 422]
    verdict: Verdict | None = None
    recommended_action: RecommendedAction | None = None
    error_code: GoldenErrorCode | None = None
    contradiction_codes: list[ContradictionCode] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _shape_matches_status(self) -> "Outcome":
        if self.http_status == 200:
            if self.verdict is None or self.recommended_action is None or self.error_code:
                raise ValueError("200 needs verdict + recommended_action and no error_code")
        elif self.verdict or self.recommended_action or not self.error_code:
            raise ValueError("422 needs error_code and no verdict / recommended_action")
        return self

    def key(self) -> tuple[int, str | None]:
        """What accuracy compares: the status, then the verdict or the error code."""
        return (self.http_status, self.verdict if self.http_status == 200 else self.error_code)


class Vote(Outcome):
    rule: str
    rationale: str
    confidence: Literal["high", "low"]
    spec_gap: str | None = None


class EvalLabel(_Model):
    id: str = Field(pattern=r"^EV-\d{3}$")
    expected: Outcome
    votes: dict[str, Vote]
    decided_by: Literal["agreement", "TV3"]
    adjudication_note: str | None = None

    @model_validator(mode="after")
    def _votes_and_decision_agree(self) -> "EvalLabel":
        if set(self.votes) != set(LABELERS):
            raise ValueError(f"{self.id}: needs one vote from each of {LABELERS}")
        keys = {vote.key() for vote in self.votes.values()}
        if self.decided_by == "agreement" and keys != {self.expected.key()}:
            raise ValueError(f"{self.id}: 'agreement' needs both votes equal to the label")
        if self.decided_by == "TV3" and not self.adjudication_note:
            raise ValueError(f"{self.id}: an adjudicated label needs a note")
        return self


class LabelChange(_Model):
    """One label corrected after a freeze: what changed, under which decision, and why."""

    id: str = Field(pattern=r"^EV-\d{3}$")
    decision: str = Field(pattern=r"^D-\d{3}$")
    before: Outcome
    after: Outcome
    reason: str = Field(min_length=1)


class LabelFile(_Model):
    policy_version: Literal["st-policy-0.2"]
    labeling: str
    revision: int = Field(default=1, ge=1)
    changes: list[LabelChange] = Field(default_factory=list)  # every change since revision 1
    labels: list[EvalLabel]

    @model_validator(mode="after")
    def _changes_are_applied(self) -> "LabelFile":
        by_id = {label.id: label for label in self.labels}
        for change in self.changes:
            if by_id.get(change.id) is None or by_id[change.id].expected != change.after:
                raise ValueError(f"{change.id}: the recorded change is not the current label")
        if (self.revision == 1) != (not self.changes):
            raise ValueError("revision 1 has no changes; a later revision records its changes")
        return self


class Freeze(_Model):
    frozen_at: str
    decision: str = Field(pattern=r"^D-\d{3}$")
    policy_version: Literal["st-policy-0.2"]
    evaluation_instant: datetime
    seed_ages_days: dict[str, Annotated[int, Field(ge=0)]]
    spec_revision: str = Field(min_length=1)  # HARNESS commit holding SPEC and decisions
    spec_files: dict[str, str] = Field(min_length=1)  # SHA-256 of SPEC.md, decisions.md there
    product_revision: str = Field(min_length=1)  # REPO commit the labels were written against
    external_files: dict[str, str]  # REPO-relative path -> SHA-256 (EXTERNAL_FILES)
    files: dict[str, str] = Field(min_length=1)
    revision: int = Field(default=1, ge=1)
    supersedes: str | None = None  # SHA-256 of the previous FREEZE.json (kept in eval_history/)

    @model_validator(mode="after")
    def _instant_is_aware(self) -> "Freeze":
        if self.evaluation_instant.tzinfo is None:
            raise ValueError("evaluation_instant needs a time zone")
        if (self.revision == 1) != (self.supersedes is None):
            raise ValueError("revision 1 supersedes nothing; a later revision names its previous")
        return self


class EvalSet(_Model):
    cases: list[EvalCase]
    design: dict[str, DesignEntry]
    labels: dict[str, EvalLabel]
    freeze: Freeze
    label_revision: int = 1
    label_changes: list[LabelChange] = Field(default_factory=list)  # post-freeze corrections


class FreezeError(RuntimeError):
    """The eval set is not frozen, or a frozen file changed."""


def _read(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def text_sha256(path: Path) -> str:
    """SHA-256 of a text file with CRLF read as LF, so a Windows checkout of a file without an
    eol attribute (core.autocrlf) does not look changed."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def frozen_files(eval_dir: Path) -> list[str]:
    """Every file that the freeze must cover, as POSIX paths relative to `eval_dir`."""
    return sorted(
        p.relative_to(eval_dir).as_posix()
        for p in eval_dir.rglob("*")
        if p.is_file() and p.relative_to(eval_dir).as_posix() != FREEZE_FILE
    )


def freeze_record(
    eval_dir: Path,
    *,
    decision: str,
    evaluation_instant: datetime,
    spec_revision: str,
    spec_files: dict[str, str],
    product_revision: str,
    frozen_at: str,
    seed_ages_days: dict[str, int] | None = None,
    repo_root: Path = REPO_ROOT,
    revision: int = 1,
    supersedes: str | None = None,
) -> Freeze:
    """Build (not write) the freeze record for the files currently in `eval_dir`."""
    return Freeze(
        frozen_at=frozen_at,
        decision=decision,
        policy_version=FROZEN_POLICY_VERSION,
        evaluation_instant=evaluation_instant,
        seed_ages_days=dict(SEED_AGES_DAYS if seed_ages_days is None else seed_ages_days),
        spec_revision=spec_revision,
        spec_files=spec_files,
        product_revision=product_revision,
        external_files={name: text_sha256(repo_root / name) for name in EXTERNAL_FILES},
        files={name: sha256(eval_dir / name) for name in frozen_files(eval_dir)},
        revision=revision,
        supersedes=supersedes,
    )


def external_drift(freeze: Freeze, repo_root: Path = REPO_ROOT) -> list[str]:
    """Product files the labels depend on that changed since the freeze (reported, not fatal)."""
    return sorted(
        name
        for name, digest in freeze.external_files.items()
        if not (repo_root / name).is_file() or text_sha256(repo_root / name) != digest
    )


def load_cases(eval_dir: Path = EVAL_DIR) -> list[EvalCase]:
    return CaseFile.model_validate(_read(eval_dir / "cases.json")).cases


def load_design(eval_dir: Path = EVAL_DIR) -> dict[str, DesignEntry]:
    return DesignFile.model_validate(_read(eval_dir / "design.json")).cases


def _history_freezes(history_dir: Path) -> set[str]:
    return (
        {sha256(p) for p in history_dir.glob("*/" + FREEZE_FILE)} if history_dir.is_dir() else set()
    )


def check_freeze(eval_dir: Path = EVAL_DIR, history_dir: Path = EVAL_HISTORY_DIR) -> Freeze:
    """Return the freeze record, or raise if any input, label or seed file differs from it."""
    path = eval_dir / FREEZE_FILE
    if not path.is_file():
        raise FreezeError("the eval set is not frozen yet (no FREEZE.json): labels pending")
    freeze = Freeze.model_validate(_read(path))
    present = frozen_files(eval_dir)
    if sorted(freeze.files) != present:
        raise FreezeError("the files in the eval folder differ from the frozen list")
    changed = [name for name, digest in freeze.files.items() if sha256(eval_dir / name) != digest]
    if changed:
        raise FreezeError(f"frozen files changed: {changed}")
    if freeze.supersedes is not None and freeze.supersedes not in _history_freezes(history_dir):
        raise FreezeError("the superseded freeze is not kept in eval_history/")
    batches = sorted(p.name for p in (eval_dir / "seed").iterdir() if p.is_dir())
    if batches != sorted(freeze.seed_ages_days):
        raise FreezeError("the seed batches differ from the frozen seed ages")
    return freeze


def load_eval_set(eval_dir: Path = EVAL_DIR, history_dir: Path = EVAL_HISTORY_DIR) -> EvalSet:
    """Load the frozen eval set; refuses an unfrozen or modified one."""
    freeze = check_freeze(eval_dir, history_dir)
    cases = load_cases(eval_dir)
    label_file = LabelFile.model_validate(_read(eval_dir / "labels.json"))
    labels = label_file.labels
    by_id = {label.id: label for label in labels}
    if len(by_id) != len(labels) or set(by_id) != {case.id for case in cases}:
        raise ValueError("labels must cover every case id exactly once")
    if label_file.revision != freeze.revision:
        raise FreezeError(
            f"labels are revision {label_file.revision}, the freeze is {freeze.revision}"
        )
    design = load_design(eval_dir)
    if set(design) != set(by_id):
        raise ValueError("design entries must cover every case id exactly once")
    return EvalSet(
        cases=cases,
        design=design,
        labels=by_id,
        freeze=freeze,
        label_revision=label_file.revision,
        label_changes=label_file.changes,
    )
