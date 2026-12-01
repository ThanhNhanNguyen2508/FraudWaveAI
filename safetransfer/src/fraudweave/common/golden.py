"""Golden transfer fixtures (contract v0.1 s8): request + expected outcome, all synthetic.

The same files drive TV3's golden tests and TV2's mocks, so their shape is validated here.

Matching rules (D-040):
- http_status, verdict and recommended_action are exact;
- contradiction_codes_include / reason_codes_include must all be present (subset): the
  contract's golden table names the deciding code, while the decision table may fire more
  (e.g. R4 claims a registry org with a non-official account, so C2 fires next to C6);
- contradiction_codes_forbidden / reason_codes_forbidden must all be absent, so a
  self-contradicting response (a red reason on an amber card) cannot pass;
- evidence_verified_min is a lower bound on evidence_summary.verified: detected evidence is
  reported there even when it is not an effective contradiction (D-037, golden A3).

`contradictions[]` only holds effective contradictions (D-037): a red verdict lists every hard
code that holds; amber / grey / green list none. C7-C9 are reserved and never expected (D-039).

All fixture accounts use the reserved synthetic range starting with SYNTHETIC_ACCOUNT_PREFIX;
seeds and the eval set must use the same range.
"""

from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fraudweave.common.contracts import (
    ContradictionCode,
    RecommendedAction,
    TransferRiskRequest,
    Verdict,
)

GoldenErrorCode = Literal["invalid_recipient", "unknown_bank", "invalid_qr"]
SYNTHETIC_ACCOUNT_PREFIX = "999000"
# Hard contradictions SafeTransfer can fire in the MVP (C1 and C4 are Guardian-side).
MVP_HARD_CODES: frozenset[str] = frozenset({"C2", "C3", "C5", "C6"})


class GoldenExpected(BaseModel):
    model_config = ConfigDict(extra="forbid")

    http_status: Literal[200, 422]
    verdict: Verdict | None = None
    recommended_action: RecommendedAction | None = None
    contradiction_codes_include: list[ContradictionCode] = Field(default_factory=list)
    contradiction_codes_forbidden: list[ContradictionCode] = Field(default_factory=list)
    reason_codes_include: list[str] = Field(default_factory=list)
    reason_codes_forbidden: list[str] = Field(default_factory=list)
    evidence_verified_min: int | None = Field(default=None, ge=1)
    error_code: GoldenErrorCode | None = None

    @model_validator(mode="after")
    def _shape_matches_status(self) -> Self:
        if self.http_status == 200:
            if self.verdict is None or self.recommended_action is None or self.error_code:
                raise ValueError("200 needs verdict + recommended_action and no error_code")
        elif self.verdict or self.recommended_action or not self.error_code:
            raise ValueError("422 needs error_code and no verdict / recommended_action")
        return self

    @model_validator(mode="after")
    def _include_and_forbidden_are_disjoint(self) -> Self:
        codes = set(self.contradiction_codes_include) & set(self.contradiction_codes_forbidden)
        reasons = set(self.reason_codes_include) & set(self.reason_codes_forbidden)
        if codes or reasons:
            raise ValueError(f"codes both required and forbidden: {sorted(codes | reasons)}")
        return self


class GoldenCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[A-Z]\d$")
    description: str
    setup: str  # seed data the case needs; rows are created by the seed tasks, not here
    synthetic: Literal[True]
    request: TransferRiskRequest
    expected: GoldenExpected


def load_golden_cases(directory: Path) -> list[GoldenCase]:
    """Parse every *.json in the directory, sorted by file name; any invalid file raises."""
    return [
        GoldenCase.model_validate_json(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.json"))
    ]
