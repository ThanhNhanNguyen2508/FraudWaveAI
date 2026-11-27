"""Golden transfer fixtures (contract s8) parse with the contract models and stay consistent."""

import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from fraudweave.common.golden import (
    MVP_HARD_CODES,
    SYNTHETIC_ACCOUNT_PREFIX,
    GoldenCase,
    GoldenExpected,
    load_golden_cases,
)

ROOT = Path(__file__).resolve().parents[2]
TRANSFER_DIR = ROOT / "contracts" / "fixtures" / "transfer"
STATUS_COPY = ROOT / "contracts" / "CONTRACT_STATUS.md"
SRC = ROOT / "src"

# 11 cases from contract s8 plus A4 (D-040, proposed).
GOLDEN_IDS = {"G1", "G2", "R1", "R2", "R3", "R4", "A1", "A2", "A3", "A4", "Y1", "E1"}
ACTION_FOR_VERDICT = {
    "red": "cancel",
    "amber": "verify_by_call",
    "grey": "verify_by_call",
    "green": "proceed",
}
C3_ROLES = {"org_staff", "bank_staff", "police"}
MARKER_RE = re.compile(r"# PENDING-NEED-CONFIRM-CONTRACT\((K\d{2})\): \S")


@pytest.fixture(scope="module")
def cases() -> list[GoldenCase]:
    return load_golden_cases(TRANSFER_DIR)


def test_every_golden_case_exists_exactly_once(cases: list[GoldenCase]) -> None:
    ids = [c.id for c in cases]

    assert sorted(ids) == sorted(GOLDEN_IDS)


def test_file_name_starts_with_case_id() -> None:
    for path in sorted(TRANSFER_DIR.glob("*.json")):
        case_id = json.loads(path.read_text(encoding="utf-8"))["id"]
        assert path.name.startswith(f"{case_id.lower()}_"), path.name


def test_every_case_is_flagged_synthetic(cases: list[GoldenCase]) -> None:
    assert all(c.synthetic is True for c in cases)


@pytest.mark.parametrize(
    ("case_id", "status", "verdict", "codes", "reasons"),
    [
        ("G1", 200, "green", [], ["matches_official_account"]),
        ("G2", 200, "green", [], ["matches_declared_account"]),
        ("R1", 200, "red", ["C5"], []),
        ("R2", 200, "red", ["C2", "C3"], []),
        ("R3", 200, "red", ["C2"], []),
        ("R4", 200, "red", ["C6", "C2"], []),
        ("A1", 200, "amber", [], ["unverified_reports"]),
        ("A2", 200, "amber", [], ["org_not_in_registry"]),
        ("A3", 200, "amber", [], ["registry_conflict"]),
        ("A4", 200, "amber", [], ["org_not_in_registry"]),
        ("Y1", 200, "grey", [], ["no_data"]),
        ("E1", 422, None, [], []),
    ],
)
def test_expected_outcome_matches_golden_table(
    cases: list[GoldenCase],
    case_id: str,
    status: int,
    verdict: str | None,
    codes: list[str],
    reasons: list[str],
) -> None:
    case = next(c for c in cases if c.id == case_id)

    assert case.expected.http_status == status
    assert case.expected.verdict == verdict
    assert set(case.expected.contradiction_codes_include) == set(codes)
    assert set(case.expected.reason_codes_include) == set(reasons)


def test_e1_expects_invalid_recipient_error(cases: list[GoldenCase]) -> None:
    e1 = next(c for c in cases if c.id == "E1")

    assert e1.expected.error_code == "invalid_recipient"


def test_action_is_consistent_with_verdict(cases: list[GoldenCase]) -> None:
    for c in cases:
        if c.expected.verdict is not None:
            assert c.expected.recommended_action == ACTION_FOR_VERDICT[c.expected.verdict], c.id


def test_green_always_needs_a_claim(cases: list[GoldenCase]) -> None:
    # SPEC s4 invariant: without an org or group claim the best possible verdict is grey.
    for c in cases:
        if c.expected.verdict == "green":
            claim = c.request.claim_context
            assert claim is not None, c.id
            assert claim.claimed_org_raw or claim.claimed_org_id or claim.guild_hash, c.id


def test_unclaimed_cases_never_expect_green(cases: list[GoldenCase]) -> None:
    for c in cases:
        if c.request.claim_context is None and c.request.screening_id is None:
            assert c.expected.verdict != "green", c.id


def test_fixture_keys_are_not_raw_identifiers(cases: list[GoldenCase]) -> None:
    # Group links use salted hashes only, never Discord IDs (privacy rule).
    for c in cases:
        guild = c.request.claim_context.guild_hash if c.request.claim_context else None
        assert guild is None or guild.startswith("g_"), c.id


def test_contract_status_copy_lists_every_pending_marker_in_code() -> None:
    copy = STATUS_COPY.read_text(encoding="utf-8")
    pending_in_copy = set(re.findall(r"\| (K\d{2}) \|[^\n]*PENDING-NEED-CONFIRM-CONTRACT", copy))
    markers = {
        m.group(1)
        for path in SRC.rglob("*.py")
        for m in MARKER_RE.finditer(path.read_text(encoding="utf-8"))
    }

    assert markers, "expected at least one PENDING marker in src/"
    assert markers <= pending_in_copy


def test_contract_status_copy_has_all_twelve_items() -> None:
    copy = STATUS_COPY.read_text(encoding="utf-8")

    assert set(re.findall(r"^\| (K\d{2}) \|", copy, flags=re.M)) == {
        f"K{i:02d}" for i in range(1, 13)
    }


@pytest.mark.parametrize(
    "expected",
    [
        {"http_status": 200, "recommended_action": "proceed"},  # 200 without verdict
        {
            "http_status": 200,
            "verdict": "green",
            "recommended_action": "proceed",
            "error_code": "invalid_recipient",
        },
        {"http_status": 422, "verdict": "grey", "error_code": "invalid_recipient"},
        {"http_status": 422},  # 422 without error_code
        {"http_status": 500, "error_code": "invalid_recipient"},
        {"http_status": 200, "verdict": "red", "recommended_action": "cancel", "extra": 1},
        {
            "http_status": 200,
            "verdict": "red",
            "recommended_action": "cancel",
            "contradiction_codes_include": ["C10"],
        },
    ],
)
def test_malformed_expected_blocks_are_rejected(expected: dict) -> None:
    with pytest.raises(ValidationError):
        GoldenExpected.model_validate(expected)


def test_loader_raises_on_an_invalid_fixture_file(tmp_path: Path) -> None:
    (tmp_path / "x1_bad.json").write_text('{"id": "X1"}', encoding="utf-8")

    with pytest.raises(ValidationError):
        load_golden_cases(tmp_path)


def test_no_two_cases_share_the_same_request(cases: list[GoldenCase]) -> None:
    # A mock server and a single shared seed must be able to tell every case apart.
    seen: dict[str, str] = {}
    for c in cases:
        key = c.request.model_dump_json()
        assert key not in seen, f"{c.id} duplicates {seen.get(key)}"
        seen[key] = c.id


def test_valid_accounts_use_the_reserved_synthetic_range(cases: list[GoldenCase]) -> None:
    for c in cases:
        account = c.request.recipient.account_no
        if c.expected.http_status == 200:
            assert account is not None and account.startswith(SYNTHETIC_ACCOUNT_PREFIX), c.id


def _case(cases: list[GoldenCase], case_id: str) -> GoldenCase:
    return next(c for c in cases if c.id == case_id)


def test_non_red_cases_forbid_every_hard_code(cases: list[GoldenCase]) -> None:
    # D-037: amber / grey / green never carry an effective hard contradiction.
    for c in cases:
        if c.expected.verdict in {"amber", "grey", "green"}:
            assert set(c.expected.contradiction_codes_forbidden) >= MVP_HARD_CODES, c.id
            assert not c.expected.contradiction_codes_include, c.id


def test_red_cases_require_at_least_one_hard_code(cases: list[GoldenCase]) -> None:
    for c in cases:
        if c.expected.verdict == "red":
            assert set(c.expected.contradiction_codes_include) & MVP_HARD_CODES, c.id


def test_soft_signals_are_never_expected(cases: list[GoldenCase]) -> None:
    # D-039: C7-C9 are reserved and do not take part in the MVP verdict.
    for c in cases:
        assert not {"C7", "C8", "C9"} & set(c.expected.contradiction_codes_include), c.id
        assert not (c.request.claim_context and c.request.claim_context.soft_signals), c.id


@pytest.mark.parametrize("case_id", ["A2", "A4"])
def test_unresolved_org_claim_never_fires_c3(cases: list[GoldenCase], case_id: str) -> None:
    # D-036: holder unknown (A2) or personal (A4), org not in the registry -> amber, no C3.
    case = _case(cases, case_id)

    assert case.expected.verdict == "amber"
    assert "C3" in case.expected.contradiction_codes_forbidden
    assert "org_not_in_registry" in case.expected.reason_codes_include


def test_a2_and_a4_differ_only_by_holder_type_scenario(cases: list[GoldenCase]) -> None:
    a2, a4 = _case(cases, "A2"), _case(cases, "A4")

    assert a2.request.claim_context == a4.request.claim_context
    # A claimed role in the C3 group would fire C3 via the role branch (D-036) and flip A4 to red.
    assert a2.request.claim_context is not None
    assert a2.request.claim_context.claimed_role not in C3_ROLES
    assert "holder_type unknown" in a2.setup
    assert "holder_type personal" in a4.setup


def test_a3_detects_evidence_but_does_not_list_c5(cases: list[GoldenCase]) -> None:
    # D-037: detected evidence is reported, but C5 is not an effective contradiction here.
    a3 = _case(cases, "A3")

    assert a3.expected.verdict == "amber"
    assert "registry_conflict" in a3.expected.reason_codes_include
    assert "C5" in a3.expected.contradiction_codes_forbidden
    assert a3.expected.evidence_verified_min == 1


def test_green_cases_forbid_registry_conflict(cases: list[GoldenCase]) -> None:
    for c in cases:
        if c.expected.verdict == "green":
            assert "registry_conflict" in c.expected.reason_codes_forbidden, c.id


def test_never_asks_uses_only_the_transfer_token(cases: list[GoldenCase]) -> None:
    # D-038: MVP supports only never_asks = ["transfer"]; personal_transfer is not implemented.
    r4 = _case(cases, "R4")

    assert 'never_asks ["transfer"]' in r4.setup
    # Role police is in the C3 group; C3 stays forbidden only because the holder is unknown.
    assert "holder_type unknown" in r4.setup
    assert all("personal_transfer" not in c.setup for c in cases)


def test_include_and_forbidden_must_be_disjoint() -> None:
    with pytest.raises(ValidationError):
        GoldenExpected.model_validate(
            {
                "http_status": 200,
                "verdict": "red",
                "recommended_action": "cancel",
                "contradiction_codes_include": ["C2"],
                "contradiction_codes_forbidden": ["C2"],
            }
        )
