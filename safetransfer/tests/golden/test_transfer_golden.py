"""Golden transfer cases through POST /v1/transfer-risk on a real Postgres (T-19, Gate G1).

Each fixture in contracts/fixtures/transfer/ is sent over HTTP to the real service, backed by the
seeded local database. Matching rules are D-040: verdict / action / status exact, C-codes and
reason codes as "must include" subsets, plus the forbidden lists. The Gate G1 cases are G1, R1,
Y1 and E1; the other fixtures run too because the seed covers them.
"""

from pathlib import Path

import pytest

from fraudweave.common.golden import GoldenCase, load_golden_cases
from fraudweave.safetransfer.policy import POLICY_VERSION

TRANSFER_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "transfer"
CASES = load_golden_cases(TRANSFER_DIR)
GATE_G1 = {"G1", "R1", "Y1", "E1"}


def test_gate_g1_cases_exist_in_the_fixture_set() -> None:
    assert {case.id for case in CASES} >= GATE_G1


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_golden_case(client, case: GoldenCase) -> None:
    body = case.request.model_dump(mode="json", exclude_none=True)

    response = client.post("/v1/transfer-risk", json=body)

    expected = case.expected
    assert response.status_code == expected.http_status, response.text
    data = response.json()
    if expected.http_status == 422:
        assert data["error"]["code"] == expected.error_code
        assert "verdict" not in data
        return

    assert data["verdict"] == expected.verdict
    assert data["recommended_action"] == expected.recommended_action
    codes = {c["code"] for c in data["contradictions"]}
    assert set(expected.contradiction_codes_include) <= codes
    assert not set(expected.contradiction_codes_forbidden) & codes
    reasons = set(data["reason_codes"])
    assert set(expected.reason_codes_include) <= reasons
    assert not set(expected.reason_codes_forbidden) & reasons
    if expected.evidence_verified_min is not None:
        assert data["evidence_summary"]["verified"] >= expected.evidence_verified_min
    assert data["policy_version"] == POLICY_VERSION
    # D-037: only a red verdict carries effective contradictions
    if data["verdict"] != "red":
        assert data["contradictions"] == []


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_a_verdict_never_leaks_the_raw_account_number(client, case: GoldenCase) -> None:
    body = case.request.model_dump(mode="json", exclude_none=True)
    account_no = body["recipient"]["account_no"]

    response = client.post("/v1/transfer-risk", json=body)

    assert account_no not in response.text


def test_no_golden_case_is_green_without_a_claim(client) -> None:
    # SPEC s4: green needs a valid claim; the fixtures with no claim must never be green
    for case in CASES:
        if case.request.claim_context is not None or case.expected.http_status != 200:
            continue
        body = case.request.model_dump(mode="json", exclude_none=True)
        assert client.post("/v1/transfer-risk", json=body).json()["verdict"] != "green", case.id
