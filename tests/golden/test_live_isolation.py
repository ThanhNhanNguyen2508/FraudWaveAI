"""Live/demo data isolation over the 12 golden cases (T-22a, D-061).

The golden fixtures run in `mode=demo` because they depend on the synthetic seed. Sent with
`mode=live`, the same requests must get no trust from synthetic data: no org, no group, no holder
from the name inquiry mock. Synthetic evidence is ignored in live as well, and `demo_data_used`
is true when synthetic data was used (D-062).
"""

from pathlib import Path

import pytest

from fraudweave.common.golden import GoldenCase, load_golden_cases

TRANSFER_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "transfer"
CASES = [c for c in load_golden_cases(TRANSFER_DIR) if c.expected.http_status == 200]
ORG_OR_GROUP_CODES = {"C2", "C3", "C6"}  # all need a resolved org or group
# golden cases that resolve a synthetic org or group, or read synthetic seed evidence
USES_SYNTHETIC = {"G1", "G2", "R1", "R2", "R3", "R4", "A1", "A3", "A4"}  # A2, Y1 use none


def _post(client, case: GoldenCase, mode: str):
    body = case.request.model_dump(mode="json", exclude_none=True)
    body["mode"] = mode
    return client.post("/v1/transfer-risk", json=body)


def test_every_golden_fixture_is_demo_mode_because_it_uses_synthetic_data() -> None:
    assert {c.request.mode for c in load_golden_cases(TRANSFER_DIR)} == {"demo"}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_live_mode_takes_nothing_from_synthetic_orgs_groups_or_holders(client, case) -> None:
    data = _post(client, case, "live").json()

    assert data["official_alternative"] is None  # only set for a registry org
    assert (data["claim_used"] or {}).get("claimed_org_id") is None
    assert data["name_inquiry"]["holder_type"] == "unknown"
    assert not ORG_OR_GROUP_CODES & {c["code"] for c in data["contradictions"]}
    assert data["evidence"] == []  # the seed evidence is synthetic
    assert (data["evidence_summary"]["verified"], data["evidence_summary"]["unverified"]) == (0, 0)
    assert data["demo_data_used"] is False


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_demo_data_used_is_true_exactly_when_synthetic_data_took_part(client, case) -> None:
    data = _post(client, case, "demo").json()

    assert data["demo_data_used"] is (case.id in USES_SYNTHETIC), case.id


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_a_live_verdict_for_a_claim_is_never_green(client, case) -> None:
    if case.request.claim_context is None:
        pytest.skip("green needs a claim; covered by test_transfer_golden")

    assert _post(client, case, "live").json()["verdict"] != "green"


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_demo_mode_still_gives_the_golden_verdict(client, case) -> None:
    data = _post(client, case, "demo").json()

    assert data["verdict"] == case.expected.verdict
