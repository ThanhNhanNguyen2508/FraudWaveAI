"""The service with a graph lead, on the seeded database (needs FW_TEST_DATABASE_URL)."""

from fraudweave.common.contracts import TransferRiskRequest

UNKNOWN = "9990000000999"  # synthetic account with no registry entry or evidence
OFFICIAL = "9990000000001"


class Lead:
    def __init__(self, answer: bool) -> None:
        self.answer, self.calls = answer, []

    def lead(self, recipient_key: str, *, mode: str, case: str | None = None) -> bool:
        self.calls.append((recipient_key, mode, case))
        return self.answer


def _request(account: str) -> TransferRiskRequest:
    return TransferRiskRequest(
        recipient={"bank": "VCB", "account_no": account}, amount_band="lt_1m", mode="demo"
    )


def test_lead_raises_grey_to_amber_and_is_audited(make_service) -> None:
    network = Lead(True)
    service = make_service(network=network)

    plain = service.assess(_request(UNKNOWN), "r1", use_network=False)
    linked = service.assess(_request(UNKNOWN), "r2", network_case="case-1")

    assert plain.verdict == "grey" and linked.verdict == "amber"
    assert linked.reason_codes == ["network_association"]
    assert network.calls == [(linked.recipient.recipient_key, "demo", "case-1")]


def test_graph_is_not_asked_when_it_cannot_change_the_answer(make_service) -> None:
    network = Lead(True)
    response = make_service(network=network).assess(_request(OFFICIAL), "r3")

    assert response.verdict == "green" and network.calls == []


def test_no_lead_leaves_the_verdict_alone(make_service) -> None:
    response = make_service(network=Lead(False)).assess(_request(UNKNOWN), "r4")

    assert response.verdict == "grey" and "network_association" not in response.reason_codes
