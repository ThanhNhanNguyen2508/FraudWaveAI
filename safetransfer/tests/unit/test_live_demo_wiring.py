"""How `TransferRiskService` hands `mode` to its data sources (T-22a, D-061). No database.

The DB tests in test_claim_providers.py and test_transfer_service.py prove the filtering itself;
these prove the wiring with stand-ins, so a forgotten `mode` or a name inquiry call in live mode
is caught even on a machine without Postgres.
"""

from contextlib import nullcontext
from datetime import UTC, datetime

import pytest

from fraudweave.common.contracts import NameInquiry, RecipientInput, TransferRiskRequest
from fraudweave.evidence.repository import EvidenceLookup
from fraudweave.registry.repository import GroupTrust, OrgRecord
from fraudweave.safetransfer import service as service_module
from fraudweave.safetransfer.claim_providers import NO_CLAIM, InMemoryScreeningCache, ResolvedClaim
from fraudweave.safetransfer.name_inquiry_mock import UNKNOWN_HOLDER
from fraudweave.safetransfer.service import TransferRiskService

NOW = datetime(2026, 11, 28, tzinfo=UTC)
PERSONAL = NameInquiry(holder_name_masked="A*** (demo)", holder_type="personal", source="mock")


class FakeSession:
    def __init__(self) -> None:
        self.added: list[object] = []

    def add(self, row: object) -> None:
        self.added.append(row)

    def commit(self) -> None:
        pass


class RecordingNameInquiry:
    def __init__(self) -> None:
        self.calls = 0

    def lookup(self, recipient_key: str) -> NameInquiry:
        self.calls += 1
        return PERSONAL


@pytest.fixture
def seen_modes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    modes: list[str] = []

    def fake_resolve(session, **kwargs):
        modes.append(kwargs["mode"])  # KeyError here means the service forgot to pass it
        return NO_CLAIM

    empty = EvidenceLookup(0, 0, 0, (), None, (), False)
    monkeypatch.setattr(service_module, "resolve_claim", fake_resolve)
    monkeypatch.setattr(service_module, "lookup_account_evidence", lambda *a, **k: empty)
    monkeypatch.setattr(service_module, "find_orgs_by_official_account", lambda *a, **k: ())
    return modes


def _service(name_inquiry: RecordingNameInquiry) -> TransferRiskService:
    return TransferRiskService(
        lambda: nullcontext(FakeSession()),  # type: ignore[arg-type,return-value]
        b"x" * 40,
        name_inquiry,
        InMemoryScreeningCache(),
        clock=lambda: NOW,
    )


def _request(mode: str) -> TransferRiskRequest:
    return TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no="9990000000004"),
        amount_band="1m_10m",
        mode=mode,  # type: ignore[arg-type]
    )


def _org(synthetic: bool) -> OrgRecord:
    return OrgRecord(
        "o", "O", (), (), (), (), "https://example.invalid", NOW.date(), frozenset(), synthetic
    )


def _group(synthetic: bool) -> GroupTrust:
    return GroupTrust("g_x", "none", (), frozenset(), synthetic)


def _claim(**fields) -> ResolvedClaim:
    return ResolvedClaim(
        org=fields.get("org"),
        org_claim="resolved" if fields.get("org") else "none",
        group=fields.get("group"),
        group_claim="open" if fields.get("group") else "none",
        claimed_role=None,
        source="user_declared",
    )


EMPTY = EvidenceLookup(0, 0, 0, (), None, (), False)
SYNTHETIC_EVIDENCE = EvidenceLookup(1, 0, 1, (), None, (), True)


@pytest.mark.parametrize(
    ("claim", "lookup", "holder", "expected"),
    [
        (NO_CLAIM, EMPTY, UNKNOWN_HOLDER, False),
        (_claim(org=_org(False), group=_group(False)), EMPTY, UNKNOWN_HOLDER, False),
        (_claim(org=_org(True)), EMPTY, UNKNOWN_HOLDER, True),
        (_claim(group=_group(True)), EMPTY, UNKNOWN_HOLDER, True),
        (NO_CLAIM, SYNTHETIC_EVIDENCE, UNKNOWN_HOLDER, True),
        (NO_CLAIM, EMPTY, PERSONAL, True),
        (_claim(org=_org(False)), SYNTHETIC_EVIDENCE, PERSONAL, True),
    ],
    ids=[
        "nothing",
        "real_org_group",
        "synthetic_org",
        "synthetic_group",
        "synthetic_evidence",
        "mock_holder",
        "several",
    ],
)
def test_demo_data_used_means_synthetic_data_was_actually_used(claim, lookup, holder, expected):
    assert service_module._demo_data_used(claim, lookup, holder) is expected


@pytest.mark.parametrize("mode", ["live", "demo"])
def test_the_request_mode_reaches_the_claim_providers(seen_modes, mode) -> None:
    _service(RecordingNameInquiry()).assess(_request(mode), "r1")

    assert seen_modes == [mode]


def test_a_live_check_never_asks_the_name_inquiry_mock(seen_modes) -> None:
    mock = RecordingNameInquiry()

    response = _service(mock).assess(_request("live"), "r1")

    assert mock.calls == 0
    assert response.name_inquiry == UNKNOWN_HOLDER


def test_a_demo_check_uses_the_name_inquiry_mock(seen_modes) -> None:
    mock = RecordingNameInquiry()

    response = _service(mock).assess(_request("demo"), "r1")

    assert mock.calls == 1
    assert response.name_inquiry == PERSONAL


def test_a_demo_check_with_only_unlisted_data_does_not_flag_demo_data(
    seen_modes, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Unlisted:
        def lookup(self, recipient_key: str) -> NameInquiry:
            return UNKNOWN_HOLDER

    response = _service(Unlisted()).assess(_request("demo"), "r1")  # type: ignore[arg-type]

    assert response.demo_data_used is False  # demo mode alone does not set the flag


def test_the_default_request_mode_is_live_so_the_safe_path_is_the_default() -> None:
    request = TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no="9990000000004"), amount_band="1m_10m"
    )

    assert request.mode == "live"
