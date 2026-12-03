"""Registry-first gate in the service (T-42, SPEC s4d.4): fake sessions, no database.

`resolve_claim`, the evidence read and the registry reverse lookup are replaced by a mutable
`World`, so each test states what the database "contains" and a counting provider shows whether
the lookup was asked. Real-Postgres coverage is in tests/golden/test_registry_first.py.
"""

import logging
from dataclasses import dataclass, field
from datetime import UTC, date, datetime

import pytest
from sqlalchemy.exc import OperationalError

import fraudweave.safetransfer.service as service_module
from fraudweave.api.errors import ApiError
from fraudweave.common.contracts import ClaimContext, RecipientInput, TransferRiskRequest
from fraudweave.evidence.repository import EvidenceLookup
from fraudweave.registry.repository import OrgRecord
from fraudweave.safetransfer.account_lookup import LookupResult
from fraudweave.safetransfer.claim_providers import NO_CLAIM
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.service import TransferRiskService

ACCOUNT = "9991002000001"
NOW = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)


def _org(org_id: str, *, synthetic: bool = False) -> OrgRecord:
    return OrgRecord(
        org_id=org_id,
        name=f"Org {org_id}",
        aliases=(),
        domains=(),
        hotlines=(),
        never_asks=(),
        source_url=f"https://example.invalid/{org_id}",
        verified_at=date(2026, 12, 1),
        official_account_keys=frozenset(),
        is_synthetic=synthetic,
    )


def _evidence(*, verified: int = 0, unverified: int = 0, historical: int = 0) -> EvidenceLookup:
    return EvidenceLookup(
        verified=verified,
        unverified=unverified,
        distinct_reporters=0,
        scam_types=(),
        last_seen=None,
        records=(),
        demo_data_used=False,
        historical_verified=historical,
    )


@dataclass
class World:
    orgs: tuple[OrgRecord, ...] = ()
    evidence: EvidenceLookup = field(default_factory=_evidence)
    fail_reads: bool = False
    fail_on_read: int | None = None  # 1-based: fail only the Nth read pass (preflight=1, final=2)
    reads: int = 0


class FakeSession:
    def __init__(self, events: list[str]) -> None:
        self._events = events

    def __enter__(self) -> "FakeSession":
        self._events.append("open")
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._events.append("close")

    def add(self, row: object) -> None:
        self._events.append("audit")

    def commit(self) -> None:
        self._events.append("commit")


class CountingProvider:
    def __init__(self, events: list[str]) -> None:
        self.calls = 0
        self._events = events

    def lookup(self, bank, account_no, *, client, retry_permit=None) -> LookupResult:
        self.calls += 1
        self._events.append("lookup")
        return LookupResult("ok", "SECRET HOLDER")


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    state = World()

    def resolve_claim(session, **kwargs):
        state.reads += 1
        if state.fail_reads or state.reads == state.fail_on_read:
            raise OperationalError("select", {}, Exception("down"))
        return NO_CLAIM

    monkeypatch.setattr(service_module, "resolve_claim", resolve_claim)
    monkeypatch.setattr(
        service_module, "lookup_account_evidence", lambda session, key, **kw: state.evidence
    )
    monkeypatch.setattr(
        service_module,
        "find_orgs_by_official_account",
        lambda session, key, *, include_synthetic: state.orgs,
    )
    return state


@pytest.fixture
def events() -> list[str]:
    return []


@pytest.fixture
def svc(world, events, hmac_key) -> TransferRiskService:
    return TransferRiskService(
        lambda: FakeSession(events),  # type: ignore[arg-type,return-value]
        hmac_key,
        NameInquiryMock({}),
        screening=None,  # type: ignore[arg-type]  # resolve_claim is replaced
        clock=lambda: NOW,
    )


def _request(**fields) -> TransferRiskRequest:
    return TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no=ACCOUNT),
        amount_band="1m_10m",
        mode=fields.pop("mode", "live"),
        **fields,
    )


def test_a_unique_registry_owner_decides_green_and_the_provider_is_never_called(
    svc, world, events
) -> None:
    world.orgs = (_org("a"),)
    provider = CountingProvider(events)

    response = svc.assess(_request(), "r1", account_lookup=provider)

    assert provider.calls == 0
    assert (response.verdict, response.reason_codes) == ("green", ["registry_official_account"])
    assert response.registry_match is not None and response.registry_match.org_id == "a"
    assert response.registry_match.source_url == "https://example.invalid/a"
    assert response.claim_used is None and response.official_alternative is None


def test_two_owners_are_ambiguous_so_the_provider_is_called_once_and_no_org_is_named(
    svc, world, events
) -> None:
    world.orgs = (_org("a"), _org("b"))
    provider = CountingProvider(events)

    response = svc.assess(_request(), "r2", account_lookup=provider)

    assert provider.calls == 1
    assert (response.verdict, response.reason_codes) == ("green", ["no_known_risk"])
    assert response.registry_match is None


@pytest.mark.parametrize(
    "evidence",
    [_evidence(verified=1), _evidence(historical=1), _evidence(unverified=1)],
    ids=["verified", "historical", "unverified"],
)
def test_evidence_that_already_decides_means_no_provider_call(svc, world, events, evidence) -> None:
    world.evidence = evidence
    provider = CountingProvider(events)

    response = svc.assess(_request(), "r3", account_lookup=provider)

    assert provider.calls == 0
    assert response.verdict in {"red", "amber"}


def test_with_nothing_known_the_provider_is_called_exactly_once(svc, events) -> None:
    provider = CountingProvider(events)

    response = svc.assess(_request(), "r4", account_lookup=provider)

    assert provider.calls == 1 and response.reason_codes == ["no_known_risk"]


def test_a_unique_owner_beats_unverified_reports_only_in_the_policy_order(
    svc, world, events
) -> None:
    world.orgs = (_org("a"),)
    world.evidence = _evidence(unverified=1)

    response = svc.assess(_request(), "r5", account_lookup=CountingProvider(events))

    assert (response.verdict, response.reason_codes) == ("amber", ["unverified_reports"])
    assert response.registry_match is not None  # named even though rule 5 decided


def test_the_v1_path_has_no_provider_and_no_preflight(svc, world, events) -> None:
    world.orgs = (_org("a"),)

    response = svc.assess(_request(), "r6")

    assert response.verdict == "green"
    assert events.count("open") == 1  # the final read only


def test_a_screening_id_means_no_provider_and_no_preflight(svc, world, events) -> None:
    world.orgs = (_org("a"),)
    provider = CountingProvider(events)

    svc.assess(_request(screening_id="scr_T42valid00000000000x"), "r7", account_lookup=provider)

    assert provider.calls == 0 and events.count("open") == 1


def test_a_claim_means_no_provider_and_no_preflight(svc, events) -> None:
    provider = CountingProvider(events)
    claim = ClaimContext(source="user_declared", claimed_role="police")

    svc.assess(_request(claim_context=claim), "r8", account_lookup=provider)

    assert provider.calls == 0 and events.count("open") == 1


def test_a_live_request_on_the_synthetic_range_skips_preflight_and_provider(svc, events) -> None:
    provider = CountingProvider(events)
    request = TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no="9990000000099"),
        amount_band="1m_10m",
        mode="live",
    )

    svc.assess(request, "r9", account_lookup=provider)

    assert provider.calls == 0 and events.count("open") == 1


def test_the_preflight_session_is_closed_before_the_provider_runs(svc, events) -> None:
    provider = CountingProvider(events)

    svc.assess(_request(), "r10", account_lookup=provider)

    assert events[:4] == ["open", "close", "lookup", "open"]
    assert events[-3:] == ["audit", "commit", "close"]


def test_a_storage_failure_in_the_preflight_is_a_503_with_no_provider_call(
    svc, world, events
) -> None:
    world.fail_reads = True
    provider = CountingProvider(events)

    with pytest.raises(ApiError) as caught:
        svc.assess(_request(), "r11", account_lookup=provider)

    assert caught.value.status_code == 503 and provider.calls == 0


def test_a_final_session_failure_after_a_lookup_is_a_503_and_leaks_no_name(
    svc, world, events, caplog
) -> None:
    world.fail_on_read = 2
    provider = CountingProvider(events)

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        svc.assess(_request(), "r12", account_lookup=provider)

    assert caught.value.status_code == 503 and provider.calls == 1
    assert "SECRET HOLDER" not in caplog.text
    assert "SECRET HOLDER" not in caught.value.message


def test_a_synthetic_registry_owner_sets_demo_data_used(svc, world) -> None:
    world.orgs = (_org("s", synthetic=True),)

    response = svc.assess(_request(mode="demo"), "r12")

    assert response.registry_match is not None and response.demo_data_used is True


def test_a_real_registry_owner_does_not_set_demo_data_used(svc, world) -> None:
    world.orgs = (_org("a"),)

    assert svc.assess(_request(), "r13").demo_data_used is False
