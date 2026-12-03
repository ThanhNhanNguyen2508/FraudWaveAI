"""Registry-first verdicts on real Postgres (T-42, SPEC s4d, D-118): rule 4b, gate, isolation.

Skipped without FW_TEST_DATABASE_URL. Registry orgs and accounts are inserted in the throwaway
database on the non-synthetic test range `999100` (never real accounts). A counting provider
stands in for the lookup, so no network is ever used and every call is counted.
"""

from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from fraudweave.api.main import create_app
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import ClaimContext, RecipientInput, TransferRiskRequest
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import mask_account
from fraudweave.common.reasons import REGISTRY_OFFICIAL_LABEL_VI
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import LookupSettings, Settings, WebSettings
from fraudweave.registry.repository import find_orgs_by_official_account
from fraudweave.registry.service import OrgRegistryService
from fraudweave.safetransfer.account_lookup import LookupResult
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence, Org, OrgOfficialAccount

NOW = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
ORIGIN = "http://localhost:8000"
WEB_HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": ORIGIN}
API_KEY = "test-only-api-key-0123456789"
HOLDER = "NGUYEN VAN SECRETNAME"

ALPHA = "9991000000101"  # the only official account of reg-alpha
BETA = "9991000000102"  # the only official account of reg-beta
SHARED = "9991000000103"  # official account of BOTH reg-shared-1 and reg-shared-2
FREE = "9991000000199"  # in no registry and no evidence
SYNTHETIC_OFFICIAL = "9990000000001"  # VCB, the seeded demo EVN account (synthetic org)
ALPHA_URL = "https://registry-alpha.example.org/accounts"


class CountingProvider:
    """Counts calls, answers ok with a name; optionally runs a hook while it is "asking"."""

    def __init__(self, on_call=None) -> None:
        self.calls = 0
        self._on_call = on_call

    def lookup(self, bank, account_no, *, client, retry_permit=None) -> LookupResult:
        self.calls += 1
        if self._on_call is not None:
            self._on_call()
        return LookupResult("ok", HOLDER)


def _key(account: str, hmac_key: bytes) -> str:
    return recipient_key(resolve_bank("VCB").bank_bin, account, hmac_key)


def _add_org(
    engine: Engine,
    hmac_key: bytes,
    org_id: str,
    name: str,
    accounts: list[str],
    *,
    synthetic: bool = False,
    source_url: str | None = None,
) -> None:
    with Session(engine) as session, session.begin():
        session.add(
            Org(
                org_id=org_id,
                name=name,
                aliases=[],
                domains=[],
                hotlines=["1900 0000"],
                never_asks=[],
                source_url=source_url or f"https://{org_id}.example.org/",
                verified_at=date(2026, 12, 1),
                is_synthetic=synthetic,
            )
        )
        session.flush()
        for account in accounts:
            session.add(
                OrgOfficialAccount(
                    org_id=org_id,
                    recipient_key=_key(account, hmac_key),
                    account_masked=mask_account(account),
                )
            )


def _add_evidence(
    engine: Engine,
    hmac_key: bytes,
    account: str,
    *,
    source: str,
    status: str,
    expires_at: datetime,
) -> None:
    with Session(engine) as session, session.begin():
        session.add(
            Evidence(
                indicator_type="account",
                indicator_key=_key(account, hmac_key),
                indicator_display=mask_account(account),
                scam_type="impersonation_role",
                source=source,
                status=status,
                source_url="https://example.org/warning" if source == "public_warning" else None,
                distinct_reporters=1,
                first_seen=NOW - timedelta(days=300),
                last_seen=NOW - timedelta(days=30),
                expires_at=expires_at,
                is_synthetic=False,
            )
        )


@pytest.fixture
def registry(seeded_db: Engine, hmac_key: bytes) -> Engine:
    """Two single-owner real orgs, one account shared by two real orgs."""
    _add_org(seeded_db, hmac_key, "reg-alpha", "Registry Alpha", [ALPHA], source_url=ALPHA_URL)
    _add_org(seeded_db, hmac_key, "reg-beta", "Registry Beta", [BETA])
    _add_org(seeded_db, hmac_key, "reg-shared-1", "Registry Shared One", [SHARED])
    _add_org(seeded_db, hmac_key, "reg-shared-2", "Registry Shared Two", [SHARED])
    return seeded_db


@pytest.fixture
def screening_cache():
    from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache

    return InMemoryScreeningCache()


@pytest.fixture
def svc(registry: Engine, hmac_key: bytes, screening_cache) -> TransferRiskService:
    return TransferRiskService(
        make_session_factory(registry),
        hmac_key,
        NameInquiryMock({}),
        screening_cache,
        clock=lambda: NOW,
    )


def _req(account: str = ALPHA, *, mode: str = "live", **fields) -> TransferRiskRequest:
    return TransferRiskRequest(
        recipient=RecipientInput(bank="VCB", account_no=account),
        amount_band="1m_10m",
        mode=mode,  # type: ignore[arg-type]
        **fields,
    )


def _web(registry: Engine, svc: TransferRiskService, hmac_key: bytes, provider, mode="live"):
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=hmac_key,
        api_keys={"web": API_KEY},
        web=WebSettings(mode=mode),  # type: ignore[arg-type]
        lookup=LookupSettings(show_name=False),
    )
    app = create_app(
        settings=settings,
        service=svc,
        registry_service=OrgRegistryService(make_session_factory(registry)),
        account_lookup=provider,
    )
    return TestClient(app, base_url=ORIGIN, headers=WEB_HEADERS)


def _v1(
    svc: TransferRiskService, hmac_key: bytes, test_database_url: str, provider=None
) -> TestClient:
    settings = Settings(
        database_url=test_database_url, hmac_key=hmac_key, api_keys={"test": API_KEY}
    )
    app = create_app(settings=settings, service=svc, account_lookup=provider)
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _v1_body(recipient: dict, **extra) -> dict:
    return {"recipient": recipient, "amount_band": "1m_10m", "mode": "live", **extra}


# --- the reverse lookup ----------------------------------------------------------------------


def test_reverse_lookup_finds_one_owner_two_owners_and_none(registry, hmac_key) -> None:
    with Session(registry) as session:
        one = find_orgs_by_official_account(session, _key(ALPHA, hmac_key), include_synthetic=False)
        two = find_orgs_by_official_account(
            session, _key(SHARED, hmac_key), include_synthetic=False
        )
        none = find_orgs_by_official_account(session, _key(FREE, hmac_key), include_synthetic=False)

    assert [o.org_id for o in one] == ["reg-alpha"]
    assert [o.org_id for o in two] == ["reg-shared-1", "reg-shared-2"]  # ordered by org_id
    assert none == ()


def test_reverse_lookup_hides_synthetic_orgs_unless_asked(registry, hmac_key) -> None:
    key = _key(SYNTHETIC_OFFICIAL, hmac_key)
    with Session(registry) as session:
        live = find_orgs_by_official_account(session, key, include_synthetic=False)
        demo = find_orgs_by_official_account(session, key, include_synthetic=True)

    assert live == ()
    assert len(demo) == 1 and demo[0].is_synthetic is True


# --- R1: one official owner, no claim -> green 4b, no provider call ------------------------------


def _assert_4b(result: dict) -> None:
    assert (result["verdict"], result["recommended_action"]) == ("green", "proceed")
    assert result["reason_codes"] == ["registry_official_account"]
    assert result["registry_match"] == {
        "org_id": "reg-alpha",
        "org_name": "Registry Alpha",
        "source_url": ALPHA_URL,
    }
    assert result["claim_used"] is None and result["official_alternative"] is None
    assert result["demo_data_used"] is False


def test_r1_web_manual_entry_is_green_with_the_owner_and_no_provider_call(
    registry, svc, hmac_key
) -> None:
    provider = CountingProvider()
    client = _web(registry, svc, hmac_key, provider)

    data = client.post(
        "/web/api/check",
        json={"recipient": {"bank": "VCB", "account_no": ALPHA}, "amount_band": "1m_10m"},
    ).json()

    _assert_4b(data["result"])
    assert data["verdict_label_vi"] == REGISTRY_OFFICIAL_LABEL_VI
    assert "Registry Alpha" in data["reason_messages_vi"]["registry_official_account"]
    assert data["claimed_org"] is None and provider.calls == 0


def test_r1_web_qr_payload_gives_the_same_answer_as_manual_entry(registry, svc, hmac_key) -> None:
    provider = CountingProvider()
    client = _web(registry, svc, hmac_key, provider)
    payload = encode_vietqr("970436", ALPHA, amount=None, memo=None)

    data = client.post(
        "/web/api/check",
        json={"recipient": {"vietqr_payload": payload}, "amount_band": "1m_10m"},
    ).json()

    _assert_4b(data["result"])
    assert provider.calls == 0


def test_r1_v1_manual_and_qr_are_green_and_have_no_provider(
    svc, hmac_key, test_database_url
) -> None:
    client = _v1(svc, hmac_key, test_database_url)
    payload = encode_vietqr("970436", ALPHA, amount=None, memo=None)

    manual = client.post(
        "/v1/transfer-risk", json=_v1_body({"bank": "VCB", "account_no": ALPHA})
    ).json()
    qr = client.post("/v1/transfer-risk", json=_v1_body({"vietqr_payload": payload})).json()

    for body in (manual, qr):
        _assert_4b(body)
        assert body["policy_version"] == "st-policy-0.4"


def test_v1_never_calls_a_provider_even_when_the_app_has_one(
    svc, hmac_key, test_database_url
) -> None:
    provider = CountingProvider()
    client = _v1(svc, hmac_key, test_database_url, provider)

    body = client.post(
        "/v1/transfer-risk", json=_v1_body({"bank": "VCB", "account_no": FREE})
    ).json()

    assert body["verdict"] == "grey" and provider.calls == 0


def test_a_real_owner_in_demo_mode_is_labelled_by_its_own_flag_not_the_scope(
    registry, svc, hmac_key
) -> None:
    client = _web(registry, svc, hmac_key, CountingProvider(), mode="demo")

    data = client.post(
        "/web/api/check",
        json={"recipient": {"bank": "VCB", "account_no": ALPHA}, "amount_band": "1m_10m"},
    ).json()

    assert data["scope"] == "synthetic"
    assert data["registry_owner"] == {
        "org_id": "reg-alpha",
        "name": "Registry Alpha",
        "is_synthetic": False,
    }


# --- R2 / R3: claims keep the 0.3 behaviour -----------------------------------------------------


def test_r2_a_claim_of_the_owning_org_is_rule_4_and_names_the_org_twice(
    registry, svc, hmac_key
) -> None:
    provider = CountingProvider()
    client = _web(registry, svc, hmac_key, provider)

    data = client.post(
        "/web/api/check",
        json={
            "recipient": {"bank": "VCB", "account_no": ALPHA},
            "amount_band": "1m_10m",
            "claimed_org_raw": "Registry Alpha",
        },
    ).json()["result"]

    assert (data["verdict"], data["reason_codes"]) == ("green", ["matches_official_account"])
    assert data["official_alternative"]["org_name"] == "Registry Alpha"
    assert data["registry_match"]["org_id"] == "reg-alpha"
    assert provider.calls == 0


def test_r3_a_claim_of_another_org_is_red_c2_and_the_owner_is_still_named(
    registry, svc, hmac_key
) -> None:
    provider = CountingProvider()
    client = _web(registry, svc, hmac_key, provider)

    data = client.post(
        "/web/api/check",
        json={
            "recipient": {"bank": "VCB", "account_no": ALPHA},
            "amount_band": "1m_10m",
            "claimed_org_raw": "Registry Beta",
        },
    ).json()["result"]

    assert data["verdict"] == "red"
    assert [c["code"] for c in data["contradictions"]] == ["C2"]
    assert data["registry_match"]["org_name"] == "Registry Alpha"
    assert data["official_alternative"]["org_name"] == "Registry Beta"
    assert provider.calls == 0


# --- R4: ambiguous -------------------------------------------------------------------------------


def test_r4_two_owners_do_not_trigger_4b_and_the_lookup_decides(registry, svc, hmac_key) -> None:
    provider = CountingProvider()
    client = _web(registry, svc, hmac_key, provider)

    data = client.post(
        "/web/api/check",
        json={"recipient": {"bank": "VCB", "account_no": SHARED}, "amount_band": "1m_10m"},
    ).json()["result"]

    assert provider.calls == 1
    assert (data["verdict"], data["reason_codes"]) == ("green", ["no_known_risk"])
    assert data["registry_match"] is None


def test_r4_ambiguous_without_a_provider_is_grey_like_0_3(svc) -> None:
    response = svc.assess(_req(SHARED), "r4b")

    assert (response.verdict, response.reason_codes) == ("grey", ["no_data"])
    assert response.registry_match is None


# --- R5: evidence beats 4b, and spares the provider ---------------------------------------------


@pytest.mark.parametrize(
    ("case", "kwargs", "verdict", "reasons", "codes"),
    [
        # EV-162: no claim, an official account, active verified evidence -> red C5
        (
            "ev162_verified_active",
            {
                "source": "mod_confirmed",
                "status": "verified",
                "expires_at": NOW + timedelta(days=30),
            },
            "red",
            [],
            ["C5"],
        ),
        (
            "historical",
            {
                "source": "mod_confirmed",
                "status": "verified",
                "expires_at": NOW - timedelta(days=20),
            },
            "amber",
            ["historical_fraud_report"],
            [],
        ),
        (
            "unverified",
            {
                "source": "user_report",
                "status": "unverified",
                "expires_at": NOW + timedelta(days=10),
            },
            "amber",
            ["unverified_reports"],
            [],
        ),
    ],
)
def test_r5_evidence_beats_the_registry_owner_with_no_provider_call(
    registry, svc, hmac_key, case, kwargs, verdict, reasons, codes
) -> None:
    _add_evidence(registry, hmac_key, ALPHA, **kwargs)
    provider = CountingProvider()

    outcome = svc.assess_with_lookup(_req(ALPHA), "r5", account_lookup=provider)

    assert provider.calls == 0, case
    response = outcome.response
    assert response.verdict == verdict, case
    assert response.reason_codes == reasons, case
    assert [c.code for c in response.contradictions] == codes, case
    assert response.registry_match is not None  # still named, whatever decided


# --- R6: a screening_id blocks 4b ----------------------------------------------------------------


def test_r6_a_valid_screening_id_blocks_4b_and_the_provider(svc, screening_cache) -> None:
    screening_cache.put(
        "scr_T42r6valid0000000000x", ClaimContext(source="discord_message"), NOW, mode="live"
    )
    provider = CountingProvider()

    response = svc.assess(
        _req(ALPHA, screening_id="scr_T42r6valid0000000000x"), "r6a", account_lookup=provider
    )

    assert "registry_official_account" not in response.reason_codes
    assert response.verdict != "green" and provider.calls == 0


def test_r6_an_unknown_screening_id_blocks_4b_and_the_provider(svc) -> None:
    provider = CountingProvider()

    response = svc.assess(
        _req(ALPHA, screening_id="scr_T42r6unknown00000000x"), "r6b", account_lookup=provider
    )

    assert "screening_expired" in response.reason_codes
    assert response.verdict != "green" and provider.calls == 0


# --- R7: scope isolation -------------------------------------------------------------------------


def test_r7_a_synthetic_owner_is_invisible_in_live_and_never_reaches_the_provider(svc) -> None:
    provider = CountingProvider()

    response = svc.assess(_req(SYNTHETIC_OFFICIAL, mode="live"), "r7a", account_lookup=provider)

    assert provider.calls == 0 and response.registry_match is None
    assert response.verdict == "grey" and response.demo_data_used is False


def test_r7_a_synthetic_owner_is_green_4b_in_demo_and_marks_demo_data(svc) -> None:
    provider = CountingProvider()

    response = svc.assess(_req(SYNTHETIC_OFFICIAL, mode="demo"), "r7b", account_lookup=provider)

    assert (response.verdict, response.reason_codes) == ("green", ["registry_official_account"])
    assert response.registry_match is not None and response.demo_data_used is True
    assert provider.calls == 0


# --- R9: no connection held, final read is the truth ----------------------------------------------


def test_r9_the_provider_runs_while_no_connection_is_checked_out(registry, svc) -> None:
    seen: list[int] = []
    provider = CountingProvider(on_call=lambda: seen.append(registry.pool.checkedout()))

    svc.assess(_req(FREE), "r9a", account_lookup=provider)

    assert seen == [0]


def test_r9_evidence_added_while_the_provider_runs_makes_the_final_verdict_red(
    registry, svc, hmac_key
) -> None:
    provider = CountingProvider(
        on_call=lambda: _add_evidence(
            registry,
            hmac_key,
            FREE,
            source="mod_confirmed",
            status="verified",
            expires_at=NOW + timedelta(days=30),
        )
    )

    response = svc.assess(_req(FREE), "r9b", account_lookup=provider)

    assert provider.calls == 1
    assert response.verdict == "red" and [c.code for c in response.contradictions] == ["C5"]


def test_r9_a_registry_row_removed_after_the_preflight_never_yields_an_unfounded_green(
    registry, hmac_key, screening_cache
) -> None:
    factory = make_session_factory(registry)
    opened = {"n": 0}

    def removing_factory():
        opened["n"] += 1
        if opened["n"] == 2:  # the final read: the owner disappears after the preflight
            with Session(registry) as session, session.begin():
                session.execute(delete(OrgOfficialAccount))
        return factory()

    service = TransferRiskService(
        removing_factory,  # type: ignore[arg-type]
        hmac_key,
        NameInquiryMock({}),
        screening_cache,
        clock=lambda: NOW,
    )
    provider = CountingProvider()

    response = service.assess(_req(ALPHA), "r9c", account_lookup=provider)

    assert opened["n"] == 2 and provider.calls == 0  # the preflight saw a unique owner
    assert response.verdict == "grey" and response.reason_codes == ["no_data"]
    assert response.registry_match is None


# --- R5 with a claim for the owning org: evidence still beats the registry, no provider ----------


def _claim_alpha() -> ClaimContext:
    return ClaimContext(source="user_declared", claimed_org_raw="Registry Alpha")


@pytest.mark.parametrize(
    ("case", "kwargs", "verdict", "reasons"),
    [
        (
            "verified_active",  # rule 2: the claim matches, but evidence exists
            {
                "source": "mod_confirmed",
                "status": "verified",
                "expires_at": NOW + timedelta(days=30),
            },
            "amber",
            ["registry_conflict"],
        ),
        (
            "historical",  # rule 3b
            {
                "source": "mod_confirmed",
                "status": "verified",
                "expires_at": NOW - timedelta(days=20),
            },
            "amber",
            ["historical_fraud_report", "matches_official_account"],
        ),
        (
            "unverified",  # rule 4: unverified reports alone never remove green
            {
                "source": "user_report",
                "status": "unverified",
                "expires_at": NOW + timedelta(days=10),
            },
            "green",
            ["matches_official_account", "unverified_reports_on_official"],
        ),
    ],
)
def test_r5_with_a_claim_for_the_owner_evidence_keeps_its_precedence_and_spares_the_provider(
    registry, svc, hmac_key, case, kwargs, verdict, reasons
) -> None:
    _add_evidence(registry, hmac_key, ALPHA, **kwargs)
    provider = CountingProvider()

    outcome = svc.assess_with_lookup(
        _req(ALPHA, claim_context=_claim_alpha()), "r5c", account_lookup=provider
    )

    assert provider.calls == 0, case
    assert outcome.response.verdict == verdict, case
    assert outcome.response.reason_codes == reasons, case
    assert outcome.lookup_status == "not_attempted", case


# --- R9 interleavings: the final read is the truth ------------------------------------------------
# Each test below forces ONE specific interleaving through a session-factory wrapper (the n-th
# session the service opens is the final read; the hook runs just before it). They prove that
# interleaving only, not isolation against every possible concurrent update.


def _service_with_hook(registry: Engine, hmac_key: bytes, screening_cache, *, before_open, action):
    factory = make_session_factory(registry)
    opened = {"n": 0}

    def hooked_factory():
        opened["n"] += 1
        if opened["n"] == before_open:
            action()
        return factory()

    service = TransferRiskService(
        hooked_factory,  # type: ignore[arg-type]
        hmac_key,
        NameInquiryMock({}),
        screening_cache,
        clock=lambda: NOW,
    )
    return service, opened


def test_r9_evidence_retracted_after_a_preflight_that_skipped_the_provider_is_never_green(
    registry, hmac_key, screening_cache
) -> None:
    """Preflight sees active verified evidence (provider skipped); it is retracted before the final
    read. The final answer must be grey `no_data` with the lookup not attempted, never green."""
    _add_evidence(
        registry,
        hmac_key,
        FREE,
        source="mod_confirmed",
        status="verified",
        expires_at=NOW + timedelta(days=30),
    )

    def retract() -> None:
        with Session(registry) as session, session.begin():
            session.query(Evidence).update({"status": "retracted"})

    service, opened = _service_with_hook(
        registry, hmac_key, screening_cache, before_open=2, action=retract
    )
    provider = CountingProvider()

    outcome = service.assess_with_lookup(_req(FREE), "r9d", account_lookup=provider)

    assert opened["n"] == 2 and provider.calls == 0
    assert outcome.lookup_status == "not_attempted"
    assert outcome.response.verdict == "grey" and outcome.response.reason_codes == ["no_data"]


def test_r9_historical_verified_evidence_added_while_the_provider_runs_makes_the_final_amber(
    registry, svc, hmac_key
) -> None:
    provider = CountingProvider(
        on_call=lambda: _add_evidence(
            registry,
            hmac_key,
            FREE,
            source="mod_confirmed",
            status="verified",
            expires_at=NOW - timedelta(days=20),
        )
    )

    response = svc.assess(_req(FREE), "r9e", account_lookup=provider)

    assert provider.calls == 1
    assert response.verdict == "amber" and "historical_fraud_report" in response.reason_codes
    assert "no_known_risk" not in response.reason_codes


def test_r9_an_unverified_report_added_after_the_preflight_beats_4b_with_rule_5(
    registry, hmac_key, screening_cache
) -> None:
    """Unique owner, nothing against it at preflight (no provider call); an unverified report lands
    before the final read, so the answer is amber `unverified_reports`, not the 4b green."""

    def report() -> None:
        _add_evidence(
            registry,
            hmac_key,
            ALPHA,
            source="user_report",
            status="unverified",
            expires_at=NOW + timedelta(days=10),
        )

    service, opened = _service_with_hook(
        registry, hmac_key, screening_cache, before_open=2, action=report
    )
    provider = CountingProvider()

    response = service.assess(_req(ALPHA), "r9f", account_lookup=provider)

    assert opened["n"] == 2 and provider.calls == 0
    assert response.verdict == "amber" and response.reason_codes == ["unverified_reports"]
    assert "registry_official_account" not in response.reason_codes
