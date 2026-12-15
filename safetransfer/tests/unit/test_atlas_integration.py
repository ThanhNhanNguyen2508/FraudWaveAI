"""FraudWave Atlas integration: the graph lead may only raise to AMBER, and nothing raw leaves."""

import itertools
import json
from dataclasses import replace
from uuid import uuid4

import pytest

from fraudweave.common import scam_dna
from fraudweave.common.contracts import (
    ClaimContext,
    EvidenceCreateRequest,
    EvidenceCreateResponse,
    Indicator,
    NormalizedRecipient,
    TransferRiskRequest,
    TransferRiskResponse,
)
from fraudweave.config import ConfigError, NetworkSettings, parse_network_settings
from fraudweave.integrations import atlas
from fraudweave.safetransfer.policy import NETWORK_ASSOCIATION, PolicyInput, decide

KEY = b"unit-test-only-hmac-key-0123456789abcdef"
RK = "rk_" + "a" * 32


def _every_policy_input():
    space = itertools.product(
        ("none", "resolved", "unresolved"),
        (False, True),  # never_asks
        ("none", "declared_accounts_only", "open"),
        (None, "police", "teacher"),
        ("unknown", "personal", "organization"),
        (False, True),  # match_official
        (False, True),  # match_declared
        (0, 1),  # verified
        (0, 1),  # unverified
        (0, 1),  # historical
        ("absent", "invalid"),
        ("none", "unique", "ambiguous"),
        ("not_attempted", "ok", "timeout"),
    )
    names = (
        "org_claim",
        "org_never_asks_transfer",
        "group_claim",
        "claimed_role",
        "holder_type",
        "match_official",
        "match_declared",
        "verified_evidence",
        "unverified_evidence",
        "historical_verified",
        "screening_state",
        "registry_match",
        "lookup_status",
    )
    for values in space:
        try:
            yield PolicyInput(**dict(zip(names, values, strict=True)))
        except ValueError:
            continue  # inconsistent combinations are refused by the policy itself


def test_a_graph_lead_can_only_raise_grey_or_no_known_risk_to_amber() -> None:
    changed = total = 0
    for facts in _every_policy_input():
        total += 1
        without, with_lead = decide(facts), decide(replace(facts, network_lead=True))
        assert with_lead.contradiction_codes == without.contradiction_codes
        if with_lead == without:
            continue
        changed += 1
        assert with_lead.verdict == "amber"
        assert NETWORK_ASSOCIATION in with_lead.reason_codes
        assert facts.registry_match == "none"  # never an organisation's official account
        assert without.verdict in ("grey", "amber") or "no_known_risk" in without.reason_codes
    assert total > 10_000 and changed > 0


def test_unclaimed_unknown_payee_goes_from_grey_to_amber() -> None:
    assert decide(PolicyInput()).verdict == "grey"
    assert decide(PolicyInput(network_lead=True)).verdict == "amber"
    assert decide(PolicyInput(network_lead=True, verified_evidence=1)).verdict == "red"


@pytest.mark.parametrize("url", ["http://atlas.example.org", "ftp://localhost", "localhost:8800"])
def test_atlas_url_must_be_https_or_local(url: str) -> None:
    with pytest.raises(ConfigError):
        parse_network_settings({"FW_ATLAS_URL": url})


def test_atlas_is_off_by_default_and_local_http_is_allowed() -> None:
    assert parse_network_settings({}).url == ""
    on = parse_network_settings(
        {"FW_ATLAS_URL": "http://127.0.0.1:8800/", "FW_ATLAS_KEY": "atlas-test-key"}
    )
    assert on.url == "http://127.0.0.1:8800" and "atlas-test-key" not in repr(on)


def test_an_unreachable_atlas_means_no_lead() -> None:
    network = NetworkSettings(url="http://127.0.0.1:9", timeout_ms=200)
    assert atlas.AtlasNetwork(network).lead(RK, mode="demo") is False


def _response(**extra) -> TransferRiskResponse:
    payee = NormalizedRecipient(
        bank_bin="970422",
        bank_short="MB",
        account_masked="******1001",
        recipient_key=RK,
        kind="account",
        source="manual",
    )
    base = {"verdict": "red", "recommended_action": "cancel", "recipient": payee}
    return TransferRiskResponse(**base, policy_version="st-policy-0.4", latency_ms=1, **extra)


def test_a_mirrored_check_carries_no_raw_number_memo_or_amount() -> None:
    body = TransferRiskRequest(
        recipient={"bank": "MB", "account_no": "9990007701001"},
        amount_band="1m_10m",
        screening_id="scr_abc",
        claim_context=ClaimContext(
            claimed_org_raw="EVN 9990007701001",
            guild_hash="g_demo",
            source="user_declared",
        ),
        transfer_memo="secret memo",
        mode="demo",
    )
    event = atlas.transfer_event(body, _response())
    sent = json.dumps(event)
    assert "9990007701001" not in sent and "secret memo" not in sent
    assert event["amount_band"] == "1m_10m"  # the band is what SafeTransfer itself may store
    assert event["indicators"][0] == {
        "type": "account",
        "key": RK,
        "display": "******1001",
        "bank": "MB",
    }
    assert event["is_synthetic"] is True and event["join_key"] == "scr_abc"


@pytest.mark.parametrize(
    ("account", "synthetic"), [("9990007701001", True), ("9991000000123", False)]
)
def test_synthetic_accounts_stay_synthetic_whoever_reports_them(
    account: str, synthetic: bool
) -> None:
    body = EvidenceCreateRequest(
        indicator_input={"recipient": {"bank": "MB", "account_no": account}},
        scam_type="investment",
        source="mod_confirmed",
    )
    response = EvidenceCreateResponse(
        evidence_id=uuid4(), status="verified", merged=False, distinct_reporters=1
    )
    event = atlas.evidence_event(body, response, KEY)
    assert event["kind"] == "mod_confirm" and event["is_synthetic"] is synthetic
    assert account not in json.dumps(event)

    check = TransferRiskRequest(
        recipient={"bank": "MB", "account_no": account}, amount_band="lt_1m"
    )
    assert atlas.transfer_event(check, _response())["is_synthetic"] is synthetic


def test_phones_are_keyed_and_links_lose_their_query() -> None:
    phone = atlas._phone("+84912345678", KEY)
    assert phone == atlas._phone("0912 345 678", KEY)
    assert "912345678" not in json.dumps(phone) and phone["display"] == "09******78"
    assert atlas._link("https://evil[.]demo/x?phone=0912345678")["key"] == "evil.demo/x"
    assert atlas._link("zalo.me/0912345678") == {
        "type": "domain",
        "key": "zalo.me",
        "display": "zalo.me",
    }


def test_screening_mirrors_guardian_indicators_without_raw_values() -> None:
    class Result:
        tier = 2
        screening_id = "scr_x"
        claim_context = None
        contradictions: list = []
        scam_type = "impersonation_org"
        indicators = [
            Indicator(type="account", key=RK, display="MB ******1001"),
            Indicator(type="phone", key="+84912345678", display="+84912***678"),
            Indicator(type="domain", key="evil.demo", display="evil[.]demo"),
        ]

    class Message:
        text = "Công an yêu cầu chuyển tiền vào tài khoản tạm giữ để xác minh ngay trong hôm nay"

    class Body:
        guild_hash = "g_demo"
        message = Message()

    event = atlas.screening_event(Body(), Result(), KEY, demo=False)
    assert "84912345678" not in json.dumps(event)
    assert [i["type"] for i in event["indicators"]] == ["account", "phone", "domain"]
    assert "script_sig" not in event
    signed = atlas.screening_event(Body(), Result(), KEY, demo=False, script=True)
    assert len(signed["script_sig"]) == 344 and "tạm giữ" not in json.dumps(signed)
    Result.tier = 0
    assert atlas.screening_event(Body(), Result(), KEY, demo=False) is None


def test_script_fingerprint_is_keyed_stable_and_off_by_default() -> None:
    text = (
        "EVN hoàn tiền điện 1.200.000đ, truy cập abc.demo "
        "rồi chuyển vào MB 9990007701001 ngay hôm nay"
    )
    same = (
        "EVN hoan tien dien 5.000.000đ, truy cap xyz.demo "
        "roi chuyen vao VCB 9990000000123 ngay hom nay"
    )
    sig = scam_dna.signature(text, KEY)
    assert sig == scam_dna.signature(same, KEY) != scam_dna.signature(text, b"another-key" * 4)
    assert "9990007701001" not in scam_dna.normalize(text)[0]
    assert scam_dna.signature("chào bạn", KEY) is None
    assert parse_network_settings({}).script_sig is False


def test_nothing_is_queued_when_atlas_is_off() -> None:
    before = atlas._queue.qsize()
    atlas.send(NetworkSettings(), {"event_id": "x"})
    assert atlas._queue.qsize() == before
