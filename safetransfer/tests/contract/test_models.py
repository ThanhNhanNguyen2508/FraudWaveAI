"""Contract tests: examples from contract v0.1 section 4.2 / 5.1 must validate."""

import pytest
from pydantic import ValidationError

from fraudweave.common.contracts import (
    ClaimContext,
    Contradiction,
    EvidenceCreateRequest,
    EvidenceCreateResponse,
    EvidenceRecord,
    Indicator,
    IndicatorInput,
    NormalizedRecipient,
    RecipientInput,
    TransferRiskRequest,
    TransferRiskResponse,
)

RK = "rk_" + "3f9a" * 8

REQUEST_EXAMPLE = {
    "recipient": {"bank": "VCB", "account_no": "0071001234567"},
    "amount_band": "1m_10m",
    "screening_id": "scr_9f2c",
    "claim_context": {
        "claimed_org_raw": "EVN HCMC",
        "claimed_role": "org_staff",
        "source": "user_declared",
    },
    "transfer_memo": "thanh toan tien dien",
    "mode": "live",
}

RESPONSE_EXAMPLE = {
    "verdict": "red",
    "recommended_action": "cancel",
    "recipient": {
        "bank_bin": "970436",
        "bank_short": "VCB",
        "account_masked": "*********4567",
        "recipient_key": RK,
        "kind": "account",
        "source": "manual",
    },
    "claim_used": {"claimed_org_id": "evn_hcmc", "source": "user_declared"},
    "name_inquiry": {
        "holder_name_masked": "NGUYEN V*** A",
        "holder_type": "personal",
        "source": "mock",
    },
    "contradictions": [
        {
            "code": "C2",
            "severity": "hard",
            "reason_code": "payee_not_official_account",
            "message_vi": "Tài khoản này không nằm trong danh sách chính thức.",
            "evidence_ids": [],
        }
    ],
    "evidence_summary": {
        "verified": 0,
        "unverified": 1,
        "distinct_reporters": 1,
        "scam_types": ["impersonation_org"],
        "last_seen": "2026-11-20T08:00:00Z",
    },
    "evidence": [],
    "official_alternative": {
        "org_name": "EVN HCMC",
        "hotline": "19009000",
        "source_url": "https://example.invalid/evn",
    },
    "policy_version": "st-policy-0.1",
    "latency_ms": 42,
}


def _recipient(**overrides: str) -> dict[str, str]:
    base = {
        "bank_bin": "970436",
        "bank_short": "VCB",
        "account_masked": "******6789",
        "recipient_key": RK,
        "kind": "account",
        "source": "manual",
    }
    return {**base, **overrides}


def test_transfer_risk_request_example_validates() -> None:
    req = TransferRiskRequest.model_validate(REQUEST_EXAMPLE)

    assert req.amount_band == "1m_10m"
    assert req.claim_context is not None
    assert req.claim_context.claimed_role == "org_staff"


def test_transfer_risk_request_defaults_to_live_mode() -> None:
    req = TransferRiskRequest.model_validate(
        {"recipient": {"vietqr_payload": "000201"}, "amount_band": "lt_1m"}
    )

    assert req.mode == "live"
    assert req.screening_id is None


def test_transfer_risk_response_example_validates() -> None:
    resp = TransferRiskResponse.model_validate(RESPONSE_EXAMPLE)

    assert resp.verdict == "red"
    assert resp.contradictions[0].severity == "hard"


def test_response_allows_minimal_payload_without_optional_blocks() -> None:
    minimal = {
        k: RESPONSE_EXAMPLE[k]
        for k in ("verdict", "recommended_action", "recipient", "policy_version", "latency_ms")
    }

    resp = TransferRiskResponse.model_validate(minimal)

    assert resp.contradictions == []
    assert resp.official_alternative is None


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"bank": "VCB"},
        {"account_no": "123456"},
        {"bank": "VCB", "account_no": None},
    ],
)
def test_recipient_input_needs_payload_or_bank_and_account(payload: dict) -> None:
    with pytest.raises(ValidationError):
        RecipientInput.model_validate(payload)


def test_recipient_input_accepts_either_form() -> None:
    assert RecipientInput.model_validate({"vietqr_payload": "000201"}).vietqr_payload
    assert RecipientInput.model_validate({"bank": "VCB", "account_no": "0071 001"}).bank == "VCB"


def test_raw_account_and_memo_do_not_appear_in_repr() -> None:
    rec = RecipientInput(bank="VCB", account_no="0071001234567")
    req = TransferRiskRequest.model_validate(REQUEST_EXAMPLE)

    assert "0071001234567" not in repr(rec)
    assert "thanh toan tien dien" not in repr(req)


@pytest.mark.parametrize(
    ("model", "payload"),
    [
        (TransferRiskRequest, {**REQUEST_EXAMPLE, "amount_band": "5m"}),
        (TransferRiskRequest, {**REQUEST_EXAMPLE, "mode": "test"}),
        (TransferRiskRequest, {**REQUEST_EXAMPLE, "surprise": 1}),
        (TransferRiskResponse, {**RESPONSE_EXAMPLE, "verdict": "blue"}),
        (TransferRiskResponse, {**RESPONSE_EXAMPLE, "recommended_action": "ignore"}),
        (ClaimContext, {"source": "email"}),
        (ClaimContext, {"source": "user_declared", "claimed_role": "king"}),
        (ClaimContext, {"source": "user_declared", "soft_signals": ["C2"]}),
        (Contradiction, {"code": "C10", "severity": "hard", "reason_code": "x", "message_vi": "x"}),
        (Indicator, {"type": "email", "key": "a", "display": "a"}),
    ],
)
def test_invalid_values_are_rejected(model: type, payload: dict) -> None:
    with pytest.raises(ValidationError):
        model.model_validate(payload)


@pytest.mark.parametrize("code", ["C1", "C2", "C3", "C4", "C5", "C6"])
def test_c1_to_c6_must_be_hard(code: str) -> None:
    assert Contradiction(code=code, severity="hard", reason_code="x", message_vi="x")
    with pytest.raises(ValidationError):
        Contradiction(code=code, severity="soft", reason_code="x", message_vi="x")


@pytest.mark.parametrize("code", ["C7", "C8", "C9"])
def test_c7_to_c9_must_be_soft(code: str) -> None:
    assert Contradiction(code=code, severity="soft", reason_code="x", message_vi="x")
    with pytest.raises(ValidationError):
        Contradiction(code=code, severity="hard", reason_code="x", message_vi="x")


def test_response_side_formats_are_not_regex_checked() -> None:
    rec = NormalizedRecipient.model_validate(
        _recipient(bank_bin="970436x", recipient_key="rk_new_format", account_masked="***4567")
    )

    assert rec.bank_bin == "970436x"


def test_response_models_ignore_unknown_fields_at_every_level() -> None:
    payload = {
        **RESPONSE_EXAMPLE,
        "new_top_level": 1,
        "recipient": {**RESPONSE_EXAMPLE["recipient"], "new_nested": True},
        "contradictions": [{**RESPONSE_EXAMPLE["contradictions"][0], "extra": "x"}],
    }

    resp = TransferRiskResponse.model_validate(payload)

    assert resp.verdict == "red"
    assert not hasattr(resp, "new_top_level")


def test_evidence_read_models_ignore_unknown_fields() -> None:
    record = EvidenceRecord.model_validate(
        {
            "evidence_id": "8f14e45f-ceea-467a-9575-1a1b2c3d4e5f",
            "indicator": {"type": "account", "key": RK, "display": "******6789", "x": 1},
            "scam_type": "impersonation_org",
            "source": "mod_confirmed",
            "status": "verified",
            "first_seen": "2026-11-20T08:00:00Z",
            "last_seen": "2026-11-20T08:00:00Z",
            "expires_at": "2027-05-19T08:00:00Z",
            "new_field": 1,
        }
    )
    created = EvidenceCreateResponse.model_validate(
        {
            "evidence_id": str(record.evidence_id),
            "status": "verified",
            "merged": False,
            "distinct_reporters": 1,
            "new_field": 1,
        }
    )

    assert created.merged is False


@pytest.mark.parametrize(
    ("model", "payload"),
    [
        (RecipientInput, {"bank": "VCB", "account_no": "123456", "extra": 1}),
        (ClaimContext, {"source": "user_declared", "extra": 1}),
        (TransferRiskRequest, {**REQUEST_EXAMPLE, "extra": 1}),
        (
            TransferRiskRequest,
            {**REQUEST_EXAMPLE, "recipient": {"vietqr_payload": "x", "extra": 1}},
        ),
        (IndicatorInput, {"phone": "+84901234567", "extra": 1}),
        (
            EvidenceCreateRequest,
            {
                "indicator_input": {"phone": "+84901234567"},
                "scam_type": "other",
                "source": "user_report",
                "extra": 1,
            },
        ),
    ],
)
def test_request_models_reject_unknown_fields(model: type, payload: dict) -> None:
    with pytest.raises(ValidationError):
        model.model_validate(payload)


def test_masked_account_example_from_contract_validates() -> None:
    assert NormalizedRecipient.model_validate(_recipient(account_masked="*********4567"))


def test_evidence_record_requires_timezone_aware_datetimes() -> None:
    base = {
        "evidence_id": "8f14e45f-ceea-467a-9575-1a1b2c3d4e5f",
        "indicator": {"type": "account", "key": RK, "display": "******6789"},
        "scam_type": "impersonation_org",
        "source": "mod_confirmed",
        "status": "verified",
        "first_seen": "2026-11-20T08:00:00Z",
        "last_seen": "2026-11-20T08:00:00Z",
        "expires_at": "2027-05-19T08:00:00Z",
    }
    assert EvidenceRecord.model_validate(base).distinct_reporters == 1

    with pytest.raises(ValidationError):
        EvidenceRecord.model_validate({**base, "first_seen": "2026-11-20T08:00:00"})


def test_hidden_fields_stay_out_of_repr() -> None:
    ind = IndicatorInput(phone="+84901234567")
    rec = NormalizedRecipient.model_validate({**_recipient(), "qr_memo": "secret memo"})

    assert "+84901234567" not in repr(ind)
    assert "secret memo" not in repr(rec)


def test_indicator_input_needs_exactly_one() -> None:
    with pytest.raises(ValidationError):
        IndicatorInput(phone="+84901234567", url="https://x.invalid")
    with pytest.raises(ValidationError):
        IndicatorInput()


def test_response_defaults_for_demo_and_reason_codes() -> None:
    resp = TransferRiskResponse.model_validate(RESPONSE_EXAMPLE)

    assert resp.demo_data_used is False
    assert resp.reason_codes == []


def test_evidence_create_request_validates_enums() -> None:
    req = EvidenceCreateRequest.model_validate(
        {
            "indicator_input": {"recipient": {"vietqr_payload": "000201"}},
            "scam_type": "impersonation_role",
            "source": "mod_confirmed",
            "reporter_hash": "r_abc",
        }
    )

    assert req.source_url is None
    assert req.screening_id is None
    with pytest.raises(ValidationError):
        EvidenceCreateRequest.model_validate(
            {"indicator_input": {}, "scam_type": "nope", "source": "user_report"}
        )
