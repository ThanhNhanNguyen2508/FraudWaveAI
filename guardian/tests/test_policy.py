"""The ScamShield decision table (section 3) and the registry-backed contradictions."""

import pytest

from fraudweave_guardian.engine import GuardianEngine
from tests.conftest import NOW, TEST_KEY, FakePredictor, RecordingCache, screen_request


@pytest.fixture
def setup(directory):
    predictor = FakePredictor()
    cache = RecordingCache()
    engine = GuardianEngine(predictor, directory, TEST_KEY, cache, clock=lambda: NOW)
    return predictor, cache, engine


def run(setup, text, **request_kwargs):
    _, _, engine = setup
    return engine.screen(screen_request(text, **request_kwargs))


def codes(result):
    return [c.code for c in result.contradictions]


def test_plain_link_is_silent(setup):
    predictor, _, _ = setup
    text = predictor.add("xem cái này nè https://random-blog.com", voice="none")
    result = run(setup, text)
    assert result.tier == 0 and result.screening_id is None and result.claim_context is None


def test_mentioning_an_org_with_its_official_link_is_silent(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "VCB đang có KM nè, vietcombank.com.vn/uu-dai", voice="mentions", spans=(("ORG", "VCB"),)
    )
    assert run(setup, text).tier == 0


def test_speaking_as_a_bank_with_a_lookalike_link_is_deleted(setup):
    predictor, cache, _ = setup
    text = predictor.add(
        "VIETCOMBANK: Diem sap het han. Chi tiet: diem-vn-vcbank[.]com",
        spans=(("ORG", "VIETCOMBANK"),),
        pressures=("urgency",),
        p_scam=0.3,  # the model under-reads it; the registry still decides
    )
    result = run(setup, text)
    assert result.tier == 3
    assert {"C1", "C4", "C7"} <= set(codes(result))
    assert result.claim_context.claimed_org_id == "gd_vietcombank"
    assert result.screening_id in cache.items


def test_speaking_as_a_bank_without_any_action_is_silent(setup):
    predictor, _, _ = setup
    text = predictor.add("MoMo: Ban vua nhan 50.000d tu Nguyen Van A", spans=(("ORG", "MoMo"),))
    result = run(setup, text)
    assert result.tier == 0 and result.screening_id is None


def test_genuine_otp_message_is_silent(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "Mã OTP Vietcombank của bạn là 123456, không chia sẻ cho ai.",
        spans=(("ORG", "Vietcombank"),),
    )
    assert run(setup, text).tier == 0


def test_official_domain_with_low_model_score_is_silent(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "Vietcombank: cập nhật ứng dụng tại vietcombank.com.vn",
        spans=(("ORG", "Vietcombank"),),
        actions=("click_link",),
        p_scam=0.2,
    )
    assert run(setup, text).tier == 0


def test_police_asking_for_a_transfer_is_c6_and_deleted(setup):
    predictor, cache, _ = setup
    text = predictor.add(
        "Công an quận 1: chuyển tiền vào tài khoản tạm giữ MB 0912345678, giữ bí mật.",
        spans=(("ORG", "Công an quận 1"),),
        actions=("transfer_money",),
        pressures=("secrecy", "authority"),
        lure="authority_impersonation",
        p_scam=0.99,
    )
    result = run(setup, text)
    assert result.tier == 3
    assert {"C1", "C6", "C7"} <= set(codes(result))
    assert result.evidence_candidate is not None
    assert result.evidence_candidate.indicators[0].startswith("rk_")
    assert cache.items[result.screening_id].claimed_org_id == "gd_cong_an"


def test_teacher_asking_to_pay_a_non_declared_fund_account(setup):
    predictor, cache, _ = setup
    text = predictor.add(
        "Mình là cô Hạnh GVCN lớp 5A, phụ huynh chuyển quỹ vào MB 0071001234567 trước tối nay nhé.",
        spans=(("ROLE", "GVCN"),),
        actions=("transfer_money",),
        pressures=("urgency",),
    )
    result = run(setup, text)
    assert result.tier == 3 and "C1" in codes(result)
    assert result.scam_type == "fake_fundraising"
    context = cache.items[result.screening_id]
    assert context.claimed_role == "teacher" and context.guild_hash == "g_demo_lop5a"
    assert context.source == "discord_message" and context.soft_signals == ["C7"]


def test_teacher_paying_the_declared_fund_account_is_silent_but_keeps_the_claim(setup):
    predictor, cache, _ = setup
    text = predictor.add(
        "Cô Hạnh GVCN: phụ huynh chuyển quỹ lớp vào MB 9990000000002 nhé.",
        spans=(("ROLE", "GVCN"),),
        actions=("transfer_money",),
    )
    result = run(setup, text)
    assert result.tier == 0 and result.contradictions == []
    assert result.screening_id in cache.items  # the "Chuyển khoản" button can still carry it


def test_asking_to_verify_a_forwarded_scam_is_never_deleted(setup):
    predictor, _, _ = setup
    text = predictor.add(
        'Tin này thật không: "Vietcombank: tài khoản bị khoá, vào vietcombank-xacthuc.com"',
        voice="forwards_or_asks_verify",
        spans=(("ORG", "Vietcombank"),),
        lure="account_locked_verify",
        p_scam=0.99,
    )
    result = run(setup, text)
    assert result.tier == 2 and "C4" in codes(result)


def test_unknown_org_uses_the_model_and_soft_signals(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "Ví Bờ Cát: bạn trúng quà, bấm [URL] để nhận trong hôm nay",
        spans=(("ORG", "Ví Bờ Cát"),),
        actions=("click_link",),
        pressures=("urgency", "reward"),
        lure="fake_reward",
        p_scam=0.95,
    )
    result = run(setup, text)
    assert result.tier == 2 and codes(result) == ["C7"]
    assert result.claim_context.claimed_org_raw == "Ví Bờ Cát"
    assert result.claim_context.claimed_org_id is None


def test_medium_model_score_only_notifies_moderators(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "Ví Bờ Cát: nhận quà tại quầy",
        spans=(("ORG", "Ví Bờ Cát"),),
        actions=("reply_or_confirm",),
        lure="fake_reward",
        p_scam=0.6,
    )
    assert run(setup, text).tier == 1


def test_new_sender_is_a_soft_signal(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "Ví Bờ Cát: trả lời Y để nhận quà",
        spans=(("ORG", "Ví Bờ Cát"),),
        actions=("reply_or_confirm",),
        lure="fake_reward",
        p_scam=0.85,
    )
    assert run(setup, text, account_age=400, joined_age=100).tier == 1  # model alone: mods only
    result = run(setup, text, account_age=1, joined_age=0)
    assert result.tier == 2 and "C9" in codes(result)


def test_otp_request_is_c8(setup):
    predictor, _, _ = setup
    text = predictor.add(
        "Ngân hàng Mưa Sớm: đọc mã OTP cho nhân viên để mở khoá",
        spans=(("ORG", "Ngân hàng Mưa Sớm"),),
        actions=("give_otp_or_credentials",),
        lure="account_locked_verify",
        p_scam=0.97,
    )
    result = run(setup, text)
    assert result.tier == 2 and "C8" in codes(result)


def test_empty_message_is_silent(setup):
    result = run(setup, "   ")
    assert result.tier == 0 and result.indicators == []


def test_silent_results_carry_no_contradictions_or_scam_type(setup):
    predictor, _, _ = setup
    text = predictor.add("hôm nay trời đẹp", voice="none", pressures=("urgency",))
    result = run(setup, text)
    assert result.tier == 0 and result.contradictions == [] and result.scam_type is None
