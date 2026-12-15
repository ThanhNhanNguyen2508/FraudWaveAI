"""Reason codes and Vietnamese user copy (K04, T-17); user-facing Vietnamese lives only there."""

import pytest

from fraudweave.common.reasons import (
    ACTION_LABELS_VI,
    CONTRADICTION_REASON_CODES,
    GREEN_DISCLAIMER_VI,
    GROUP_FUND_MESSAGES_VI,
    MESSAGES_VI,
    NO_KNOWN_RISK_LABEL_VI,
    REGISTRY_OFFICIAL_LABEL_VI,
    VERDICT_LABELS_VI,
    build_contradiction,
    message_vi,
)

POLICY_REASON_CODES = {
    "registry_conflict",
    "matches_official_account",
    "matches_declared_account",
    "unverified_reports_on_official",
    "unverified_reports",
    "org_not_in_registry",
    "no_data",
    # st-policy-0.3 (SPEC s4b.4)
    "historical_fraud_report",
    "no_known_risk",
    "account_lookup_invalid",
    "account_lookup_failed",
    # st-policy-0.4 (SPEC s4d.2)
    "registry_official_account",
    # rule 5 with a graph lead (FraudWave Atlas)
    "network_association",
    # reserved (Scam DNA): no rule emits it, the copy exists for consumers
    "script_similarity",
}


def test_contradiction_reason_codes_match_the_contract() -> None:
    # contract v0.1 s6 names
    assert CONTRADICTION_REASON_CODES == {
        "C2": "payee_not_official_account",
        "C3": "personal_holder_for_org_claim",
        "C5": "confirmed_indicator",
        "C6": "org_never_asks_transfer",
    }


def test_every_reason_code_has_a_message() -> None:
    expected = (
        POLICY_REASON_CODES | set(CONTRADICTION_REASON_CODES.values()) | {"screening_expired"}
    )

    assert set(MESSAGES_VI) == expected
    assert all(message_vi(code).strip() for code in expected)


def test_grey_copy_is_exactly_the_spec_text() -> None:
    assert message_vi("no_data") == (
        "Chưa có dữ liệu về tài khoản này — điều này không có nghĩa là an toàn."
    )


@pytest.mark.parametrize(
    "code",
    [
        "matches_official_account",
        "matches_declared_account",
        "unverified_reports_on_official",
        "no_known_risk",
    ],
)
def test_green_copy_never_says_safe(code: str) -> None:
    # SPEC s4: never use "an toàn" for green
    text = message_vi(code, subject="EVN-demo", source="https://example.invalid").casefold()

    assert "an toàn" not in text
    assert "an toan" not in text


def test_only_the_grey_copy_mentions_safety() -> None:
    mentions = {code for code in MESSAGES_VI if "an toàn" in message_vi(code)}
    group_mentions = {
        code for code in GROUP_FUND_MESSAGES_VI if "an toàn" in message_vi(code, group_fund=True)
    }

    assert mentions == {"no_data"}
    assert group_mentions == set()


def test_official_match_copy_names_the_org_and_the_source() -> None:
    text = message_vi(
        "matches_official_account", subject="EVN-demo", source="https://example.invalid"
    )

    assert "EVN-demo" in text
    assert "https://example.invalid" in text


def test_subject_text_is_inserted_literally() -> None:
    # org names come from the registry; braces must not be interpreted as format fields
    text = message_vi("payee_not_official_account", subject="Org {0} {x}")

    assert "Org {0} {x}" in text


def test_defaults_are_used_when_subject_is_missing() -> None:
    assert "{" not in message_vi("payee_not_official_account")
    assert "{" not in message_vi("matches_official_account")
    assert "{" not in message_vi("org_never_asks_transfer")


def test_unknown_reason_code_raises() -> None:
    with pytest.raises(KeyError):
        message_vi("not_a_code")


@pytest.mark.parametrize("code", ["C2", "C3", "C5", "C6"])
def test_build_contradiction(code: str) -> None:
    c = build_contradiction(code, subject="VCB-demo")

    assert c.code == code
    assert c.severity == "hard"
    assert c.reason_code == CONTRADICTION_REASON_CODES[code]
    assert c.message_vi == message_vi(c.reason_code, subject="VCB-demo")
    assert c.evidence_ids == []


def test_contract_example_copy_for_c3() -> None:
    # contract v0.1 s5.1 example text
    assert build_contradiction("C3").message_vi == (
        "Người nhận là cá nhân, nhưng người gửi tự xưng là tổ chức."
    )


def test_c2_group_fund_copy_talks_about_the_group_fund_not_an_org() -> None:
    # golden R3: a treasurer/teacher speaks for a group, not an organisation
    c = build_contradiction("C2", subject="EVN-demo", group_fund=True)

    assert c.reason_code == "payee_not_official_account"  # same code, wording only
    assert c.message_vi == "Tài khoản này không khớp tài khoản quỹ mà nhóm đã khai báo."
    assert "tổ chức" not in c.message_vi
    assert "chính thức" not in c.message_vi


def test_c2_keeps_the_org_wording_by_default() -> None:
    assert (
        "tài khoản chính thức của EVN-demo"
        in build_contradiction("C2", subject="EVN-demo").message_vi
    )


@pytest.mark.parametrize("code", ["C3", "C5", "C6"])
def test_group_fund_wording_exists_only_for_c2(code: str) -> None:
    with pytest.raises(KeyError):
        build_contradiction(code, group_fund=True)


def test_registry_conflict_copy_fits_official_and_declared_matches() -> None:
    # rule 2 fires on match_official or match_declared
    text = message_vi("registry_conflict")

    assert "đã đăng ký hoặc đã khai báo" in text
    assert "danh sách chính thức" not in text
    assert "tổng đài" not in text


def test_unverified_reports_on_match_copy_promises_no_follow_up() -> None:
    # no code forwards reports to a moderator yet, so the copy must not claim it
    text = message_vi("unverified_reports_on_official")

    assert "kiểm duyệt" not in text
    assert "đã chuyển" not in text
    assert "chính thức" not in text  # also used for a declared match


@pytest.mark.parametrize("code", ["C1", "C4", "C7", "C8", "C9"])
def test_codes_outside_the_mvp_cannot_be_built(code: str) -> None:
    # C1/C4 are Guardian-side; C7-C9 are reserved and do not take part in the verdict (D-039)
    with pytest.raises(KeyError):
        build_contradiction(code)


# --- labels the web page shows (T-23) ------------------------------------------------------------


def test_every_verdict_and_action_has_a_label_and_none_claims_safety() -> None:
    from fraudweave.common.reasons import ACTION_LABELS_VI, VERDICT_LABELS_VI

    assert set(VERDICT_LABELS_VI) == {"red", "amber", "grey", "green"}
    assert set(ACTION_LABELS_VI) == {"cancel", "verify_by_call", "proceed"}
    for text in (*VERDICT_LABELS_VI.values(), *ACTION_LABELS_VI.values()):
        assert "an toàn" not in text.lower()
    assert VERDICT_LABELS_VI["green"].startswith("Xanh")


def test_reason_messages_keep_known_codes_and_leave_out_unknown_ones() -> None:
    from fraudweave.common.reasons import reason_messages_vi

    found = reason_messages_vi(["no_data", "not_a_real_code", "org_not_in_registry"])

    assert set(found) == {"no_data", "org_not_in_registry"}
    assert found["no_data"] == MESSAGES_VI["no_data"]


def test_reason_messages_put_the_org_name_in_as_plain_text() -> None:
    from fraudweave.common.reasons import reason_messages_vi

    found = reason_messages_vi(["matches_official_account"], subject="<b>EVN</b>")

    assert "<b>EVN</b>" in found["matches_official_account"]  # left as text for the page to show


def test_new_v03_copy_is_exactly_the_spec_text() -> None:
    # SPEC s4b.4
    assert message_vi("no_known_risk") == (
        "Chưa phát hiện dấu hiệu lừa đảo. "
        "Không tìm thấy cảnh báo trong các nguồn dữ liệu đã kiểm tra."
    )
    assert message_vi("account_lookup_invalid") == (
        "Không xác nhận được thông tin tài khoản. Vui lòng kiểm tra lại số tài khoản và ngân hàng."
    )
    assert message_vi("account_lookup_failed") == "Không tra được tên chủ tài khoản lúc này."
    assert message_vi("historical_fraud_report") == (
        "Tài khoản này từng xuất hiện trong cảnh báo đã được xác minh của cơ quan chức năng "
        "hoặc moderator (đã quá thời hạn theo dõi). Hãy xác minh trực tiếp trước khi chuyển."
    )


def test_green_labels_and_the_disclaimer_follow_the_spec() -> None:
    assert VERDICT_LABELS_VI["green"] == "Xanh: khớp thông tin đã biết"  # rule 4, as in 0.2
    assert NO_KNOWN_RISK_LABEL_VI == "Xanh: chưa phát hiện dấu hiệu lừa đảo"  # rule 5b
    assert GREEN_DISCLAIMER_VI == (
        "Kết quả không đảm bảo giao dịch an toàn tuyệt đối. "
        "Vui lòng kiểm tra người nhận trước khi chuyển tiền."
    )


def test_no_user_copy_calls_a_green_safe_or_confirms_no_fraud() -> None:
    green_copy = [
        NO_KNOWN_RISK_LABEL_VI,
        VERDICT_LABELS_VI["green"],
        ACTION_LABELS_VI["proceed"],
        message_vi("no_known_risk"),
        message_vi("matches_official_account"),
        message_vi("matches_declared_account"),
    ]
    forbidden = ("tài khoản an toàn", "đã xác nhận không lừa đảo")

    for text in green_copy:
        assert not any(phrase in text.casefold() for phrase in forbidden), text
        assert "an toàn" not in text.casefold(), text


def test_registry_official_account_copy_names_the_org_and_the_source_without_an_safe_claim() -> (
    None
):
    text = message_vi("registry_official_account", subject="Công ty X", source="trang chủ")

    assert text == (
        "Đây là tài khoản chính thức của Công ty X theo danh sách tổ chức của SafeTransfer "
        "(nguồn: trang chủ). Hãy chắc chắn bạn đang muốn chuyển cho Công ty X."
    )
    assert "an toàn" not in text and "an toàn" not in REGISTRY_OFFICIAL_LABEL_VI
    assert REGISTRY_OFFICIAL_LABEL_VI == "Xanh: tài khoản chính thức của tổ chức"
