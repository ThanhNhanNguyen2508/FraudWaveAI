from fraudweave.common.normalize import normalize_manual_recipient
from fraudweave.common.vietqr.encode import encode_vietqr

from fraudweave_guardian.indicators import extract, extract_domains, extract_phones
from tests.conftest import TEST_KEY


def key(bank: str, account: str) -> str:
    return normalize_manual_recipient(bank, account, TEST_KEY).recipient_key


def test_defanged_and_plain_links_become_hosts():
    text = "Chi tiet: diem-vn-vcbank[.]com va https://www.vietcombank.com.vn/uu-dai, hxxp://evil(.)xyz/a"
    assert extract_domains(text) == ("diem-vn-vcbank.com", "vietcombank.com.vn", "evil.xyz")


def test_abbreviations_and_emails_are_not_links():
    assert extract_domains("Hẹn ở TP.HCM, v.v. Gửi mail a@gmail.com nhé") == ()


def test_phones_are_normalised_to_e164_and_hotlines_kept():
    assert extract_phones("goi 0912 345 678 hoac 1900 5454") == ("+84912345678", "19005454")
    assert extract_phones("goi +84 912345678") == ("+84912345678",)


def test_account_next_to_a_bank_gets_the_shared_recipient_key():
    found = extract("Chuyển quỹ lớp vào MB 0071 0012 34567 trước tối nay", [], TEST_KEY)
    assert [a.recipient_key for a in found.accounts] == [key("MB", "0071001234567")]
    assert found.accounts[0].account_masked.endswith("4567")


def test_bank_written_after_the_number_also_counts():
    found = extract("STK 0071001234567 Vietcombank nhé", [], TEST_KEY)
    assert [a.recipient_key for a in found.accounts] == [key("VCB", "0071001234567")]


def test_otp_codes_and_amounts_are_not_accounts():
    assert extract("Mã OTP Vietcombank của bạn là 123456", [], TEST_KEY).accounts == ()
    assert extract("chuyển 500.000 vào VCB nhé", [], TEST_KEY).accounts == ()
    assert (
        extract("Vietcombank: mã xác thực 84736251 hết hạn sau 5 phút", [], TEST_KEY).accounts == ()
    )


def test_account_without_bank_is_flagged_but_not_keyed():
    found = extract("chuyển vào stk 0071001234567 giúp mình", [], TEST_KEY)
    assert found.accounts == () and found.unbanked_account


def test_a_number_read_as_account_is_not_also_a_phone():
    found = extract("chuyển vào tài khoản tạm giữ MB 0912345678", [], TEST_KEY)
    assert len(found.accounts) == 1 and found.phones == ()


def test_vietqr_payload_uses_fw_common_and_dedupes_with_text():
    payload = encode_vietqr("970422", "0071001234567")
    found = extract("Quét mã này nhé, MB 0071001234567", [payload, "not-a-qr"], TEST_KEY)
    assert [a.recipient_key for a in found.accounts] == [key("MB", "0071001234567")]


def test_indicators_never_carry_raw_numbers():
    found = extract("MB 0071001234567, goi 0912345678, link evil.xyz", [], TEST_KEY)
    dumped = str([i.model_dump() for i in found.indicators()])
    assert "0071001234567" not in dumped and "0912345678" not in dumped
    assert "evil[.]xyz" in dumped


def test_keyword_actions_catch_asks_the_model_misses():
    from fraudweave_guardian.indicators import keyword_actions

    assert keyword_actions("nhờ chuyển khoản hộ gấp") == {"transfer_money"}
    assert keyword_actions("đọc mã OTP cho nhân viên") == {"give_otp_or_credentials"}
    assert keyword_actions("gửi ảnh CCCD hai mặt") == {"send_personal_docs"}


def test_keyword_actions_ignore_negated_warnings():
    from fraudweave_guardian.indicators import keyword_actions

    assert keyword_actions("Mã OTP của bạn là 123456, không chia sẻ cho ai") == frozenset()
    assert keyword_actions("Mọi người đừng đọc mã cho người khác") == frozenset()
    assert keyword_actions("tuyệt đối không cung cấp mã OTP") == frozenset()
