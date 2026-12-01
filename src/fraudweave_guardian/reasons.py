"""Guardian contradictions and their Vietnamese copy (TV1-owned codes C1, C4, C7, C8, C9).

[GIẢ ĐỊNH] Contract v0.1 reserves C1/C4 for Guardian and C7-C9 as soft signals but never defines
them (glossary: "CHƯA CÓ TRONG SOURCES"). The definitions below follow the ScamShield design
("nói thay tổ chức + hối thúc hành động + kênh không chính chủ") and must be confirmed with TV3
before they are copied into `fraudweave.common.reasons`:

- C1 (hard) `off_channel_for_claim`: the message speaks for an org (or a group fund) and points to
  a link, phone or account that is not one of its official / declared channels.
- C4 (hard) `lookalike_domain`: a link imitates the claimed brand (contains its name, or uses
  punycode) but is not an official domain.
- C7 (soft) `pressure_tactics`: urgency, threats, secrecy or appeals to authority.
- C8 (soft) `sensitive_request`: asks for OTP/passwords, card data, ID documents, or to install an
  app.
- C9 (soft) `new_sender`: the sender's account or membership is very new.

Copy never says "an toàn" and never claims a message *is* a scam: it states what was checked.
"""

from fraudweave.common.contracts import Contradiction

REASON_CODES = {
    "C1": "off_channel_for_claim",
    "C4": "lookalike_domain",
    "C7": "pressure_tactics",
    "C8": "sensitive_request",
    "C9": "new_sender",
}

CHANNEL_LABELS_VI = {
    "domain": "đường link",
    "phone": "số điện thoại",
    "account": "số tài khoản",
}

ACTION_LABELS_VI = {
    "give_otp_or_credentials": "mã OTP hoặc mật khẩu",
    "install_app": "cài ứng dụng",
    "send_personal_docs": "ảnh giấy tờ cá nhân",
}

PRESSURE_LABELS_VI = {
    "urgency": "hối thúc",
    "threat": "đe doạ",
    "secrecy": "đòi giữ bí mật",
    "authority": "viện dẫn quyền lực",
}


def _join(items: list[str]) -> str:
    return ", ".join(items[:-1]) + " và " + items[-1] if len(items) > 1 else items[0]


def c1_off_channel(subject: str, channels: list[str], *, group_fund: bool = False) -> Contradiction:
    what = _join([CHANNEL_LABELS_VI[c] for c in channels])
    if group_fund:
        message = f"Tin nhắn đưa {what} không khớp tài khoản quỹ mà nhóm đã khai báo."
    else:
        message = (
            f"Tin nhắn nhân danh {subject} nhưng đưa {what} "
            f"không thuộc kênh chính thức của {subject}."
        )
    return Contradiction(
        code="C1", severity="hard", reason_code=REASON_CODES["C1"], message_vi=message
    )


def c4_lookalike(subject: str | None, display: str, *, punycode: bool) -> Contradiction:
    if punycode:
        message = f"Đường link {display} dùng ký tự đặc biệt (punycode) để giả tên miền."
    else:
        message = (
            f"Đường link {display} có chữ giống tên {subject or 'tổ chức'} "
            "nhưng không phải tên miền chính thức."
        )
    return Contradiction(
        code="C4", severity="hard", reason_code=REASON_CODES["C4"], message_vi=message
    )


def c7_pressure(pressures: list[str]) -> Contradiction:
    labels = [PRESSURE_LABELS_VI[p] for p in pressures if p in PRESSURE_LABELS_VI]
    message = (
        f"Tin nhắn có dấu hiệu gây áp lực ({_join(labels)})."
        if labels
        else ("Tin nhắn có dấu hiệu gây áp lực.")
    )
    return Contradiction(
        code="C7", severity="soft", reason_code=REASON_CODES["C7"], message_vi=message
    )


def c8_sensitive(actions: list[str]) -> Contradiction:
    labels = [ACTION_LABELS_VI[a] for a in actions if a in ACTION_LABELS_VI]
    message = (
        f"Tin nhắn yêu cầu {_join(labels)}. "
        "Tổ chức thật không xin những thông tin này qua tin nhắn."
    )
    return Contradiction(
        code="C8", severity="soft", reason_code=REASON_CODES["C8"], message_vi=message
    )


def c9_new_sender() -> Contradiction:
    return Contradiction(
        code="C9",
        severity="soft",
        reason_code=REASON_CODES["C9"],
        message_vi="Tài khoản người gửi mới tạo hoặc mới vào nhóm.",
    )


SUMMARY_VI = {
    3: "Tin nhắn này có dấu hiệu mạo danh rõ ràng. Đừng bấm link, đừng chuyển tiền.",
    2: "Tin nhắn này cần kiểm tra trước khi làm theo.",
    1: "Tin nhắn đáng ngờ, đã báo quản trị viên.",
}
