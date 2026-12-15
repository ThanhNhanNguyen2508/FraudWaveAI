from __future__ import annotations

import discord

from fraudweave_tv2.contracts import ScreeningResponse, TransferRiskResponse

# The copy below is the SafeTransfer web page's own (safetransfer/src/fraudweave/common/reasons.py,
# used by POST /web/api/check), so a check in Discord reads exactly as on the web.
# tests/test_web_parity.py fails if the two drift apart.
VERDICT_LABELS = {
    "red": "Đỏ: không nên chuyển",
    "amber": "Vàng: cần kiểm tra thêm",
    "grey": "Xám: chưa đủ dữ liệu",
    "green": "Xanh: khớp thông tin đã biết",
}
NO_KNOWN_RISK_LABEL = "Xanh: chưa phát hiện dấu hiệu lừa đảo"
REGISTRY_OFFICIAL_LABEL = "Xanh: tài khoản chính thức của tổ chức"
GREEN_DISCLAIMER = (
    "Kết quả không đảm bảo giao dịch an toàn tuyệt đối. "
    "Vui lòng kiểm tra người nhận trước khi chuyển tiền."
)
ACTION_LABELS = {
    "cancel": "Dừng lại, đừng chuyển khoản.",
    "verify_by_call": "Gọi kiểm tra qua kênh chính thức trước khi chuyển.",
    "proceed": (
        "Không thấy mâu thuẫn với thông tin chúng tôi có. "
        "Hãy tự kiểm tra lại người nhận trước khi chuyển."
    ),
}
DEFAULT_SUBJECT = "tổ chức được nhắc tới"
DEFAULT_SOURCE = "danh sách đã kiểm chứng"
REASON_MESSAGES = {
    "payee_not_official_account": (
        "Tài khoản này không nằm trong danh sách tài khoản chính thức của {subject}."
    ),
    "personal_holder_for_org_claim": ("Người nhận là cá nhân, nhưng người gửi tự xưng là tổ chức."),
    "confirmed_indicator": "Tài khoản này đã có báo cáo lừa đảo được xác minh.",
    "org_never_asks_transfer": (
        "Theo chính sách của {subject}, họ không bao giờ yêu cầu chuyển khoản như thế này."
    ),
    "registry_conflict": (
        "Tài khoản này khớp với tài khoản đã đăng ký hoặc đã khai báo, "
        "nhưng đã có báo cáo lừa đảo được xác minh. "
        "Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
    ),
    "unverified_reports": (
        "Tài khoản này có báo cáo chưa được xác minh. "
        "Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
    ),
    "org_not_in_registry": (
        "Tổ chức được nhắc tới chưa có trong danh sách của chúng tôi. "
        "Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
    ),
    "network_association": (
        "Đồ thị điều tra liên hệ tài khoản này với một cảnh báo hoặc đường dây đã được "
        "xác minh. Đây là manh mối, chưa phải kết luận. "
        "Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
    ),
    "script_similarity": (
        "Kịch bản tin nhắn giống một đường dây đã biết. Kịch bản có thể bị sao chép, "
        "nên đây chỉ là manh mối. Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
    ),
    "historical_fraud_report": (
        "Tài khoản này từng xuất hiện trong cảnh báo đã được xác minh của cơ quan chức năng "
        "hoặc moderator (đã quá thời hạn theo dõi). "
        "Hãy xác minh trực tiếp trước khi chuyển."
    ),
    "matches_official_account": "Khớp tài khoản chính thức của {subject} (nguồn: {source}).",
    "matches_declared_account": "Khớp tài khoản quỹ mà nhóm đã khai báo.",
    "registry_official_account": (
        "Đây là tài khoản chính thức của {subject} theo danh sách tổ chức của SafeTransfer "
        "(nguồn: {source}). Hãy chắc chắn bạn đang muốn chuyển cho {subject}."
    ),
    "no_known_risk": (
        "Chưa phát hiện dấu hiệu lừa đảo. "
        "Không tìm thấy cảnh báo trong các nguồn dữ liệu đã kiểm tra."
    ),
    "unverified_reports_on_official": (
        "Tài khoản này có báo cáo chưa được xác minh; "
        "các báo cáo này không làm thay đổi kết quả kiểm tra."
    ),
    "no_data": "Chưa có dữ liệu về tài khoản này — điều này không có nghĩa là an toàn.",
    "account_lookup_invalid": (
        "Không xác nhận được thông tin tài khoản. Vui lòng kiểm tra lại số tài khoản và ngân hàng."
    ),
    "account_lookup_failed": "Không tra được tên chủ tài khoản lúc này.",
    "screening_expired": (
        "Phiên kiểm tra tin nhắn đã hết hạn nên không được dùng cho lần kiểm tra này."
    ),
}


def verdict_label(result: TransferRiskResponse) -> str:
    """The web page's label: rules 4b and 5b have their own green wording."""
    if "registry_official_account" in result.reason_codes:
        return REGISTRY_OFFICIAL_LABEL
    if "no_known_risk" in result.reason_codes:
        return NO_KNOWN_RISK_LABEL
    return VERDICT_LABELS[result.verdict]


def _subject(result: TransferRiskResponse) -> str | None:
    """The org the check is about: the claimed org if in the registry, else the account's owner."""
    for item in (result.official_alternative, result.registry_match):
        if item is not None and item.org_name.strip():
            return item.org_name
    return None


def reason_messages(result: TransferRiskResponse) -> list[str]:
    subject = _subject(result) or DEFAULT_SUBJECT
    return [
        REASON_MESSAGES[code].format(subject=subject, source=DEFAULT_SOURCE)
        for code in result.reason_codes
        if code in REASON_MESSAGES
    ]


def transfer_embed(result: TransferRiskResponse) -> discord.Embed:
    details = [item.message_vi for item in result.contradictions if item.message_vi]
    details += [text for text in reason_messages(result) if text not in details]
    description = "\n\n".join(details) if details else ACTION_LABELS[result.recommended_action]
    embed = discord.Embed(
        title=verdict_label(result),
        description=description[:4000],
        color={
            "red": discord.Color.red(),
            "amber": discord.Color.orange(),
            "grey": discord.Color.light_grey(),
            "green": discord.Color.green(),
        }[result.verdict],
    )
    if result.recipient is not None:
        embed.add_field(
            name="Người nhận",
            value=f"{result.recipient.bank_short} · {result.recipient.account_masked}",
            inline=False,
        )
    subject = _subject(result)
    if subject:
        embed.add_field(name="Tổ chức", value=subject[:200], inline=False)
    if result.reason_codes:
        embed.add_field(
            name="Mã lý do",
            value=", ".join(result.reason_codes)[:1000],
            inline=False,
        )
    if result.demo_data_used:
        embed.add_field(name="Chế độ dữ liệu", value="Demo — có dữ liệu mô phỏng", inline=False)
    if result.verdict == "green":
        embed.add_field(name="Lưu ý", value=GREEN_DISCLAIMER, inline=False)
    embed.set_footer(text=ACTION_LABELS[result.recommended_action])
    return embed


def guardian_embed(result: ScreeningResponse) -> discord.Embed:
    descriptions = [item.message_vi for item in result.contradictions if item.message_vi]
    description = "\n\n".join(descriptions) if descriptions else "Guardian yêu cầu kiểm tra thêm."
    return discord.Embed(
        title=f"Guardian · Cảnh báo mức {result.tier}",
        description=description[:4000],
        color=discord.Color.blurple(),
    )


def warning_action(tier: int) -> str:
    if tier == 0:
        return "silent"
    if tier == 1:
        return "moderator"
    if tier == 2:
        return "reply"
    if tier == 3:
        return "delete_and_reply"
    raise ValueError("Guardian tier must be between 0 and 3")
