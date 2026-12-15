"""Reason codes and the Vietnamese copy shown to users (K04, T-17).

This is the only module that holds user-facing Vietnamese text (coding standards). Green copy
never says "an toàn"; only the grey copy mentions safety, and it says the opposite (SPEC s4).
"""

from collections.abc import Iterable
from types import MappingProxyType
from uuid import UUID

from fraudweave.common.contracts import Contradiction

DEFAULT_SUBJECT = "tổ chức được nhắc tới"
DEFAULT_SOURCE = "danh sách đã kiểm chứng"

# Hard contradictions SafeTransfer can fire in the MVP (contract v0.1 s6). C1/C4 belong to
# Guardian; C7-C9 are reserved and do not take part in the verdict (D-039).
CONTRADICTION_REASON_CODES = MappingProxyType(
    {
        "C2": "payee_not_official_account",
        "C3": "personal_holder_for_org_claim",
        "C5": "confirmed_indicator",
        "C6": "org_never_asks_transfer",
    }
)

MESSAGES_VI = MappingProxyType(
    {
        # contradictions (red)
        "payee_not_official_account": (
            "Tài khoản này không nằm trong danh sách tài khoản chính thức của {subject}."
        ),
        "personal_holder_for_org_claim": (
            "Người nhận là cá nhân, nhưng người gửi tự xưng là tổ chức."
        ),
        "confirmed_indicator": "Tài khoản này đã có báo cáo lừa đảo được xác minh.",
        "org_never_asks_transfer": (
            "Theo chính sách của {subject}, họ không bao giờ yêu cầu chuyển khoản như thế này."
        ),
        # amber
        # rule 2 fires on an official or a declared match, so the copy names neither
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
        # rule 5: a graph lead (FraudWave Atlas); association, so it must not read as a finding
        "network_association": (
            "Đồ thị điều tra liên hệ tài khoản này với một cảnh báo hoặc đường dây đã được "
            "xác minh. Đây là manh mối, chưa phải kết luận. "
            "Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
        ),
        # reserved for FraudWave Atlas (Scam DNA): a script alone never changes a verdict, so no
        # policy rule emits it; the copy exists so no consumer ever prints the bare code
        "script_similarity": (
            "Kịch bản tin nhắn giống một đường dây đã biết. Kịch bản có thể bị sao chép, "
            "nên đây chỉ là manh mối. Hãy gọi kiểm tra qua kênh chính thức trước khi chuyển."
        ),
        # rule 3b (SPEC s4b.4): does not claim the account is scamming now
        "historical_fraud_report": (
            "Tài khoản này từng xuất hiện trong cảnh báo đã được xác minh của cơ quan chức năng "
            "hoặc moderator (đã quá thời hạn theo dõi). "
            "Hãy xác minh trực tiếp trước khi chuyển."
        ),
        # green (never "an toàn")
        "matches_official_account": "Khớp tài khoản chính thức của {subject} (nguồn: {source}).",
        "matches_declared_account": "Khớp tài khoản quỹ mà nhóm đã khai báo.",
        # rule 4b (SPEC s4d.2): the payee is the one official account of a registry org
        "registry_official_account": (
            "Đây là tài khoản chính thức của {subject} theo danh sách tổ chức của SafeTransfer "
            "(nguồn: {source}). Hãy chắc chắn bạn đang muốn chuyển cho {subject}."
        ),
        # rule 5b: no claim, lookup succeeded, nothing found; never "an toàn" (D-104)
        "no_known_risk": (
            "Chưa phát hiện dấu hiệu lừa đảo. "
            "Không tìm thấy cảnh báo trong các nguồn dữ liệu đã kiểm tra."
        ),
        # also used for a declared match; promises no follow-up the service does not perform
        "unverified_reports_on_official": (
            "Tài khoản này có báo cáo chưa được xác minh; "
            "các báo cáo này không làm thay đổi kết quả kiểm tra."
        ),
        # grey (exact SPEC s4 text)
        "no_data": "Chưa có dữ liệu về tài khoản này — điều này không có nghĩa là an toàn.",
        # grey extras: the lookup result explains why a green was not reached (SPEC s4b.4)
        "account_lookup_invalid": (
            "Không xác nhận được thông tin tài khoản. "
            "Vui lòng kiểm tra lại số tài khoản và ngân hàng."
        ),
        "account_lookup_failed": "Không tra được tên chủ tài khoản lúc này.",
        # service-level (set by the transfer-risk service, not by the policy)
        "screening_expired": (
            "Phiên kiểm tra tin nhắn đã hết hạn nên không được dùng cho lần kiểm tra này."
        ),
    }
)

# Copy for the group-fund branch of C2 (declared_accounts_only + a fund role, e.g. golden R3):
# the claimant speaks for a group, so "official account of an organisation" would mislead.
# Same reason code; only the wording changes.
GROUP_FUND_MESSAGES_VI = MappingProxyType(
    {
        "payee_not_official_account": "Tài khoản này không khớp tài khoản quỹ mà nhóm đã khai báo.",
    }
)


# Labels the web page shows next to a verdict and its recommended action (T-23). Green never says
# "an toàn": it says the payee matches what we know, and the action asks for a last self-check.
VERDICT_LABELS_VI = MappingProxyType(
    {
        "red": "Đỏ: không nên chuyển",
        "amber": "Vàng: cần kiểm tra thêm",
        "grey": "Xám: chưa đủ dữ liệu",
        "green": "Xanh: khớp thông tin đã biết",
    }
)
# Rule 5b has its own label: nothing matched, nothing was found (SPEC s4b.4).
NO_KNOWN_RISK_LABEL_VI = "Xanh: chưa phát hiện dấu hiệu lừa đảo"
# Rule 4b has its own label too (D-118).
REGISTRY_OFFICIAL_LABEL_VI = "Xanh: tài khoản chính thức của tổ chức"
# Shown with every green (D-104).
GREEN_DISCLAIMER_VI = (
    "Kết quả không đảm bảo giao dịch an toàn tuyệt đối. "
    "Vui lòng kiểm tra người nhận trước khi chuyển tiền."
)
# Shown on the web page next to any public-warning evidence (T-43, D-122 Q6).
PUBLIC_WARNING_DISCLAIMER_VI = (
    "Cảnh báo công khai của cơ quan chức năng không phải là kết luận pháp lý về chủ tài khoản."
)
# Where an evidence record came from, in words the page can show next to its date (T-42).
EVIDENCE_SOURCE_LABELS_VI = MappingProxyType(
    {
        "public_warning": "Cảnh báo công khai của cơ quan chức năng",
        "mod_confirmed": "Moderator đã xác nhận",
        "curated_feed": "Nguồn tổng hợp đã kiểm duyệt",
        "user_report": "Báo cáo của người dùng (chưa xác minh)",
        "simulation": "Dữ liệu mô phỏng",
    }
)
ACTION_LABELS_VI = MappingProxyType(
    {
        "cancel": "Dừng lại, đừng chuyển khoản.",
        "verify_by_call": "Gọi kiểm tra qua kênh chính thức trước khi chuyển.",
        "proceed": (
            "Không thấy mâu thuẫn với thông tin chúng tôi có. "
            "Hãy tự kiểm tra lại người nhận trước khi chuyển."
        ),
    }
)


def reason_messages_vi(
    reason_codes: Iterable[str], *, subject: str | None = None
) -> dict[str, str]:
    """Copy for the reason codes a response carries; a code without copy is left out."""
    return {code: message_vi(code, subject=subject) for code in reason_codes if code in MESSAGES_VI}


def message_vi(
    reason_code: str,
    *,
    subject: str | None = None,
    source: str | None = None,
    group_fund: bool = False,
) -> str:
    """Return the user copy for a reason code; raises KeyError for an unknown code.

    `subject` (an org name from the registry) and `source` are inserted as plain text.
    `group_fund=True` selects the group-fund wording; it raises KeyError for a code without one.
    """
    templates = GROUP_FUND_MESSAGES_VI if group_fund else MESSAGES_VI
    template = templates[reason_code]
    return template.format(subject=subject or DEFAULT_SUBJECT, source=source or DEFAULT_SOURCE)


def build_contradiction(
    code: str,
    *,
    subject: str | None = None,
    evidence_ids: Iterable[UUID] = (),
    group_fund: bool = False,
) -> Contradiction:
    """Build a hard Contradiction for C2/C3/C5/C6; raises KeyError for any other code.

    The caller passes `group_fund=True` for C2 exactly when
    `safetransfer.policy.c2_uses_group_fund_wording` is true (C2 fired only on the group-fund
    branch, e.g. golden R3, or an org claim confirmed by its official account but a strict group
    claim not matching a declared fund account).
    """
    reason_code = CONTRADICTION_REASON_CODES[code]
    return Contradiction(
        code=code,  # type: ignore[arg-type]  # narrowed by the mapping lookup above
        severity="hard",
        reason_code=reason_code,
        message_vi=message_vi(reason_code, subject=subject, group_fund=group_fund),
        evidence_ids=list(evidence_ids),
    )
