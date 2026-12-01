"""Map a ROLE span ("GVCN", "cán bộ công an", "thủ quỹ") to the contract's `ClaimedRole` enum."""

from fraudweave.common.contracts import ClaimedRole

from fraudweave_guardian.textfold import fold_plain, keyword_pattern

# Checked in order; the first keyword found in the folded span wins.
_ROLE_KEYWORDS: tuple[tuple[ClaimedRole, tuple[str, ...]], ...] = (
    ("police", ("cong an", "canh sat", "csgt", "dieu tra vien", "vien kiem sat", "toa an")),
    (
        "teacher",
        ("giao vien", "gvcn", "co giao", "thay giao", "co chu nhiem", "thay chu nhiem", "gvbm"),
    ),
    ("treasurer", ("thu quy", "thu quy lop", "ke toan nhom")),
    ("admin", ("admin", "quan tri vien", "ban quan tri", "truong nhom", "mod")),
    (
        "bank_staff",
        ("nhan vien ngan hang", "can bo ngan hang", "chuyen vien tin dung", "giao dich vien"),
    ),
    (
        "org_support",
        (
            "cham soc khach hang",
            "cskh",
            "tong dai vien",
            "ho tro khach hang",
            "nhan vien ho tro",
            "tu van vien",
            "bo phan ho tro",
        ),
    ),
    ("org_staff", ("nhan vien", "can bo", "chuyen vien", "dai dien", "truong phong", "giam doc")),
)


def map_role(span_text: str) -> ClaimedRole:
    folded = fold_plain(span_text)
    for role, keywords in _ROLE_KEYWORDS:
        if any(keyword_pattern(k).search(folded) for k in keywords):
            return role
    return "other"
