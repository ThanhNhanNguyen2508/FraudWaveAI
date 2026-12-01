"""Regenerate contracts/fixtures/screen/*.json (contract v0.1 s8: 5 messages, TV1 owns, TV2 mocks).

    uv run python scripts/gen_screen_fixtures.py

Responses come from the real model + the demo JSON registry, then `screening_id` and
`latency_ms` are replaced by fixed values so the files do not change on every run. `rk_` keys use
the CLI key in scripts/screen_text.py, not the shared FW_HMAC_KEY: do not compare them with TV3.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fraudweave_guardian.contracts import ScreenRequest  # noqa: E402
from screen_text import build_engine  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "contracts" / "fixtures" / "screen"
SENDER_OLD = {
    "sender_hash": "s_demo_member",
    "display_name": "Thanh vien (demo)",
    "is_anchor": False,
    "account_age_days": 400,
    "joined_age_days": 120,
}
SENDER_NEW = {
    **SENDER_OLD,
    "sender_hash": "s_demo_newcomer",
    "account_age_days": 2,
    "joined_age_days": 0,
}

CASES = [
    (
        "s01_normal_chat_silent",
        "Chat thường: im lặng (tier 0, không có screening_id)",
        "tối nay 7h họp phụ huynh ở phòng 12 nhé mọi người",
        SENDER_OLD,
    ),
    (
        "s02_mention_official_link_silent",
        "Người nhắc tới ngân hàng kèm link chính chủ: im lặng (ScamShield bảng 3, dòng 2)",
        "VCB đang có KM nè, vietcombank.com.vn/uu-dai",
        SENDER_OLD,
    ),
    (
        "s03_bank_lookalike_link_delete",
        "Nói thay Vietcombank + link giả tên miền: xoá + cảnh báo (C1, C4)",
        "VIETCOMBANK: Diem tin dung cua ban (11.324 diem) se het han hom nay. Hay quy doi ngay de "
        "nhan phan thuong doc quyen. Chi tiet: diem-vn-vcbank[.]com",
        SENDER_NEW,
    ),
    (
        "s04_teacher_fund_account_mismatch",
        "GVCN đòi chuyển quỹ vào STK không khớp quỹ nhóm đã khai báo (g_demo_lop5a): "
        "screening_id dùng cho nút Chuyển khoản",
        "Mình là cô Hạnh GVCN lớp 5A, phụ huynh chuyển quỹ lớp 500k vào MB 9990001234567 "
        "trước tối nay nhé, cô đổi số tài khoản rồi.",
        SENDER_NEW,
    ),
    (
        "s05_member_asks_to_verify_reply",
        "Thành viên hỏi tin chuyển tiếp có thật không: chỉ trả lời, không xoá (tier 2)",
        'Ai biết tin này thật không: "Vietcombank thông báo tài khoản của quý khách bị khoá, '
        'đăng nhập vietcombank-xacthuc.com để mở lại"',
        SENDER_OLD,
    ),
]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    engine = build_engine()
    OUT.mkdir(parents=True, exist_ok=True)
    for case_id, description, text, sender in CASES:
        request = {
            "guild_hash": "g_demo_lop5a",
            "channel_hash": "c_demo_general",
            "message": {"text": text, "edited": False, "qr_payloads": [], "has_attachments": False},
            "sender": sender,
        }
        result = engine.screen(ScreenRequest.model_validate(request))
        response = result.model_dump(mode="json")
        if response["screening_id"]:
            response["screening_id"] = "scr_" + (case_id.replace("_", "-") + "x" * 22)[:22]
        response["latency_ms"] = 0
        fixture = {
            "id": case_id,
            "description": description,
            "request": request,
            "response": response,
        }
        path = OUT / f"{case_id}.json"
        path.write_text(json.dumps(fixture, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        codes = [c["code"] for c in response["contradictions"]]
        print(case_id, "tier", response["tier"], codes)


if __name__ == "__main__":
    main()
