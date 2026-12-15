"""Synthetic scam scripts for the generator: a few templates per ring, endlessly re-worded.

The text exists only long enough to compute its fingerprint; it is never stored in an event.
"""

import random

from fraudwave_atlas import dna

# One kit bought by two unrelated gangs: similar wording must not be read as the same gang.
_KIT = (
    "Thông báo khẩn: hồ sơ của anh/chị chưa hoàn tất. Vui lòng truy cập {link} để cập nhật trước 17h hôm nay. "
    "Phí xử lý {money} chuyển vào {bank} {acct}, quá hạn sẽ bị khoá quyền lợi."
)

TEMPLATES: dict[str, list[str]] = {
    "EVN": [
        "Em là nhân viên điện lực EVN. Anh/chị được hoàn {money} tiền điện tháng này, truy cập {link} "
        "rồi chuyển phí xác minh vào {bank} {acct} giúp em, gấp trong hôm nay ạ.",
        "EVN thông báo hoá đơn của quý khách bị tính trùng. Để nhận lại {money}, bấm vào {link} "
        "và đóng phí hoàn tiền qua tài khoản {bank} {acct} trước 24 giờ.",
    ],
    "BHXH": [
        "BHXH yêu cầu cập nhật sinh trắc học VssID. Anh/chị vào {link} làm theo hướng dẫn, "
        "nếu không sẽ bị cắt quyền lợi bảo hiểm trong tháng này.",
        "Cán bộ BHXH liên hệ: sổ của anh/chị sai thông tin, cần xác thực tại {link} và gọi lại {phone} ngay.",
        _KIT,
    ],
    "TEACHER": [
        "Phụ huynh lưu ý, cô đang cần đóng gấp quỹ lớp {money}. Phụ huynh chuyển vào {bank} {acct} "
        "trước 8h sáng mai giúp cô, cô đang họp nên đừng gọi.",
        "Cô chủ nhiệm nhờ phụ huynh nộp tiền học liệu {money} vào {bank} {acct} ngay hôm nay để kịp đặt hàng cho các con.",
    ],
    "JOB": [
        "Tuyển cộng tác viên chốt đơn tại nhà, hoa hồng 30 phần trăm, nhận tiền ngay. Vào nhóm {link}, "
        "nạp {money} vào {bank} {acct} để kích hoạt đơn đầu tiên.",
        "Việc nhẹ lương cao: mỗi ngày làm 2 giờ kiếm {money}. Đăng ký tại {link} và đặt cọc nhiệm vụ qua {bank} {acct}.",
    ],
    "INVEST": [
        "Kèo tiền ảo hôm nay lãi 30 phần trăm một tháng, chuyên gia đọc lệnh miễn phí. Tham gia {link}, "
        "nạp vốn tối thiểu {money} vào {bank} {acct}.",
        "Quỹ đầu tư mở đợt cuối, cam kết hoàn vốn và lãi mỗi tuần. Xem tại {link}, chuyển {money} qua {bank} {acct}.",
    ],
    "CHARITY": [
        "Đồng bào vùng lũ đang cần giúp gấp, mỗi đóng góp đều quý. Xem hình ảnh tại {link} "
        "và ủng hộ vào {bank} {acct}, xin chân thành cảm ơn.",
        _KIT,
    ],
    "POLICE": [
        "Đây là cơ quan công an. Số của anh/chị liên quan một vụ án rửa tiền, gọi ngay {phone}. "
        "Chuyển toàn bộ số dư vào tài khoản tạm giữ {bank} {acct} để xác minh, tuyệt đối giữ bí mật.",
        "Công an yêu cầu cài ứng dụng định danh tại {link} và chuyển {money} vào {bank} {acct} để chứng minh trong sạch.",
    ],
}

OFFICIAL_NOTICE = (
    "Thông báo từ điện lực: khách hàng tra cứu hoá đơn và lịch cắt điện tại {link}. "
    "Chúng tôi không yêu cầu chuyển khoản qua tin nhắn hay cuộc gọi."
)

_SWAPS = {
    "Anh/chị": "Quý khách",
    "anh/chị": "quý khách",
    "gấp": "nhanh",
    "ngay": "liền",
    "truy cập": "vào",
    "chuyển": "gửi",
    "giúp": "hộ",
    "hôm nay": "trong ngày",
    "Vui lòng": "Mời",
}
_EMOJI = ["⚠️", "🔥", "✅", "💰", "📌", "🙏"]


def variant(template: str, rng: random.Random) -> str:
    """Re-word a template the way a spammer does: synonyms, order, typos, emoji."""
    text = template
    for old, new in _SWAPS.items():
        if old in text and rng.random() < 0.2:
            text = text.replace(old, new, 1)
    sentences = text.split(". ")
    if len(sentences) > 1 and rng.random() < 0.2:
        sentences = sentences[1:] + sentences[:1]
    text = ". ".join(sentences)
    words = text.split(" ")
    if rng.random() < 0.35:
        i = rng.randrange(len(words))
        w = words[i]
        if len(w) > 3 and "{" not in w:
            words[i] = w[0] + w[2] + w[1] + w[3:]
    if rng.random() < 0.3:
        words.insert(rng.choice([0, len(words)]), rng.choice(_EMOJI))
    return " ".join(words)


def fill(template: str, rng: random.Random, link: str | None = None, account: str | None = None) -> str:
    return template.format(
        link=link or "trang-moi.demo",
        bank="MB",
        acct=account or f"999000{rng.randint(0, 9_999_999):07d}",
        money=f"{rng.choice([1, 2, 5, 12, 30])}.{rng.randint(100, 999)}.000đ",
        phone=f"09{rng.randint(0, 99_999_999):08d}",
    )


def signature_for(code: str, key: bytes, rng: random.Random, link: str | None = None) -> str | None:
    templates = TEMPLATES.get(code)
    if not templates:
        return None
    return dna.signature(fill(variant(rng.choice(templates), rng), rng, link), key)
