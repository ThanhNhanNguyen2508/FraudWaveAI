# Handoff `/v1/screen` cho TV2 (gửi Vinh)

> TV1 (Dũng) → TV2 (Vinh). Ngày 2026-12-01. K08 do TV1 sở hữu; trạng thái: **đề xuất, chờ TV3/TV2 xác nhận**.

## Endpoint

`POST {API_BASE_URL}/v1/screen`, header `X-API-Key` (cùng key bot đang dùng với TV3), `X-Request-Id` tuỳ chọn.

**Request: đúng khuôn bot `discord-foundation` (`_screening_request`) đang gửi, không cần sửa:**

```jsonc
{
  "guild_hash": "g_…",            // ^g_[A-Za-z0-9_-]{1,62}$  (helper K01 của TV3)
  "channel_hash": "c_…",          // ^c_[A-Za-z0-9_-]{1,62}$
  "message": { "text": "…≤4000 ký tự", "edited": false,
               "qr_payloads": [],   // ≤5 payload VietQR đã decode (tuỳ chọn)
               "has_attachments": false },
  "sender": { "sender_hash": "s_… hoặc m_…", "display_name": "…", "is_anchor": false,
              "account_age_days": 3, "joined_age_days": 0 }
}
```

- `extra=forbid`: field lạ thì trả **400 `bad_request`** (cùng envelope lỗi TV3). Discord ID thô (toàn số) không khớp pattern nên bị từ chối.
- `display_name` và `is_anchor` được nhận nhưng **không dùng** (D-079(1)), không log.

**Response 200:**

| Field | Ý nghĩa cho bot |
| --- | --- |
| `tier` | 0 im lặng · 1 báo kênh mod · 2 trả lời công khai · 3 xoá + trả lời (bot vẫn giữ cờ `DELETE_TIER3_MESSAGES`) |
| `contradictions[].message_vi` | câu tiếng Việt do server sinh, hiển thị nguyên văn |
| `summary_vi` | một câu tóm tắt theo tier (mới, tuỳ chọn) |
| `screening_id` | gắn vào nút **"Chuyển khoản"** → trang `/web` (cơ chế K10 `#sid=` chờ chốt) |
| `claim_context` | chỉ để debug/hiển thị "Người gửi tự xưng là …" |
| `indicators[]` | `display` đã che STK/SĐT, link đã defang (`evil[.]com`) |
| `evidence_candidate` | **chỉ là đề xuất** cho nút mod `/confirm`, không bao giờ tự thành evidence (D-080(3)) |
| `scam_type`, `risk_score`, `model_version`, `policy_version`, `latency_ms` | thông tin phụ |

**Lỗi:** 401 `invalid_api_key` · 400/422 · 429 `rate_limited` + `Retry-After` (**bucket riêng** cho screen, không ăn quota transfer-risk) · 503 `engine_unavailable` (model chưa nạp: bot **im lặng**, không báo "tin an toàn").

## Mock

5 fixture ở `contracts/fixtures/screen/` (request và response thật từ model V2):

| Fixture | Tier | Mâu thuẫn |
| --- | --- | --- |
| `s01_normal_chat_silent` | 0 | – |
| `s02_mention_official_link_silent` | 0 | – |
| `s03_bank_lookalike_link_delete` | 3 | C1, C4, C7, C9 |
| `s04_teacher_fund_account_mismatch` | 3 | C1, C7, C9 |
| `s05_member_asks_to_verify_reply` | 2 | C1, C4 |

`rk_…` trong fixture dùng khoá CLI, không so được với TV3.

## Việc bên TV2 cần làm

1. Cắm `IdentityProvider` thật (helper K01/T-37 của Nhân, dùng chung `FW_IDENTITY_HMAC_KEY`). Guardian không cần khoá này.
2. Bỏ `max_length=500` ở `Contradiction.message_vi` (đề xuất của TV3 ở K03): copy Guardian có thể dài hơn khi nêu nhiều kênh.
3. Nút "Chuyển khoản" chỉ hiện khi `screening_id != null`.
4. QR trong ảnh: nếu muốn Guardian đối chiếu STK trong QR, gọi `/v1/qr/decode` trước rồi đưa `vietqr_payload` vào `message.qr_payloads`. Không bắt buộc cho G2.
