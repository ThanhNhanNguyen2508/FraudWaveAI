# Tích hợp Guardian vào app của TV3 (gửi Nhân)

> TV1 (Dũng) → TV3 (Nhân). Ngày 2026-12-01. Contract liên quan: K07, K08, K11.
> Không có secret, Discord ID hay STK thật trong tài liệu này.

## Tóm tắt

- Guardian là **một router FastAPI + engine**, được mount **vào trong app của TV3** (contract v0.1 §3, D-079(4) giữ một process). Không tạo service, DB hay cache mới.
- Guardian **ghi** `ClaimContext` vào **chính** `InMemoryScreeningCache` mà SafeTransfer **đọc**. Chữ ký `put(screening_id, context, now)` / `get(screening_id, now)` giữ nguyên như code TV3.
- Guardian **import `fraudweave.common`** (K01): `normalize`, `banks`, `vietqr.parse`, `ClaimContext`, `Indicator`, `Contradiction`, `build_contradiction("C6")`. Guardian không tự viết lại phần chuẩn hoá nào.

## Cần TV3 sửa 2 dòng (đề xuất)

Hiện `deps.get_service` tự tạo `InMemoryScreeningCache()` riêng nên Guardian không ghi vào được. Đề xuất sửa:

```diff
--- a/src/fraudweave/api/deps.py
+++ b/src/fraudweave/api/deps.py
@@ def init_app_state(...)
     app.state.registry_service = registry_service
+    app.state.screening_cache = InMemoryScreeningCache()  # Guardian writes, SafeTransfer reads (K07)
     app.state.engine = None
@@ def get_service(request: Request) -> TransferRiskService:
-                InMemoryScreeningCache(),
+                state.screening_cache,
```

Và trong `api/main.py`, sau khi include các router:

```python
try:
    from fraudweave_guardian.api import install_guardian  # TV1, optional dependency
except ImportError:
    install_guardian = None
if install_guardian is not None:
    install_guardian(app)  # POST /v1/screen, reuses app.state.screening_cache
```

Trong lúc chờ, `fraudweave_guardian.app:app` đã làm việc này bằng `dependency_overrides[get_service]`, không sửa code TV3, để chạy thử end to end:

```powershell
uv run uvicorn fraudweave_guardian.app:app --no-access-log --no-proxy-headers
```

## Những gì Guardian dùng của TV3

| Thứ | Dùng để |
| --- | --- |
| `require_api_key`, `get_settings` | cùng danh sách client `API_KEYS`, cùng `FW_HMAC_KEY` |
| `ApiError`, `ErrorCode`, `get_request_id` | cùng envelope lỗi, `X-Request-Id` |
| `RateLimiter` | **bucket riêng** cho `/v1/screen` (`FW_SCREEN_RATE_PER_MIN`, mặc định 600/phút/client), để tin nhắn Discord không làm cạn quota `transfer-risk` |
| `registry.repository.find_org_by_claim`, `get_org`, `get_group_trust` | đọc registry và group trust (chỉ đọc) qua engine dùng chung `_engine(state, settings)` |
| `InMemoryScreeningCache` | ghi context, TTL 30 phút do cache TV3 quản lý |

## Vòng đời `screening_id` (khớp D-081)

- Định dạng `scr_` + 22 ký tự base64url (`secrets.token_urlsafe(16)`, 128 bit), không mang thông tin.
- Chỉ cấp khi `tier ≥ 1`, hoặc tin có claim (org/role) **và** đòi tiền/OTP. Tin thường không sinh ID, nên cache không phình.
- Cache chỉ chứa `ClaimContext` (`claimed_org_id`, `claimed_org_raw`, `claimed_role`, `guild_hash`, `source=discord_message`, `soft_signals`). Không có text tin nhắn, tên hiển thị, STK hay ID Discord.
- **Chưa làm N2** (lưu mode trong entry): cache TV3 chưa có trường mode. Guardian đọc registry theo `FW_GUARDIAN_MODE` (mặc định `live`: không thấy org synthetic). Khi TV3 làm T-26, Guardian sẽ truyền mode vào `put` nếu chữ ký đổi.

## Câu hỏi TV1 cần TV3 chốt

1. **C1, C4, C7–C9** (glossary ghi "CHƯA CÓ TRONG SOURCES"). Định nghĩa đề xuất của TV1 nằm ở `src/fraudweave_guardian/reasons.py`. Nếu đồng ý thì chuyển copy sang `fraudweave.common.reasons` (nơi duy nhất giữ câu tiếng Việt).
2. **Guardian dùng lại C6** (`org_never_asks_transfer`) qua `build_contradiction("C6")` khi tin nhân danh org có `never_asks: ["transfer"]` mà đòi chuyển tiền. Có giữ không?
3. **`sender_hash`**: Guardian nhận cả `s_…` và `m_…` (D-078 chưa chốt). Guardian không dùng giá trị này cho quyết định.
4. **Gói phụ thuộc**: `fraudweave` cài qua git không có `data/mock/name_inquiry.json`, vì nó nằm ngoài `src/`. `DEFAULT_NAME_INQUIRY_FILE` trỏ ra ngoài package nên khi chạy từ wheel phải set `FW_NAME_INQUIRY_FILE`. Đề xuất chuyển file mock vào `src/fraudweave/...` giống `bank_aliases.json`.
5. **Registry thật (40 org, D-074)**: Guardian cần `domains` và `hotlines` để bắt "kênh không chính chủ" (C1) và tên miền giả (C4). Org thiếu domain/hotline thì Guardian không kết luận được về kênh, chỉ dựa vào model.
