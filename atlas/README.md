# FraudWave Atlas – Knowledge Graph truy vết lừa đảo

> Guardians phát hiện ở **từng tin nhắn**, SafeTransfer quyết định cho **từng giao dịch**.
> Atlas nối các tín hiệu rời rạc đó thành **bức tranh đường dây**, và trả lại cho SafeTransfer một **manh mối** khi lời tự xưng đã mất giữa chat và ứng dụng ngân hàng.

Ba chế độ: **Trực tiếp** (điều tra viên) · **Người dân** (tra trước khi chuyển) · **Case Lab** (đi chậm từng bước với một tin nhắn). Tab **Đo lường** nằm trong nút *◈ Kiến trúc*.

**Trạng thái: demo.** Lịch sử và luồng trực tiếp là **synthetic** (STK `999000…`, tổ chức `-demo`, tên miền `.demo`). Khi có `FW_HMAC_KEY`, Atlas nạp thêm cảnh báo công khai thật (T-43), đã băm và che.

## 1. Chạy

### Chỉ Atlas (không cần gì thêm)

```powershell
cd atlas
uv sync
uv run uvicorn fraudwave_atlas.app:app --port 8800 --no-access-log
# mở http://localhost:8800   (#lab hoặc #citizen để vào thẳng một chế độ)
```

Không có SafeTransfer thì Case Lab bước 4 nói rõ **"không kiểm tra được"**, không tự đặt verdict.

### Không cần máy chủ (bản phát lại)

Mở thẳng `atlas/web/index.html` trong trình duyệt, hoặc thêm `?replay=1`. Góc trên hiện nhãn **BẢN GHI**; Case Lab chỉ chạy 4 tin mẫu với verdict SafeTransfer đã ghi lại thật.

### Đủ vòng khép kín với SafeTransfer

SafeTransfer cần PostgreSQL (xem `safetransfer/README.md`: `docker compose up -d db`, `alembic upgrade head`, `scripts/seed_db.py`). Hai dịch vụ phải dùng **cùng `FW_HMAC_KEY`**, nếu không khoá `rk_` không khớp.

```powershell
# Terminal 1 – SafeTransfer (ngoài các biến sẵn có: FW_HMAC_KEY, DATABASE_URL, API_KEYS=atlas:<st-key>)
$env:FW_ATLAS_URL = "http://127.0.0.1:8800"
$env:FW_ATLAS_KEY = "<atlas-key>"
cd safetransfer; uv run python -m uvicorn fraudweave.api.main:app --port 8000 --no-access-log

# Terminal 2 – Atlas (cùng FW_HMAC_KEY)
$env:ATLAS_SAFETRANSFER_URL = "http://127.0.0.1:8000"
$env:ATLAS_SAFETRANSFER_KEY = "<st-key>"
$env:ATLAS_API_KEY = "<atlas-key>"
cd atlas; uv run uvicorn fraudwave_atlas.app:app --port 8800 --no-access-log
```

| Biến (Atlas) | Ý nghĩa | Mặc định |
| --- | --- | --- |
| `ATLAS_API_KEY` | Khoá cho `/api/ingest`, `/api/watch`, `/api/sim` | trống: chỉ client loopback trực tiếp |
| `FW_HMAC_KEY` | Cùng khoá SafeTransfer; bật dữ liệu T-43 | khoá demo công khai |
| `ATLAS_SAFETRANSFER_URL` / `_KEY` | Case Lab gọi verdict thật | tắt |
| `ATLAS_GUARDIANS_URL` / `_KEY` | Case Lab đọc tin bằng `/v1/screen` | tắt, dùng regex |
| `ATLAS_DATA_DIR` | Nơi ghi `events.jsonl`; `off` = không ghi | `atlas/.data` |
| `ATLAS_SIM` | `0` tắt luồng mô phỏng | bật |
| `ATLAS_REGISTRY_FILE` | Kênh chính chủ (cùng dạng `orgs.json`) | `atlas/data/official.json` |

## 2. Kiến trúc

```
 Discord ─▶ Guardians /v1/screen ──┐            ┌──▶ Người dân · Case Lab · Console (SSE)
                                   │ tap        │
          SafeTransfer /v1/transfer-risk ──▶  Atlas: event log → graph → analytics
                    ▲   /v1/evidence             │
                    └──── /api/watch (manh mối, tối đa VÀNG) ◀┘
```

| File | Vai trò |
| --- | --- |
| `contracts.py` | `AtlasEvent` Zero-PII: số chưa che bị từ chối, kể cả trong trường chữ và đường dẫn |
| `graph.py` · `registry.py` · `keys.py` | Projection từ log; kênh chính chủ; HMAC giống SafeTransfer |
| `analytics.py` | Lan truyền rủi ro, manh mối, Louvain, cầu nối, đợt sóng, lead time |
| `lab.py` · `views.py` · `stix.py` | Sandbox Case Lab; hồ sơ; STIX 2.1 |
| `world.py` · `evaluate.py` | Thế giới synthetic có ground truth; đo lường |
| `app.py` · `web/` | API, SSE, giao diện (không build step) |
| `safetransfer/…/integrations/atlas.py` | Tap + hỏi manh mối (tắt nếu không đặt `FW_ATLAS_URL`) |

## 3. Quyết định kỹ thuật

- **Đồ thị chỉ là manh mối.** Luật mới trong `policy.py` (rule 5) chỉ đổi **XÁM** (hoặc XANH `no_known_risk`) thành **VÀNG**, mã `network_association`. Không bao giờ ĐỎ, không đụng tài khoản chính thức hay claim đã khớp. Có test duyệt toàn bộ không gian đầu vào của bảng quyết định.
- **Chống đầu độc.** Manh mối chỉ sinh ra khi bằng chứng **đã xác minh** cách ≤ 2 bước. Báo cáo, verdict ĐỎ do người dùng tự xưng sai, cảnh báo Guardians đều không đủ.
- **Không tự xác nhận.** Verdict do đồ thị gây ra không được tính lại thành bằng chứng.
- **Cách ly live/demo.** `/api/watch?mode=live` chỉ dùng sự kiện không synthetic (một đồ thị riêng). STK dải `999000…` luôn mang cờ synthetic.
- **Lỗi thì như không có.** Atlas chậm hay chết không đổi verdict và không chặn request.
- **Case Lab không ghi vào đồ thị chung.** Mỗi ca là một bản sao, hết hạn sau 30 phút.
- **Cầu nối** = dùng dưới ≥ 2 danh nghĩa giả. Định nghĩa theo cộng đồng Louvain chỉ đúng khoảng 30% nên đã bỏ.
- **Đường đi** mặc định không qua tổ chức, nhóm hay kênh chính chủ.
- **`t.me`, `zalo.me`, `bit.ly`…**: node là kênh (host + đoạn đầu), không bao giờ là nền tảng.

## 4. Kiểm thử

```powershell
cd atlas;        uv run python -m pytest -q; uv run ruff check src tests scripts
cd safetransfer; uv run python -m pytest -q      # cần FW_TEST_DATABASE_URL
uv run python scripts/record_demo.py             # (trong atlas/) ghi lại bản phát lại
```

Ghi lại bản phát lại khi máy chủ đang chạy với `ATLAS_WARNINGS_FILE` trỏ tới file không tồn tại; script từ chối ghi nếu có dữ liệu thật.

## 5. Demo 4 phút

1. **Trực tiếp**: các đường dây, halo đỏ (có bằng chứng), viền vàng đứt (chỉ liên đới), *▶ Replay*.
2. **Case Lab** → mẫu *Hoàn tiền điện*: tách tin → chạm vào đâu → đường dây, tài khoản bóng → **XÁM ↔ VÀNG** → thư + STIX.
3. Bật *Gửi kèm lời tự xưng*: SafeTransfer đã ĐỎ sẵn; đồ thị lấp đúng chỗ mất ngữ cảnh.
4. Mẫu *Quyên góp lũ lụt*: có liên kết, chưa xác minh → **không đổi** (chống đầu độc).
5. **Người dân**, rồi *◈ Kiến trúc → Đo lường*.

## 6. Giới hạn

- Số đo là trên dữ liệu mô phỏng do chính nhóm viết luật; cầu nối đo mang tính vòng. Người vô tội đứng cạnh link lừa đảo vẫn có thể bị VÀNG (precision khoảng 90%).
- Một tiến trình, đồ thị trong bộ nhớ; mỗi sự kiện tính lại toàn bộ (ổn ở vài trăm node).
- Chỉ sự kiện từ ngoài được ghi bền; liên kết cảnh báo → chuyển khoản (`join_key`) mất nếu Atlas khởi động lại giữa hai bước.
- Tap gửi "fire-and-forget": Atlas tắt thì tín hiệu lúc đó mất.
- Bot Discord (TV2) chưa có câu tiếng Việt riêng cho `network_association`.
- Dữ liệu thật hiển thị dạng che; chưa có phân quyền theo vai trò.
