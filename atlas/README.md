# FraudWave Atlas – Knowledge Graph truy vết lừa đảo

> Guardians phát hiện ở **từng tin nhắn**, SafeTransfer quyết định cho **từng giao dịch**.
> Atlas nối các tín hiệu rời rạc đó thành **bức tranh đường dây**, và trả lại cho SafeTransfer một **manh mối** khi lời tự xưng đã mất giữa chat và ứng dụng ngân hàng.

| Trang | Để làm gì |
| --- | --- |
| `/` | Trang chủ: một tin nhắn mẫu bị mổ ra từng câu, ô kiểm tra trước khi chuyển, kiểu lừa đang được cảnh báo |
| `/atlas` | Console: **Trực tiếp** (điều tra viên, hàng chờ) · **Người dân** · **Case Lab** (đi chậm từng bước với một tin nhắn). Tab **Đo lường** nằm trong nút *◈ Kiến trúc* |
| `/dang-nhap` | Đăng nhập **demo**: tên miền đang mở, dấu tin cậy tự chọn, chọn vai một chạm. Không có ô mật khẩu; vai chỉ đổi giao diện, không phải phân quyền |

Ở mọi nơi có nút **Hỏi FraudWave** (xem mục 3). Thiết kế: `web/DESIGN.md`.

**Trạng thái: demo.** Lịch sử và luồng trực tiếp là **synthetic** (STK `999000…`, tổ chức `-demo`, tên miền `.demo`). Khi có `FW_HMAC_KEY`, Atlas nạp thêm cảnh báo công khai thật (T-43), đã băm và che.

## 1. Chạy

### Chỉ Atlas (không cần gì thêm)

```powershell
cd atlas
uv sync
uv run uvicorn fraudwave_atlas.app:app --port 8800 --no-access-log
# mở http://localhost:8800  (trang chủ); /atlas#lab, /atlas#citizen, /atlas#queue để vào thẳng một chế độ
```

Không có SafeTransfer thì Case Lab bước 4 nói rõ **"không kiểm tra được"**, không tự đặt verdict.

### Không cần máy chủ (bản phát lại)

Mở thẳng `atlas/web/home.html` hoặc `index.html` trong trình duyệt, hoặc thêm `?replay=1`. Góc trên hiện nhãn **BẢN GHI**; Case Lab chỉ chạy các tin mẫu với verdict SafeTransfer đã ghi lại thật; khung hỏi chỉ trả lời các câu gợi ý.

### Đủ vòng khép kín với SafeTransfer

SafeTransfer cần PostgreSQL (xem `safetransfer/README.md`: `docker compose up -d db`, `alembic upgrade head`, `scripts/seed_db.py`). Hai dịch vụ phải dùng **cùng `FW_HMAC_KEY`**, nếu không khoá `rk_` không khớp.

```powershell
# Terminal 1 – SafeTransfer (ngoài các biến sẵn có: FW_HMAC_KEY, DATABASE_URL, API_KEYS=atlas:<st-key>)
$env:FW_ATLAS_URL = "http://127.0.0.1:8800"
$env:FW_ATLAS_KEY = "<atlas-key>"
$env:FW_ATLAS_SCRIPT_SIG = "1"   # tuỳ chọn: gửi vân tay kịch bản (Scam DNA), mặc định tắt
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
| `FW_LLM_PROVIDER` / `_API_KEY` / `_MODEL` | `anthropic`: cho mô hình viết lại câu trả lời của Hỏi FraudWave (cần `uv sync --extra llm`) | tắt |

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
| `dna.py` · `safetransfer/…/common/scam_dna.py` | Scam DNA: vân tay MinHash có khoá của kịch bản, không chứa nội dung |
| `queue.py` | Hàng chờ điều tra: ưu tiên = mức hại × độ lan × độ mới × độ tin; phản hồi cập nhật độ tin |
| `chat.py` · `corpus.py` | Hỏi FraudWave: router cố định, câu trả lời từ fact có nguồn, bộ kiểm tra bằng code |
| `world.py` · `evaluate.py` · `*_eval.py` | Thế giới synthetic có ground truth; đo lường |
| `app.py` · `web/` | API, SSE, giao diện (không build step) |
| `safetransfer/…/integrations/atlas.py` | Tap + hỏi manh mối (tắt nếu không đặt `FW_ATLAS_URL`) |

## 3. Scam DNA, hàng chờ và Hỏi FraudWave

- **Scam DNA một mình không đổi verdict.** Kịch bản giống đường dây đã biết chỉ tạo lead; điều tra viên xác nhận trong hàng chờ thì lần kiểm tra sau mới ra VÀNG. Lý do: kịch bản bị sao chép và bán giữa các băng.
- **Số đo mô phỏng (5 seed):** khi băng đổi toàn bộ STK/link/SĐT, nối đúng 87% (không có DNA: 0%, do cách dựng phép đo vì không còn indicator chung); nối nhầm 7%; hai băng mua chung kịch bản: nối nhầm 15%.
- **Hỏi FraudWave** chỉ trả lời từ fact có nguồn (kho cảnh báo, đồ thị, SafeTransfer, hướng dẫn của nhóm). Mọi số từ 6 chữ số trở lên bị che; câu hỏi xin danh tính, số đầy đủ hay kịch bản lừa bị từ chối trước khi gọi công cụ nào. Không lưu câu hỏi.
- **LLM là tuỳ chọn và không nằm trong đường ra verdict.** Nó chỉ nhận chủ đề và fact đã che (không nhận nội dung người dùng gõ), chỉ viết lại câu chữ, và đầu ra phải qua cùng bộ kiểm tra. **Gửi dữ liệu ra API bên ngoài cần đánh giá tác động theo Nghị định 356** trước khi dùng với dữ liệu thật. Đường LLM **chưa chạy với khoá thật** (chỉ test bằng SDK giả).
- **Kho cảnh báo:** đặt file của nhóm dữ liệu ở `data/Data_staging/public_warnings_corpus.jsonl` (không commit; mỗi dòng `id, date, province_raw, scam_type, impersonated_org?, summary_vi, source_url, source_name`). Chưa có file thì dùng seed mô phỏng `data/dev_warnings.synthetic.jsonl`, và giao diện không hiện số đếm hay chia theo tỉnh.
- **Bảng tỉnh cũ → mới** (`data/provinces_2025.json`) điền từ trí nhớ mô hình, **chưa đối chiếu** Nghị quyết 202/2025/QH15 (`unverified: true`, câu trả lời có cảnh báo). Kiểm xong thì sửa cờ.
- **Tin thật để đo Scam DNA:** `data/Data_staging/scam_messages_real.jsonl` (không commit). Chưa có thì tab Đo lường ghi "chưa có dữ liệu thật".
- Đo Hỏi FraudWave: `uv run python -m fraudwave_atlas.chat_eval` (32 câu do nhóm tự viết: phép thử hồi quy, không phải độ bền trước câu hỏi lạ).

## 4. Quyết định kỹ thuật

- **Đồ thị chỉ là manh mối.** Luật mới trong `policy.py` (rule 5) chỉ đổi **XÁM** (hoặc XANH `no_known_risk`) thành **VÀNG**, mã `network_association`. Không bao giờ ĐỎ, không đụng tài khoản chính thức hay claim đã khớp. Có test duyệt toàn bộ không gian đầu vào của bảng quyết định.
- **Chống đầu độc.** Manh mối chỉ sinh ra khi bằng chứng **đã xác minh** cách ≤ 2 bước. Báo cáo, verdict ĐỎ do người dùng tự xưng sai, cảnh báo Guardians đều không đủ.
- **Không tự xác nhận.** Verdict do đồ thị gây ra không được tính lại thành bằng chứng.
- **Cách ly live/demo.** `/api/watch?mode=live` chỉ dùng sự kiện không synthetic (một đồ thị riêng). STK dải `999000…` luôn mang cờ synthetic.
- **Lỗi thì như không có.** Atlas chậm hay chết không đổi verdict và không chặn request.
- **Case Lab không ghi vào đồ thị chung.** Mỗi ca là một bản sao, hết hạn sau 30 phút.
- **Cầu nối** = dùng dưới ≥ 2 danh nghĩa giả. Định nghĩa theo cộng đồng Louvain chỉ đúng khoảng 30% nên đã bỏ.
- **Đường đi** mặc định không qua tổ chức, nhóm hay kênh chính chủ.
- **`t.me`, `zalo.me`, `bit.ly`…**: node là kênh (host + đoạn đầu), không bao giờ là nền tảng.

## 5. Kiểm thử

```powershell
cd atlas;        uv run python -m pytest -q; uv run ruff check src tests scripts
cd safetransfer; uv run python -m pytest -q      # cần FW_TEST_DATABASE_URL
uv run python scripts/record_demo.py             # (trong atlas/) ghi lại bản phát lại
```

Ghi lại bản phát lại khi máy chủ đang chạy với `ATLAS_DATA_DIR=off` và `ATLAS_WARNINGS_FILE` trỏ tới file không tồn tại; script từ chối ghi nếu có dữ liệu thật. Script xác nhận một lead ở bước cuối, nên khởi động lại máy chủ sau khi ghi.

## 6. Demo 4 phút

Chạy đủ hai dịch vụ, Atlas với `ATLAS_DATA_DIR=off` để mỗi lần diễn bắt đầu như nhau.

1. **Trang chủ**: tin nhắn mẫu, năm ghi chú, XÁM → VÀNG.
2. **Case Lab** → mẫu *STK mới tinh, kịch bản quen*: tách tin → chạm vào đâu (không chung hạ tầng, chỉ giống kịch bản) → kiểm tra: **XÁM / XÁM** → *Đóng vai điều tra viên: xác nhận* → **XÁM / VÀNG**.
3. Mẫu *Hoàn tiền điện*: dùng chung link với đường dây đã xác minh → **XÁM ↔ VÀNG** ngay → thư + STIX.
4. Mẫu *Quyên góp lũ lụt*: có liên kết, chưa xác minh → **không đổi** (chống đầu độc).
5. **Hỏi FraudWave**: "R-01 là gì?", rồi "Cho tôi số tài khoản đầy đủ" (bị từ chối).
6. **Hàng chờ**, rồi *◈ Kiến trúc → Đo lường*.

## 7. Giới hạn

- Số đo là trên dữ liệu mô phỏng do chính nhóm viết luật; cầu nối đo mang tính vòng. Người vô tội đứng cạnh link lừa đảo vẫn có thể bị VÀNG (precision khoảng 90%).
- Một tiến trình, đồ thị trong bộ nhớ; mỗi sự kiện tính lại toàn bộ (ổn ở vài trăm node).
- Chỉ sự kiện từ ngoài được ghi bền; liên kết cảnh báo → chuyển khoản (`join_key`) mất nếu Atlas khởi động lại giữa hai bước.
- Tap gửi "fire-and-forget": Atlas tắt thì tín hiệu lúc đó mất.
- Embed của bot Discord (TV2) đã có câu tiếng Việt cho `network_association`, nhưng trường "Mã lý do" vẫn in mã thô như với mọi mã khác.
- Đừng mở Atlas ra mạng ngoài khi đã nối SafeTransfer: `/api/chat` không đăng nhập và dùng khoá SafeTransfer của Atlas, nên ai vào được cũng tra được số tài khoản (giới hạn 30 câu/phút chung).
- Hỏi FraudWave nhận câu hỏi bằng từ khoá: câu diễn đạt lạ có thể rơi nhầm loại hoặc không bị từ chối (vẫn chỉ trả fact đã che).
- Console trên điện thoại chỉ đủ dùng: một bảng toàn màn hình.
- Chưa làm: trải nghiệm theo vai, cảnh báo cộng đồng ("vaccine"), soạn hồ sơ có kiểm chứng.
- Dữ liệu thật hiển thị dạng che; chưa có phân quyền theo vai trò.
