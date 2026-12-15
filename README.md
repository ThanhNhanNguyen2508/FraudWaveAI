# FraudWave – Chặn lừa đảo trước khi tiền rời khỏi ví

**MoMo Tech Contest 2026.** FraudWave phát hiện tin nhắn lừa đảo trong nhóm chat và kiểm tra người nhận ngay trước khi người dùng bấm *Chuyển*.

Kẻ gian phải nói dối ở hai nơi: **lời tự xưng** trong chat ("Tôi là BHXH TP.HCM") và **tài khoản nhận tiền**. FraudWave đặt hai thứ đó cạnh nhau. Nguyên tắc thiết kế: *AI để hiểu · Luật để quyết định · Con người để xác nhận.*

| Thử ngay | Địa chỉ |
| --- | --- |
| Bot Discord (Guardians) | https://discord.gg/UvEb9zYTB |
| Web SafeTransfer | https://fraudwave.anh2english.com/web |

---

## 1. Kiến trúc

```
 Tin nhắn Discord
      │
      ▼
 ┌────────────────┐  POST /v1/screen   ┌──────────────────────────┐
 │ 01 Discord Bot │ ─────────────────▶ │ 02 Guardians             │
 │ (discord/)     │                    │ ViSoBERT Claim Frame V2  │
 │ băm HMAC mọi ID│ ◀── tier 0–3 ───── │ + bộ luật B1–B5          │
 └────────────────┘                    └────────────┬─────────────┘
      │ nút "Check" mang #sid=<screening_id>        │ ClaimContext (cache 30 phút)
      ▼                                             ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ 03 SafeTransfer (safetransfer/) – HCSRI                      │
 │ STK / VietQR + lời tự xưng → Org Registry, Group Trust,      │
 │ Evidence Store, tra chủ tài khoản (Casso) → Ordered Decision │
 │ List (first-match-wins)                                      │
 └───────────────────────────────┬──────────────────────────────┘
                                 ▼
          04 Kết luận 4 màu: ĐỎ · VÀNG · XÁM · XANH + reason codes + bằng chứng
```

| Thành phần | Thư mục | Vai trò |
| --- | --- | --- |
| **Discord Bot** | `discord/` | Thu tín hiệu trong nhóm chat, gọi Guardians, hiển thị cảnh báo, `/report`, `/confirm`, `/setup`, `/transfer`, `/check-qr`, trình mô phỏng NPC `/demo`. Băm **HMAC-SHA256** mọi Discord ID ngay tại bot. |
| **Guardians** | `guardian/` | `POST /v1/screen`. Mô hình **ViSoBERT Claim Frame V2** (5 đầu ra) trích lời tự xưng; bộ luật **B1–B5** xếp cấp cảnh báo 0–3. AI một mình chỉ lên tới Cấp 1, Cấp 2–3 cần mâu thuẫn đã kiểm chứng. |
| **SafeTransfer** | `safetransfer/` | `POST /v1/transfer-risk`, `POST /v1/qr/decode`, trang web `/web`. Phương pháp **HCSRI**: quyết định bằng logic xác định, không dùng điểm ML. |

### 1.1 Guardians – bộ luật B1–B5

| Bước | Tên | Làm gì |
| --- | --- | --- |
| B1 | Claim Frame | ViSoBERT trích tổ chức, vai trò, hành vi, áp lực, mồi nhử |
| B2 | Channel Extract | Tách link (đã defang), số điện thoại, STK, VietQR |
| B3 | Registry Lookup | Đối chiếu tổ chức chính thức và quỹ nhóm đã khai báo |
| B4 | Contradictions | C1 kênh không chính chủ · C4 tên miền giả · C6 tổ chức không bao giờ đòi chuyển tiền · C7 áp lực · C8 đòi OTP/giấy tờ/cài app · C9 người gửi mới |
| B5 | Tiering | 0 Im lặng · 1 Báo mod · 2 Cảnh báo công khai · 3 Xoá tin + cảnh báo |

5 đầu ra của **ViSoBERT Claim Frame V2**: **NER** (ORG · ROLE · PERSON · PROGRAM), **Voice** (tự xưng / chuyển tiếp / chỉ nhắc tới), **Action** (click_link · give_otp · transfer), **Pressure** (urgency · threat · authority), **Lure** (12 kiểu mồi nhử lừa đảo tiếng Việt).

### 1.2 SafeTransfer – HCSRI

**HCSRI** (*Hierarchical Contradiction-Driven Symbolic Risk Inference*) gồm 4 giai đoạn:

1. **Knowledge Representation:** gom lời tự xưng (`ClaimContext`), danh tính người nhận, registry tổ chức và bằng chứng lừa đảo.
2. **Contradiction Modeling:** C2 sai danh tính (tài khoản không phải tài khoản chính thức/quỹ đã khai báo) · C3 sai loại chủ tài khoản · C5 bằng chứng lừa đảo đã xác minh · C6 vi phạm chính sách tổ chức.
3. **Hierarchical Inference:** **Ordered Decision List**, luật ưu tiên cao nhất thoả mãn sẽ quyết định (**first-match-wins**), chính sách `st-policy-0.4`.
4. **Explainable Decision:** trả về verdict, hành động đề xuất, reason codes và bằng chứng.

Nền tảng: **Propositional Logic · Ordered Decision Lists · Non-Compensatory Reasoning · Rule-Based Conflict Resolution**, theo hướng **Conflict-Aware Decision Intelligence**:
- **Conflict Awareness:** xử lý rõ xung đột giữa xác minh danh tính và bằng chứng lừa đảo (`registry_conflict`).
- **Anti-Poisoning:** báo cáo chưa xác minh không tự đẩy lên rủi ro cao.
- **Priority-Aware Safety:** mâu thuẫn nghiêm trọng luôn được xét trước; tín hiệu yếu không bù trừ được.

| Kết luận | Hành động | Khi nào |
| --- | --- | --- |
| 🔴 ĐỎ | Huỷ giao dịch | Tự xưng không khớp tài khoản chính thức (C2/C3/C6) hoặc có bằng chứng lừa đảo đã xác minh còn hạn (C5) |
| 🟡 VÀNG | Gọi xác minh qua kênh chính thức | Báo cáo chưa xác minh, tổ chức chưa có trong registry, cảnh báo cũ (`historical_fraud_report`), bằng chứng trái chiều |
| ⚪ XÁM | Chưa đủ dữ liệu | Không có thông tin để kết luận. **Không có nghĩa là an toàn** |
| 🟢 XANH | Tiếp tục | Khớp tài khoản chính thức / quỹ nhóm đã khai báo, hoặc tra được chủ tài khoản mà không có cảnh báo |

Lỗi hoặc timeout không bao giờ trả XANH.

### 1.3 Quyền riêng tư (Zero-PII)

- STK được băm **HMAC-SHA256** thành `recipient_key`; database chỉ lưu key và số đã che (`******7890`).
- Discord ID băm ngay tại bot; `screening_id` tự hết hạn sau **30 phút**.
- Không log, không lưu nội dung tin nhắn, STK gốc, payload QR, số tiền chính xác hay nội dung chuyển khoản.
- Kết quả AI không bao giờ tự thành bằng chứng: phải có moderator `/confirm`.
- Dữ liệu demo đều synthetic (dải STK `999000…`), có cờ `is_synthetic` và cách ly khỏi chế độ live.

---

## 2. Kết quả

Nguồn: slide `PREVENTION.pptx` và báo cáo đánh giá trong repo.

| Chỉ số | Giá trị | Nguồn trong repo |
| --- | --- | --- |
| Tin nhắn lừa đảo được Guardians phát hiện (tier ≥ 1) | **96,5%** trên 3.717 tin kiểm thử | `guardian/evals/guardian-policy-0.1.json` |
| Cảnh báo nhầm công khai | **1,1%** | như trên |
| F1 trung bình 5 đầu ra ViSoBERT V2 | **89,8%** (V1: 50,7%) | `guardian/evals/model/` |
| F1 từng đầu ra | NER 86,6% · Voice 93,4% · Action 94,1% · Pressure 83,3% · Lure 91,4% | như trên |
| Thời gian xử lý trung vị | **89,7 ms**, chỉ CPU | slide |
| Kịch bản đặc tả SafeTransfer | **165/165** đạt · 0 Xanh nhầm · 0 Đỏ nhầm | `safetransfer/contracts/fixtures/eval/` |
| Chi phí vận hành | ~**$3/tháng** (VPS 1 vCPU · 2 GB RAM), ~43× rẻ hơn gọi API GPT-5 nano | slide |

Tập 3.717 tin là dữ liệu synthetic. Mục tiêu recall ≥ 90% và báo nhầm ≤ 1% cần được đo lại trên tin nhắn thật (xem `guardian/README.md`).

---

## 3. Cấu trúc repo

```
FraudWaveAI/
├── README.md                ← file này
├── safetransfer/            SafeTransfer + thư viện dùng chung `fraudweave` (FastAPI, PostgreSQL)
│   ├── src/fraudweave/      api/ · common/ (VietQR, chuẩn hoá STK, HMAC, ngân hàng) · safetransfer/ (policy, service)
│   │                        registry/ · evidence/ · storage/ · dataset/ · eval/
│   ├── web/safetransfer-check/   trang web kiểm tra (HTML/CSS/JS thuần, quét camera)
│   ├── migrations/          Alembic 0001–0003
│   ├── data/seed, data/mock dữ liệu synthetic
│   ├── contracts/           OpenAPI, fixtures, bộ đánh giá 165 ca, BTC TestKit
│   ├── scripts/             seed, import dataset, đánh giá, đóng gói deploy, TestKit
│   ├── FraudWave_BTC_TestKit.zip   bộ ca kiểm thử cho Ban Tổ chức (chỉ dữ liệu mô phỏng)
│   └── README.md, README_DEPLOY.md
├── atlas/                   FraudWave Atlas: trang chủ, knowledge graph truy vết, Case Lab, Hỏi FraudWave (xem atlas/README.md)
├── guardian/                Guardians: /v1/screen, ViSoBERT Claim Frame, bộ luật B1–B5
├── discord/                 Discord Bot + trình mô phỏng NPC
├── deploy/                  Docker Compose, Dockerfile, nginx, systemd (xem mục 4.5)
└── data/                    dump database + catalog kiểm thử (xem mục 5.1)
```

---

## 4. Cách chạy

### 4.1 Yêu cầu

- **Python 3.11** (cả 3 dự án khai báo `requires-python >= 3.11`)
- [**uv**](https://docs.astral.sh/uv/) (SafeTransfer, Guardians)
- **Docker Desktop** / Docker Engine (PostgreSQL 16)
- Node.js 18+ (chỉ để chạy test JavaScript của trang web)
- Discord bot token và quyền **Message Content Intent** (chỉ cho bot)
- Khoảng 2 GB RAM nếu chạy Guardians với mô hình (PyTorch CPU)

Mọi secret (`FW_HMAC_KEY`, `API_KEYS`, `DATABASE_URL`, `DISCORD_BOT_TOKEN`, Casso…) được sinh tại máy hoặc gửi riêng, **không commit**. Mỗi thư mục có `.env.example` liệt kê đủ biến.

### 4.2 SafeTransfer (web demo trên máy cá nhân)

```powershell
cd safetransfer
uv sync
Copy-Item .env.example .env          # điền FW_HMAC_KEY (>= 32 ký tự), API_KEYS, DATABASE_URL, POSTGRES_PASSWORD
docker compose up -d db              # PostgreSQL 16 local

# App đọc cấu hình từ biến môi trường (không tự đọc .env): nạp .env vào shell
Get-Content .env | Where-Object { $_ -match '^\s*[^#\s][^=]*=' } | ForEach-Object {
  $name, $value = $_ -split '=', 2
  if ($value.Trim()) { Set-Item -Path "Env:$($name.Trim())" -Value $value.Trim() } }

uv run alembic upgrade head          # tạo schema (migration 0003)
uv run python scripts/seed_db.py     # dữ liệu synthetic cho demo
$env:FW_WEB_MODE = "demo"            # demo = chỉ dữ liệu mô phỏng; live = dữ liệu thật
uv run uvicorn fraudweave.api.main:app --no-access-log --no-proxy-headers
```

- Mở **http://localhost:8000/web** (chỉ chấp nhận `localhost`/`127.0.0.1` ở demo mode). Health check: `http://localhost:8000/v1/health`.
- Chế độ demo có sẵn **nhóm demo "Lớp 5A"** và 2 ca mẫu (G2, R3) để thử Group Trust.
- **Chế độ live + phiên kiểm thử:** đặt `FW_WEB_MODE=live`, `FW_WEB_TRUSTED_ORIGINS`, `FW_WEB_TEST_SESSION_SECRET` và `FW_WEB_TEST_ACCESS_CODES`. Người kiểm thử nhập mã ở cuối trang. Trong phiên, STK `999000…` dùng dữ liệu mô phỏng, STK khác dùng dữ liệu thật.
- **Tra chủ tài khoản qua Casso:** `FW_LOOKUP_PROVIDER=casso` kèm app id, secret và `FW_LOOKUP_TOTAL_BUDGET`. Mặc định `off`; `FW_LOOKUP_SHOW_NAME=off` cho tới khi xác nhận quyền hiển thị tên.

Kiểm thử:

```powershell
uv run pytest                        # cần FW_TEST_DATABASE_URL trỏ tới một database test riêng
uv run ruff check . ; uv run ruff format --check .
node --test tests/js                 # logic của trang web
```

### 4.3 Guardians + SafeTransfer trong một app

```powershell
cd guardian
uv sync --extra model                # torch CPU, transformers 4.x
uv run pytest -q                     # test model thật tự bỏ qua nếu chưa có model
uv run python scripts/download_model.py                 # (tuỳ chọn) tải trước ~388 MB
uv run python scripts/screen_text.py --text "VIETCOMBANK: Tai khoan bi khoa, dang nhap diem-vn-vcbank[.]com nhap OTP ngay!"
uv run uvicorn fraudweave_guardian.app:app --no-access-log --no-proxy-headers
```

- App gộp `/v1/screen` của Guardians với toàn bộ SafeTransfer và **dùng chung screening cache**, nên luồng `screening_id → /web` chạy được. Cần cùng các biến `API_KEYS`, `FW_HMAC_KEY`, `DATABASE_URL` như SafeTransfer.
- Không có database: đặt `FW_GUARDIAN_REGISTRY=data/registry/guardian-demo-orgs.json` và `FW_GUARDIAN_MODE=demo`.
- Lưu ý: `guardian/pyproject.toml` cài gói `fraudweave` từ **nhánh `main` trên GitHub**, không phải thư mục `safetransfer/` local.

### 4.4 Discord Bot

```powershell
cd discord
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env          # DISCORD_BOT_TOKEN, API_BASE_URL, API_KEY, FW_IDENTITY_HMAC_KEY,
                                     # DISCORD_GUILD_IDS, DISCORD_CHANNEL_IDS, SAFE_TRANSFER_WEB_URL...
.\.venv\Scripts\python.exe -m fraudweave_tv2.main
.\.venv\Scripts\python.exe -m pytest
```

- `DISCORD_CHANNEL_IDS=*` để nghe mọi kênh trong guild được phép (trừ kênh mod).
- **Trình mô phỏng NPC:** `SIMULATOR_ENABLED=true` kèm `SIM_GUILD_A_ID`, `SIM_CHANNEL_A_ID`, `SIM_WEBHOOK_A_URL` mở các lệnh `/demo`, `/demo_next`, `/demo_stop`. Các lệnh này chạy 7 kịch bản trong `fraudwave_discord_scenarios_v1.json` với fixture `demo_fixtures.json` (chỉ STK `999000…`).

### 4.5 Triển khai server

- **Docker Compose + PostgreSQL (đường chính):** xem `safetransfer/README_DEPLOY.md` và `deploy/docker-compose.yml`, gồm nginx + HTTPS (certbot), proxy tin cậy, backup/khôi phục.
- **systemd, không Docker (VPS 2 GB RAM):** xem `deploy/DEPLOY_FOR_AGENT.md`. Có đường nhanh khôi phục từ `FraudWave_Full_Database.dump`.
- Dump chỉ dùng được với **đúng `FW_HMAC_KEY`** đã tạo ra nó. Không đổi khoá sau khi đã dựng database.

---

## 5. Dữ liệu

### 5.1 Thư mục `data/` (có trong repo)

| File | Nội dung | Lưu ý |
| --- | --- | --- |
| `FraudWave_Full_Database.dump` | Bản `pg_dump` của database SafeTransfer (PostgreSQL 16, migration 0003): 40 tổ chức thật + 67 tài khoản chính thức, 69 cảnh báo công khai T-43 (33 còn hạn, 36 lịch sử tại 03/12/2026), 3 tổ chức và 6 evidence synthetic, nhóm demo Lớp 5A | STK chỉ ở dạng `recipient_key` + số che. Chỉ khôi phục được với đúng `FW_HMAC_KEY` (nhóm gửi riêng, không có trong repo). Có thể chứa `audit_log` của các lần chạy thử |
| `FraudWave_Full_Database_Test_Catalog.md` | Audit database và catalog kiểm thử thủ công: inventory 145 dòng, 22 ca đề xuất cho BTC (G01–G22), kịch bản Discord, edge case Casso/QR | **Chứa STK thật đầy đủ** của tài khoản tổ chức (T-34) và tài khoản trong cảnh báo công khai (T-43), dùng để kiểm thử. Tài khoản cảnh báo chỉ là tài khoản *xuất hiện trong nguồn cảnh báo công khai*, không phải kết luận pháp lý về chủ tài khoản. Không dùng để chuyển tiền thật, không tạo QR thanh toán cho các tài khoản này |

Khôi phục dump vào PostgreSQL local:

```powershell
docker compose -f safetransfer/docker-compose.yml up -d db
$db = docker compose -f safetransfer/docker-compose.yml ps -q db
docker cp data/FraudWave_Full_Database.dump "${db}:/tmp/fw.dump"
docker exec $db pg_restore -U fraudweave -d fraudweave --clean --if-exists --no-owner /tmp/fw.dump
docker exec $db rm /tmp/fw.dump
```

Sau đó chạy SafeTransfer với đúng `FW_HMAC_KEY` của dump (mục 4.2, bỏ bước `seed_db.py` vì dump đã có dữ liệu synthetic). Dùng sai khoá thì mọi tra cứu không khớp, và claim một tổ chức thật sẽ ra ĐỎ C2. Trên server, xem đường khôi phục nhanh trong `deploy/DEPLOY_FOR_AGENT.md`.

### 5.2 Dữ liệu trong repo

| Dữ liệu | Vị trí | Nguồn / loại |
| --- | --- | --- |
| Tổ chức, nhóm, evidence demo | `safetransfer/data/seed/*.json` | Synthetic (`example.invalid`, dải `999000`) |
| Chủ tài khoản mô phỏng | `safetransfer/data/mock/name_inquiry.json` | Synthetic |
| Danh sách 76 tổ chức ngân hàng/ví, 58 được chấp nhận | `safetransfer/src/fraudweave/common/data/bank_aliases.json` | Snapshot **VietQR** `api.vietqr.io/v2/banks` (02/12/2026); 10 BIN gốc đối chiếu danh sách **NHNN (SBV)** |
| Bộ đánh giá 165 ca + lịch sử các vòng | `safetransfer/contracts/fixtures/eval*/` | Tự xây dựng, synthetic |
| Fixtures contract (VietQR, chuẩn hoá STK, định danh) | `safetransfer/contracts/fixtures/` | Tự xây dựng |
| Bộ ca BTC TestKit (QR PNG, CSV, XLSX, PDF) | `safetransfer/FraudWave_BTC_TestKit.zip` | Sinh từ `cases.json`, nhãn đối chiếu qua API thật |
| Registry demo của Guardians | `guardian/data/registry/` | Synthetic |
| Tập kiểm thử Guardians V1 (40 + 44 tin) | `guardian/data/eval/` | Synthetic |
| Kịch bản Discord + fixture | `discord/fraudwave_discord_scenarios_v1.json`, `discord/demo_fixtures.json` | Synthetic |

### 5.3 Dữ liệu thật

- **T-34 – Org Registry:** 73 tài khoản công bố công khai của tổ chức (BHXH, quỹ từ thiện, Hội Chữ thập đỏ, trường học…); 67 được duyệt và import. Mỗi record có `source_url` tới trang chính thức.
- **T-43 – Cảnh báo công khai:** 79 tài khoản từ thông báo của cơ quan chức năng (Bộ Công an, công an tỉnh…); 69 được duyệt và import. Đây là tài khoản *xuất hiện trong cảnh báo công khai*, không phải kết luận pháp lý về chủ tài khoản. Cảnh báo có hạn 180 ngày từ ngày công bố, sau đó còn 730 ngày ở dạng lịch sử.
- Trong repo: database chỉ lưu `recipient_key` + số che (file dump); STK đầy đủ có trong `data/FraudWave_Full_Database_Test_Catalog.md` để kiểm thử. Bộ dataset gốc (file staging, file duyệt, ảnh QR của tổ chức) nằm ngoài repo.

---

## 6. Công nghệ sử dụng

| Nhóm | Công nghệ |
| --- | --- |
| Ngôn ngữ | Python 3.11, JavaScript (ES2020, không framework), SQL |
| AI / NLP | **ViSoBERT** (kiến trúc **XLM-R**, tiền huấn luyện trên văn bản mạng xã hội tiếng Việt), fine-tune thành **ViSoBERT Claim Frame V2** multi-task 5 đầu ra; **PyTorch** (CPU-only), **Hugging Face Transformers**, Safetensors, SentencePiece, Hugging Face Hub |
| Suy luận rủi ro | **HCSRI**, Ordered Decision List (first-match-wins), Propositional Logic, Non-Compensatory Reasoning, Rule-Based Conflict Resolution; bộ luật Guardians **B1–B5**, mâu thuẫn **C1–C9** |
| Backend | **FastAPI**, Uvicorn, Pydantic v2, SQLAlchemy 2, Alembic, psycopg 3 |
| Database | **PostgreSQL 16** |
| VietQR / ảnh | Parser **VietQR / EMVCo** tự viết (CRC, tag 38, NAPAS), **OpenCV** (giải mã QR phía server, process riêng có timeout), Pillow; **jsQR** + `BarcodeDetector` để quét **camera** trên trình duyệt |
| Chat | **Discord** qua discord.py, httpx (async), webhook cho trình mô phỏng NPC |
| Tra chủ tài khoản | **Casso** Open API (name inquiry), có hạn mức và ngân sách |
| Bảo mật / riêng tư | **HMAC-SHA256** (`recipient_key`, định danh Discord), cookie phiên ký HMAC, CSP nghiêm ngặt, rate limit theo khách, AES-256-GCM + scrypt (`cryptography`) cho gói dữ liệu |
| Triển khai | **Docker / Docker Compose**, **nginx**, Certbot (HTTPS), systemd, VPS 1 vCPU · 2 GB RAM |
| Công cụ phát triển | uv, hatchling, pytest, pytest-asyncio, Ruff, `node --test`, GitHub Actions (CI của Guardians) |
| Báo cáo / đóng gói | ReportLab (PDF), openpyxl (XLSX), qrcode (ảnh VietQR mô phỏng) |

---

## 7. Tài sản có sẵn (không do nhóm tạo ra)

| Tài sản | Dùng cho | Nguồn / giấy phép |
| --- | --- | --- |
| Mô hình nền **ViSoBERT** (UIT NLP) | Backbone của Claim Frame V2 | Hugging Face `uitnlp/visobert`. Checkpoint sau fine-tune của nhóm: `danny2507/visobert-claimframe-v2`, ghim commit `9beb46f` |
| Bộ dữ liệu **VN SMS Scam & Phishing** | Huấn luyện Claim-Frame-V2 (82.949 tin, 79.316 train) | Dữ liệu công khai |
| Bộ dữ liệu **Social Network Scam Corpus** | Như trên | Dữ liệu công khai |
| Dữ liệu tổng hợp bằng LLM | Bổ sung Claim-Frame-V2 | Nhóm sinh bằng LLM (xem mục 9) |
| Danh sách ngân hàng **VietQR** | Bảng BIN / alias | `https://api.vietqr.io/v2/banks`, snapshot 02/12/2026 |
| Danh sách BIN của **Ngân hàng Nhà nước** | Đối chiếu 10 BIN gốc | `sbv.gov.vn` |
| Đặc tả **VietQR / NAPAS 247, EMVCo QR** | Parser VietQR | Tài liệu công khai, ghi chú trong `safetransfer/docs/vietqr-spec-notes.md` |
| Trang công bố tài khoản chính thức của tổ chức (T-34) và thông báo cảnh báo của cơ quan chức năng (T-43) | Org Registry, Evidence Store | URL nguồn lưu theo từng record |
| **jsQR 1.4.0** | Phát hiện QR khi quét camera | Apache-2.0, chép nguyên vẹn, có test ghim hash (`safetransfer/web/safetransfer-check/vendor/`) |
| Font **DejaVu Sans** | PDF của BTC TestKit | Bitstream Vera / public domain (`safetransfer/assets/fonts/LICENSE_DEJAVU`) |
| **Casso** Open API | Tra tên chủ tài khoản | Dịch vụ bên thứ ba, cần app id/secret riêng |
| **Discord** API | Nền tảng chat | Dịch vụ bên thứ ba |

---

## 8. Thư viện mã nguồn mở

| Thư viện | Dự án | Giấy phép |
| --- | --- | --- |
| FastAPI | SafeTransfer, Guardians | MIT |
| Uvicorn | SafeTransfer | BSD-3-Clause |
| Pydantic v2 | cả 3 | MIT |
| SQLAlchemy | SafeTransfer | MIT |
| Alembic | SafeTransfer | MIT |
| psycopg 3 (`psycopg[binary]`) | SafeTransfer | LGPL-3.0 |
| opencv-python-headless | SafeTransfer | Apache-2.0 (OpenCV), MIT (đóng gói) |
| Pillow | SafeTransfer | MIT-CMU (HPND) |
| python-multipart | SafeTransfer | Apache-2.0 |
| cryptography | SafeTransfer (deploy) | Apache-2.0 / BSD-3-Clause |
| ReportLab, qrcode | SafeTransfer (release) | BSD |
| openpyxl | SafeTransfer (release) | MIT |
| PyTorch | Guardians | BSD-3-Clause |
| Transformers, Safetensors, Hugging Face Hub | Guardians | Apache-2.0 |
| SentencePiece | Guardians | Apache-2.0 |
| protobuf | Guardians | BSD-3-Clause |
| discord.py | Discord Bot | MIT |
| httpx | Discord Bot | BSD-3-Clause |
| python-dotenv | Discord Bot | BSD-3-Clause |
| jsQR | Trang web | Apache-2.0 |
| pytest, Ruff, hatchling | dev | MIT |
| pytest-asyncio | dev | Apache-2.0 |
| psutil | dev | BSD-3-Clause |
| httpx2 | dev (TestClient) | xem trang PyPI của gói |
| PostgreSQL | hạ tầng | PostgreSQL License |
| nginx | hạ tầng | BSD-2-Clause |
| Certbot | hạ tầng | Apache-2.0 |
| uv | công cụ | MIT / Apache-2.0 |

Phiên bản khoá trong `safetransfer/uv.lock` và `guardian/uv.lock`; Discord Bot ghim khoảng phiên bản trong `discord/pyproject.toml`. Mã của `discord/` phát hành theo giấy phép MIT (`discord/LICENSE`).

---

## 9. Công cụ AI đã dùng

### 9.1 AI bên trong sản phẩm

| Thành phần | Mô hình | Vai trò |
| --- | --- | --- |
| Guardians | **ViSoBERT Claim Frame V2** do nhóm fine-tune, chạy local trên CPU, **không gọi API ngoài** | Hiểu tin nhắn: trích lời tự xưng, hành vi, áp lực, mồi nhử |
| SafeTransfer | **Không dùng AI** | Verdict từ logic xác định (HCSRI), kiểm chứng được |

GPT-5 nano chỉ được dùng làm **mốc so sánh chi phí và tốc độ** trong slide, không nằm trong sản phẩm.

### 9.2 AI hỗ trợ phát triển

| Công cụ | Dùng để |
| --- | --- |
| **Claude Code** (Anthropic; Claude Opus 5.5, Claude Sonnet 5.5) | Lập trình, review code, viết test, audit dữ liệu, tài liệu. Các commit có trailer `Co-Authored-By: Claude …` |
| **OpenAI Codex** | Lập trình và review song song |
| **ChatGPT** (OpenAI) | Hỗ trợ đối chiếu nguồn cảnh báo công khai T-43; người duyệt cuối vẫn là thành viên nhóm |
| **GitHub Copilot** | Gợi ý code (có commit co-author) |
| LLM sinh dữ liệu | Sinh một phần dữ liệu huấn luyện tổng hợp cho Claim-Frame-V2 |

Mọi đầu ra của AI đều được thành viên nhóm review. Dữ liệu thật chỉ được import sau khi con người duyệt từng record.

---

## 10. Giới hạn đã biết

- Chạy **một worker**: rate limit, quota Casso và cache `screening_id` nằm trong bộ nhớ, mất khi khởi động lại.
- Registry giả định **closed-world**: tài khoản hợp lệ của một tổ chức đã có trong registry nhưng chưa được import sẽ ra ĐỎ C2 khi người dùng claim đúng tổ chức đó.
- C3 (chủ tài khoản là cá nhân) chỉ có dữ liệu trong chế độ mô phỏng; chế độ live chưa có nguồn loại chủ tài khoản.
- Chưa có lượt kiểm thử đầu-cuối chính thức Discord → Guardians → SafeTransfer trên bản triển khai.
- Số liệu Guardians đo trên tin synthetic; cần tập tin nhắn thật để đo lại.

## 11. Tài liệu chi tiết

| Chủ đề | File |
| --- | --- |
| SafeTransfer: kiến trúc, cấu trúc code | `safetransfer/README.md` |
| Triển khai Docker / bootstrap dữ liệu | `safetransfer/README_DEPLOY.md` |
| Triển khai systemd, khôi phục dump | `deploy/DEPLOY_FOR_AGENT.md` |
| Contract API | `safetransfer/contracts/openapi.json`, `safetransfer/contracts/CONTRACT_STATUS.md` |
| Kịch bản demo | `safetransfer/docs/demo-script.md`, `discord/docs/demo-runbook.md` |
| Guardians: mô hình, đo lường, tích hợp | `guardian/README.md`, `guardian/docs/` |
| Discord Bot | `discord/README.md`, `discord/docs/` |
