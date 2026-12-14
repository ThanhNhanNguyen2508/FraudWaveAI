# FraudWave Atlas – Knowledge Graph truy vết lừa đảo

> Guardians phát hiện ở **từng tin nhắn**, SafeTransfer quyết định cho **từng giao dịch**.
> Atlas nối các tín hiệu rời rạc đó thành **bức tranh đường dây**: ai dùng chung tài khoản, số điện thoại, tên miền nào, đang giả danh ai, lan sang những nhóm nào, và tài khoản nào là "cầu nối" chuyển tiền giữa các đường dây.

**Trạng thái: demo.** Toàn bộ dữ liệu là **synthetic** (STK dải `999000…`, tổ chức hậu tố `-demo`, tên miền TLD `.demo`, nguồn `example.invalid`). Chưa nối trực tiếp với Guardians/SafeTransfer đang chạy; điểm tích hợp là `POST /api/ingest` (mục 4).

## 1. Chạy

```bash
cd atlas
uv sync
uv run uvicorn fraudwave_atlas.app:app --port 8800
# mở http://localhost:8800
```

`ATLAS_SIM=0` để tắt luồng sự kiện mô phỏng. Test: `uv run pytest -q` · Lint: `uv run ruff check src tests`.

Không cần mạng khi demo: `force-graph` và `3d-force-graph` đã nằm trong `web/vendor/`.

## 2. Kiến trúc

```
 Discord Bot ─▶ Guardians /v1/screen ─▶ SafeTransfer /v1/transfer-risk
      │ /report /confirm      │ tier 0–3            │ ĐỎ/VÀNG/XÁM/XANH + reason codes
      └───────────────┬───────┴─────────────────────┘     + cảnh báo công khai của cơ quan chức năng
                      ▼
          POST /api/ingest   (AtlasEvent, Zero-PII, idempotent theo event_id)
                      ▼
          Event Log (append-only)  ──▶  Graph Projection (entity resolution)
                                              ▼
          Intelligence: Evidence-Decay · Louvain rings · PageRank/Betweenness · Wave detector
                                              ▼
          Server-Sent Events  ──▶  Atlas Console (2D/3D, time-travel, hồ sơ truy vết)
```

| Thành phần | File | Vai trò |
| --- | --- | --- |
| Contract | `src/fraudwave_atlas/contracts.py` | `AtlasEvent` / `Indicator`. STK chỉ là `recipient_key` (`rk_…`) + số che `******1234`; SĐT chỉ là `ph_…` + số che. Số chưa che bị từ chối ngay tại cửa, lỗi 422 không echo lại input. |
| Graph store | `graph.py` | Event log là nguồn sự thật, đồ thị là projection. Node: `account · phone · domain` (hạ tầng) và `org · group · case` (ngữ cảnh). Cạnh: `co_occurs · claims · official_account · seen_in · warned_by`. |
| Analytics | `analytics.py` | Rủi ro, đường dây, cầu nối, đợt sóng (mục 3). |
| World | `world.py` | 14 ngày lịch sử synthetic + simulator live: 7 đường dây, mule dùng chung, đợt sóng, đường dây mới. |
| API + SSE | `app.py` | `GET /api/graph · /api/node/{id} · /api/dossier/{id} · /api/path · /api/search`, `POST /api/ingest · /api/sim`, `GET /api/stream`. |
| Console | `web/` | HTML/CSS/JS thuần + force-graph. |

## 3. Kỹ thuật & insight

| # | Kỹ thuật | Vì sao |
| --- | --- | --- |
| A1 | **Evidence-Decay Propagation**: rủi ro lan từ bằng chứng qua *hạ tầng*, ×0.7/bước, **trần 70%** | Liên đới là manh mối, không phải bằng chứng. Chỉ bằng chứng riêng (moderator `/confirm`, cảnh báo cơ quan chức năng) mới lên NGHIÊM TRỌNG. Mỗi điểm có **chuỗi giải thích** (seed → … → node). |
| A2 | **Không lan rủi ro qua node tổ chức / nhóm** | Nếu lan, TK chính thức của EVN sẽ bị nhuộm đỏ chỉ vì kẻ gian giả danh EVN. Đây là *claim–payee mismatch* của SafeTransfer áp dụng lên đồ thị. TK vừa chính thức vừa có bằng chứng → trạng thái `conflict`, cần người duyệt. |
| A3 | **Louvain + ID ổn định** (ghép Jaccard) | Phát hiện đường dây trên đồ thị hạ tầng có trọng số; đường dây giữ tên & màu khi lớn dần. |
| A4 | **Money-mule detection** | Node có láng giềng thuộc ≥ 2 đường dây = cầu nối, xếp hạng bằng betweenness. PageRank có trọng số cho độ trung tâm. |
| A5 | **Wave detection theo tỷ trọng** | Tỷ trọng của một tổ chức bị giả danh trong 60 s so với nền (≥ 3×, ≥ 9 tin). So tỷ trọng thay vì số lượng: không báo động khi lưu lượng chỉ tăng chung. |
| A6 | **Anti-poisoning** | Báo cáo chưa xác minh tối đa 30%: không thể bôi đỏ tài khoản người vô tội bằng báo cáo giả. |
| A7 | **Phát hiện trước báo cáo** | Kẻ gian xoay vòng STK nhưng dùng lại domain/SĐT: STK mới tinh dính vào hạ tầng đã biết → lên MEDIUM/HIGH trước khi có ai báo cáo (KPI "Phát hiện trước báo cáo"). |
| A8 | **Event-sourcing → Time-travel** | Tua lại / Replay để xem đường dây hình thành; mọi kết luận kiểm toán được từ log. |

Nguyên tắc giữ nguyên của FraudWave: *AI để hiểu · Luật để quyết định · Con người để xác nhận.* Atlas đưa **manh mối** cho điều tra viên; verdict vẫn do HCSRI của SafeTransfer.

## 4. Tích hợp (integrate-later)

Mỗi dịch vụ gửi một `AtlasEvent` sau khi có kết quả (fire-and-forget, không chặn luồng chính):

| Nguồn | `kind` | Ánh xạ |
| --- | --- | --- |
| Guardians `/v1/screen` | `screening` | `tier`, tổ chức tự xưng (NER ORG), lure, reason codes, chỉ dấu kênh B2 (domain đã defang → bare host; SĐT/STK → key + che) |
| SafeTransfer `/v1/transfer-risk` | `transfer_check` | `recipient_key`, `account_masked`, verdict, reason codes, `claimed_org` |
| Discord `/report`, `/confirm` | `user_report`, `mod_confirm` | `guild_hash` làm `group` |
| Evidence `public_warning` (T-43) | `public_warning` | `authority`, `source_url`, `published_on` |
| Org Registry | `official_account` | TK chính thức → không bao giờ nhận rủi ro lan truyền |

```bash
curl -X POST localhost:8800/api/ingest -H 'content-type: application/json' -d '{
  "event_id": "st-req-123", "kind": "transfer_check", "source": "safetransfer",
  "indicators": [{"type": "account", "key": "rk_…", "display": "******7890", "bank": "VCB"}],
  "claimed_org": "EVN-demo", "verdict": "red", "reason_codes": ["C2"]}'
```

Chưa làm (ngoài demo): đọc trực tiếp bảng `evidence`/`orgs` của SafeTransfer (read-only, chỉ cột key + che); lưu event log bền vững; phân quyền theo vai trò (cơ quan chức năng / moderator / người dân chỉ xem tổng hợp).

## 5. Kịch bản demo 3 phút

1. **Toàn cảnh** – các "lãnh thổ" đường dây (hull), halo đỏ = rủi ro cao, viền hồng = mule. Đổi màu *Đường dây* / *Rủi ro*, bật **3D**.
2. **▶ Replay** – tua 14 ngày: đường dây hình thành, lớn dần, cảnh báo công khai xuất hiện.
3. **Click một STK đỏ** – gauge rủi ro, *Vì sao?*, chuỗi lan truyền bằng chứng, dòng thời gian, verdict SafeTransfer.
4. **⤳ Truy vết** → chọn một tổ chức: đường đi ngắn nhất giữa hai thực thể, có hạt sáng chạy trên đường.
5. **⚡ Đợt sóng** – chiến dịch BHXH-demo bùng phát: viền đỏ màn hình, thẻ cảnh báo ×N, domain mới nối vào đường dây cũ.
6. Toast **◎ Phát hiện sớm** – STK mới chưa ai báo cáo đã bị kéo vào đường dây.
7. **⎙ Hồ sơ** – hồ sơ truy vết in được / JSON cho cơ quan chức năng, có nguồn và disclaimer.
8. **◈ Kiến trúc** – sơ đồ pipeline + thuật toán cho phần hỏi đáp kỹ thuật.
