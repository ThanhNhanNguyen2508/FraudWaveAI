# FraudWeave Guardian (TV1)

Guardian đọc tin nhắn trong nhóm Discord và chỉ cảnh báo khi một tin **nói thay một tổ chức hoặc một vai trò**, **đòi người đọc làm gì đó**, và **kênh trong tin không phải kênh chính chủ** (thiết kế ScamShield). Khi có claim, Guardian chuyển `ClaimContext` sang SafeTransfer qua `screening_id`, để nút "Chuyển khoản" mở trang Check với đúng ngữ cảnh.

```
bot Discord (TV2) ──POST /v1/screen──▶ Guardian (TV1) ──ClaimContext──▶ screening cache ──▶ /v1/transfer-risk, /web (TV3)
```

## Claim-Check B1–B5

| Bước | Làm gì | Code |
| --- | --- | --- |
| B1 Đọc tin | ViSoBERT Claim Frame V2 (5 head): NER ORG/ROLE/PERSON/PROGRAM, `voice`, `action`, `pressure`, `lure` | `claim_frame.py` |
| B2 Trích kênh | link (kể cả `[.]`), SĐT, STK cạnh tên ngân hàng, VietQR, từ khoá hành động; STK/QR đi qua `fraudweave.common` (K01) | `indicators.py` |
| B3 Tra cứu | org được claim → registry TV3 (domain, hotline, STK chính thức, `never_asks`); quỹ nhóm đã khai báo (Group Trust) | `registry.py` |
| B4 Mâu thuẫn | C1 kênh không chính chủ · C4 tên miền giả · C6 org không bao giờ đòi chuyển tiền · C7 áp lực · C8 đòi OTP/giấy tờ/cài app · C9 người gửi mới | `policy.py`, `reasons.py` |
| B5 Tier | 0 im lặng · 1 báo mod · 2 trả lời công khai · 3 xoá + trả lời | `policy.py` |

Tier công khai (2–3) cần **mâu thuẫn từ registry**, hoặc **model chắc chắn (≥ 0,8) kèm tín hiệu mềm hay kênh**. Model đứng một mình chỉ được báo mod. Người hỏi "tin này thật không?" không bao giờ bị xoá tin.

## Kết quả đo (guardian-policy-0.1, CPU laptop)

Đo bằng `scripts/eval_guardian.py`, kết quả ở `evals/guardian-policy-0.1.json`. Recall là tỷ lệ tin lừa có tier ≥ 1; báo nhầm công khai là tỷ lệ tin thường bị trả lời hoặc xoá.

| Tập | Số tin | Recall (tier ≥ 1) | Recall công khai | Báo nhầm công khai | Tin thường bị báo mod | p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 demo | 40 | 87,5% | 41,7% | **0%** | 0% | 86 ms |
| V1 hard | 44 | 94,7% | 63,2% | 4,0% (1 ca) | 20% | 79 ms |
| Benchmark V2 gộp | 3.717 | 96,5% | 79,3% | 1,1% | 5,0% | 153 ms |

[GIẢ ĐỊNH] Các tập trên là **synthetic**, dùng tên tổ chức bịa và `[URL]` thay link thật, nên registry hầu như không kích hoạt: số này chủ yếu đo nhánh model. Mục tiêu ScamShield là recall ≥ 90% và báo nhầm ≤ 1% trên **tin thật**. Cần một tập tin thật từ nhóm của các thành viên để đo đúng.

## Chạy

Cần [uv](https://docs.astral.sh/uv/). Thư viện `fraudweave` của TV3 được cài từ GitHub.

```powershell
uv sync --extra model                      # Python 3.11, torch CPU, transformers 4.x
uv run pytest -q                           # 63 test; test model thật tự bỏ qua nếu thiếu model
uv run python scripts/screen_text.py --text "VIETCOMBANK: ... diem-vn-vcbank[.]com"
```

App gộp (SafeTransfer + `/v1/screen`, dùng chung cache). Cần `.env` của TV3 (`API_KEYS`, `FW_HMAC_KEY`, `DATABASE_URL`) cùng `.env.example` ở đây:

```powershell
uv run uvicorn fraudweave_guardian.app:app --no-access-log --no-proxy-headers
```

Không có DB thì đặt `FW_GUARDIAN_REGISTRY=data/registry/guardian-demo-orgs.json` và `FW_GUARDIAN_MODE=demo`.

## Model

Checkpoint public trên Hugging Face: **[danny2507/visobert-claimframe-v2](https://huggingface.co/danny2507/visobert-claimframe-v2)** (388 MB, không nằm trong git). Code ghim theo commit `9beb46f`. Lần chạy đầu sẽ **tự tải** về `models/visobert-v2` (hoặc thư mục `FW_GUARDIAN_MODEL_DIR`). Muốn tải trước:

```powershell
uv run python scripts/download_model.py
```

Tắt tự tải bằng `FW_GUARDIAN_MODEL_DOWNLOAD=0`. Đổi repo/bản model bằng `FW_GUARDIAN_MODEL_REPO` và `FW_GUARDIAN_MODEL_REVISION`. Checkpoint được lưu bằng transformers 4.57, nên dự án ghim `transformers<5`.

## Tài liệu

- `docs/tv3-integration.md`: mount vào app của Nhân, đề xuất sửa 2 dòng, câu hỏi về C1/C4/C7–C9.
- `docs/tv2-handoff.md`: request/response `/v1/screen` cho bot của Vinh.
- `contracts/fixtures/screen/`: 5 fixture (contract §8) cho TV2 làm mock; sinh lại bằng `scripts/gen_screen_fixtures.py`.

## Quyền riêng tư

Không log và không lưu text tin nhắn, tên hiển thị, STK hay SĐT. Log chỉ có `request_id`, tier, mã mâu thuẫn và độ trễ. Cache chỉ giữ `ClaimContext`. Response chỉ chứa STK đã che, `rk_…` và link đã defang. Kết quả AI **không bao giờ** tự thành evidence (D-080(3)): `evidence_candidate` chỉ là gợi ý để mod xác nhận.

### Ghi chú về F1 theo head (`evals/model/`)

`v2_dev` báo lure macro-F1 0,39 và voice 0,70, trong khi `v2_merged` báo 0,91 và 0,93. Hai con số này **không mâu thuẫn**: trainer lấy trung bình macro trên **mọi nhãn**, kể cả nhãn không có mẫu nào (khi đó F1 = 0). Dev V2 không có mẫu `voice=none` và chỉ có 5/12 loại lure. Tính theo từng nhãn thì model tốt: lure 0,91–0,97 trên 5 loại có mặt; voice: speaks_as 0,96, mentions 0,95, forwards 0,90.

Hệ quả cần lưu ý: **7 loại lure** (`fake_fund_or_payee_change`, `relative_or_acquaintance`, `trade_deposit_or_fake_bill`, `fake_job`, `investment`, `loan`, `other_scam`) **không có trong dev V2**, chỉ được đo trên 84 tin V1. Trong đó có loại quỹ lớp/đổi STK, đúng kịch bản demo nhóm.
