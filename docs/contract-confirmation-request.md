# Phiếu xác nhận contract cho tích hợp TV2

**Mục đích:** TV2 gửi phiếu này cho owner của TV1/TV3 để chốt các điểm cần thiết cho tích hợp.
Owner vui lòng điền phần phản hồi của mình, ghi ngày và gửi lại cho TV2/TV3.

> Đây là phiếu thu thập xác nhận, không thay thế contract, OpenAPI hoặc `CONTRACT_STATUS.md`.
> Không đánh dấu contract là `FROZEN` chỉ dựa trên nội dung phiếu này; TV3 cập nhật nguồn theo
> quy trình contract sau khi đủ phê duyệt.

## Quy tắc phản hồi

- Chỉ owner được nêu cho từng mục xác nhận phần thuộc quyền quyết định của mình.
- Với mỗi mục, chọn một trạng thái: `Đã xác nhận`, `Cần chỉnh sửa` hoặc `Còn mở`.
- Ghi nội dung/schema cụ thể, nguồn chuẩn nếu có, owner và ngày xác nhận. Không chỉ trả lời “OK”.
- Không gửi bot token, API key, `FW_HMAC_KEY`, `DATABASE_URL`, Discord ID thô, STK, message thật,
  hoặc dữ liệu cá nhân trong phiếu.
- Ví dụ và dữ liệu kiểm thử phải synthetic. Secrets chỉ cấu hình local qua kênh riêng đã được
  nhóm phê duyệt.

## K01 — Hash/identity adapter

**Owner xác nhận:** TV3; TV1 xác nhận khả năng tiêu thụ helper.

- Helper dùng chung và chữ ký hàm cho `guild_hash`, `channel_hash`, `sender_hash`,
  `member_hash`, `reporter_hash`:
- Prefix/format/độ dài từng loại hash:
- Salt/domain separation và nơi quản lý key:
- Quy tắc cho `reporter_hash` ở `user_report` và `mod_confirmed`:
- Có thể import helper từ package nào, phiên bản/commit nào:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K02 — Discord QR upload

**Owner xác nhận:** TV3 (endpoint `/v1/qr/decode`); TV2 (có duy trì QR scan trong Discord hay không).

- Xác nhận endpoint nhận đúng multipart field `image`:
- Định dạng/kích thước tối đa, xử lý `Content-Length` và lỗi:
- Rate limit theo user phía bot và theo client phía API:
- Có giữ tính năng `/check-qr` trong Discord khi Web Check đã có QR UI không:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K03 — Warning và SafeTransfer response UI

**Owner xác nhận:** TV3 về response SafeTransfer; TV1 về nội dung/cấp độ warning Guardian; TV2 về copy/UI.

- Guardian response fields và mapping tier/action được duyệt:
- SafeTransfer response fields TV2 được phép hiển thị (ví dụ `verdict`, `recommended_action`,
  `contradictions`, `reason_codes`, `recipient`, `demo_data_used`):
- Xác nhận visibility của warning/report/transfer actions (public hay ephemeral):
- Copy tiếng Việt đã duyệt hoặc yêu cầu sửa:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K04 — Policy và mapping verdict

**Owner xác nhận:** TV1/TV3 theo phạm vi policy; TV2 chỉ render response từ server.

- Policy/version làm nguồn sự thật:
- Xác nhận TV2 không tự tính verdict, không tự đặt ngưỡng Guardian:
- UI xử lý khi response thiếu field/không nhận diện được reason code:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K05/K06 — Evidence API, nguồn và quyền

**Owner xác nhận:** TV3 về endpoint/grants; TV1/TV2/TV3 về moderation/evidence policy.

- `POST /v1/evidence` schema cuối và response cho create/merge:
- `user_report`: field bắt buộc, ai tính `reporter_hash`, status/TTL do server đặt:
- `mod_confirmed`: role/permission chính xác, bot client grant, status/TTL do server đặt:
- `scam_type` enum được phép:
- Dedup/idempotency, retry/merge, retract và hành vi khi evidence đã `retracted`:
- Quy tắc phân biệt `simulation` và dữ liệu thật:
- Client/source grants cần cấp cho bot:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K07 — Screening ID và ClaimContext

**Owner xác nhận:** TV1 về ClaimContext; TV3 về cache/API; TV2 về handoff consumer.

- Schema `ClaimContext` cuối và các trường nullable:
- Format, TTL, nơi tạo/ghi cache và owner vận hành cache:
- Quy tắc scope, replay, invalid/expired ID và fallback về ClaimContext:
- Dữ liệu nào TV2 phải chuyển tiếp, dữ liệu nào tuyệt đối không gửi:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K08 — Guardian API

**Owner xác nhận:** TV1.

- Mount path, request/response schema cuối của `/v1/screen`:
- Metadata/message fields được phép gửi và attachment/QR behavior:
- `screening_id`, `claim_context`, `model_version` có mặt khi nào:
- Mapping response sang warning action; xác nhận tier 0–3 và nội dung tương ứng:
- Timeout/error behavior và cách phân biệt lỗi với kết quả screening:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K09 — Group Trust `/setup`

**Owner xác nhận:** TV2 về UX/permission; TV3 về API schema/policy.

- Payload cuối của `PUT /v1/groups/{guild_hash}/trust`:
- `anchors`, role enum, `display_name`, `set_by_hash`, giới hạn số lượng:
- Empty anchors/accounts có hợp lệ không; quy tắc `declared_accounts_only` khi chưa khai báo:
- Quyền Discord cần có để thay toàn bộ cấu hình; có cần yêu cầu anchor hiện tại không:
- Quy tắc cho nhóm thu hộ tổ chức:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K10 — Transfer handoff

**Owner xác nhận:** TV2/TV3.

- Đích đến: Web Check URL/path cuối:
- Handoff dùng URL, query parameter hay `postMessage`:
- Cách chuyển screening ID opaque; TTL và invalid/expired behavior theo K07:
- Xác nhận tuyệt đối không đưa STK, message, amount, API key hoặc Discord ID thô vào URL:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## K11/K12 — Runtime và deployment

**Owner xác nhận:** cả nhóm; TV3/TV2 cập nhật phần service của mình.

- Một process hay nhiều process; giới hạn worker:
- Rate limit/concurrency state dùng chung hay process-local:
- Hosting, public origin, TLS, trusted proxy và access-log policy:
- Secret management và ai được quyền cấp/revoke API key:
- Quy trình khởi động, health check, restart và rollback:
- Trạng thái: `Còn mở`
- Người xác nhận / ngày:

## Ghi chú sau khi owner phản hồi

TV2 chuyển các phản hồi đã xác nhận cho TV3 cập nhật nguồn contract/OpenAPI/fixtures/tests liên
quan. Nếu các owner chưa thống nhất, giữ trạng thái `Còn mở` và tiếp tục dùng adapter/stub
fail-closed; không tự chọn một phương án thay nhóm.
