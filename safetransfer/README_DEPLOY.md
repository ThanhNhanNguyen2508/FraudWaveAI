# SafeTransfer: hướng dẫn triển khai (TV1)

Nhánh: `release/safetransfer-deploy`. Đường chính là **Docker Compose + PostgreSQL**. Đường systemd
(không Docker, `../deploy/DEPLOY_FOR_AGENT.md`) là phương án phụ cho máy ít RAM và **chưa được kiểm
đầu-cuối** cho bản này.

Trạng thái kiểm chứng và giới hạn: `RELEASE_MANIFEST.json`.

## 1. Cần có

- Linux có Docker Engine + Compose v2, nginx, certbot, một tên miền trỏ về máy.
- RAM: khoảng 2 GB (có swap) khi chạy cả Guardian; build image cần tải PyTorch CPU.
- TV3 gửi **riêng** (không qua Git, không dán vào chat nhóm): passphrase của gói dữ liệu, và quyết
  định về Casso (app id/secret) nếu dùng.
- Tự sinh trên server: `FW_HMAC_KEY`, mật khẩu Postgres, `API_KEYS`, secret phiên kiểm thử.

## 2. Lấy mã và cấu hình

```bash
git clone --branch release/safetransfer-deploy <URL repo> /opt/FraudWaveAI
cd /opt/FraudWaveAI/deploy
cp .env.example .env && chmod 600 .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # chạy một lần cho mỗi secret
```

Điền `.env`. Những điểm hay sai:

- `DATABASE_URL` dùng host `db` và đúng mật khẩu `POSTGRES_PASSWORD`.
- `FW_WEB_TRUSTED_ORIGINS` là đúng origin HTTPS công khai (không có `/` cuối).
- `FW_LOOKUP_PROVIDER=casso` bắt buộc có app id, secret và `FW_LOOKUP_TOTAL_BUDGET`. Chưa có thì
  đặt `off`.
- `FW_LOOKUP_SHOW_NAME=off` cho tới khi xác nhận được quyền hiển thị tên công khai.
- **Không bao giờ đổi `FW_HMAC_KEY` sau khi đã dựng database.** Đổi khoá thì phải dựng lại từ đầu.

Phiên kiểm thử cho Ban Tổ chức (chỉ cần nếu BTC dùng ca mô phỏng):

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"      # FW_WEB_TEST_SESSION_SECRET
read -rs CODE && printf %s "$CODE" | sha256sum                 # FW_WEB_TEST_ACCESS_CODES
```

Mã truy cập (tối thiểu theo kiểm tra của app, nên dài và ngẫu nhiên) gửi riêng cho BTC. **Hết hạn mã**:
xoá digest khỏi `.env` rồi khởi động lại API sau TechDay. Hạn của một phiên đã cấp là 2 giờ, độc lập
với hạn của mã; muốn huỷ ngay mọi phiên đang mở thì đổi `FW_WEB_TEST_SESSION_SECRET`.

## 3. Dựng database từ gói dữ liệu

Gói `safetransfer/FraudWave_Deployment_Data.zip` nằm trong nhánh. Nội dung thật được mã hoá.

```bash
cd /opt/FraudWaveAI/deploy
docker compose --profile local-db up -d db
docker compose --profile local-db --profile bootstrap build bootstrap
docker compose --profile local-db --profile bootstrap run --rm bootstrap          # dry run
docker compose --profile local-db --profile bootstrap run --rm bootstrap --apply
```

Lệnh sẽ hỏi passphrase. Dry run chỉ đọc. `--apply` chạy: kiểm gói → migration `0003` → seed mô phỏng
→ registry T-34 → cảnh báo T-43 → kiểm số đếm, khớp `recipient_key` với khoá của bạn, và kiểm chạy
lại không đổi gì. File giải mã chỉ nằm trong `tmpfs` của container và biến mất khi lệnh kết thúc.

Kỳ vọng:

| Mục | Giá trị |
| --- | --- |
| Tổ chức thật / tài khoản official thật | 40 / 67 |
| Tổ chức mô phỏng | 3 |
| Evidence từ cảnh báo công khai | 69 (F09, F11 không có) |
| Evidence mô phỏng / tổng | 5 / 74 |
| `recipient_key parity` | 136/136 |

Số `active` / `historical` tính theo ngày chạy (hạn 180 ngày từ ngày công bố), nên sẽ giảm dần.
Tại 03/12/2026 dữ liệu gốc cho 33 / 36.

Mã thoát: 0 xong · 1 kiểm tra không đạt · 2 thiếu cấu hình hoặc sai passphrase (database chưa bị
đụng). Database có dữ liệu không phải do gói và khoá này tạo ra thì lệnh từ chối.

## 4. Chạy ứng dụng

```bash
docker compose --profile local-db up -d --build
curl -s http://127.0.0.1:8000/v1/health          # policy_version = st-policy-0.4
```

API chỉ publish trên `127.0.0.1`; Postgres không publish cổng nào.

nginx + HTTPS:

```bash
sudo cp nginx.docker.conf.example /etc/nginx/sites-available/fraudwave   # sửa server_name
sudo ln -s /etc/nginx/sites-available/fraudwave /etc/nginx/sites-enabled/fraudwave
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d <tên miền>
```

Sau certbot, giữ dòng `Strict-Transport-Security` trong server 443. **Không** đổi dòng
`X-Forwarded-For $remote_addr` thành `$proxy_add_x_forwarded_for`.

### Proxy tin cậy

API tin `X-Forwarded-For` **chỉ** từ gateway của network Compose (`172.30.57.1`), là địa chỉ mà
nginx trên host đi vào. Nếu subnet đụng hàng, đặt cả `FW_DOCKER_SUBNET` và `FW_FORWARDED_ALLOW_IPS`.
Hệ quả: mọi tiến trình trên host được tin như proxy. Không publish cổng API ra ngoài.

Kiểm sau triển khai: từ hai mạng khác nhau (Wi-Fi và 4G), gọi quá giới hạn quét QR ở một bên; bên
kia vẫn phải dùng được. Nếu cả hai cùng bị chặn, định danh khách đang sai: dừng và báo TV3.

## 5. Checklist nghiệm thu (TV1)

- [ ] `bootstrap --apply` in đúng bảng ở §3 và `APPLIED and verified.`
- [ ] `/v1/health` có `st-policy-0.4`; `/docs`, `/openapi.json` trả 404.
- [ ] `https://<tên miền>/web` tải được, header có `Content-Security-Policy` và
      `Permissions-Policy: camera=(self)`.
- [ ] Hai mạng khác nhau có giới hạn riêng (§4).
- [ ] Camera quét được trên Android và iPhone qua HTTPS.
- [ ] Các ca trong `FraudWave_BTC_TestKit.zip` khớp `expected_results.csv`.
- [ ] Casso (nếu bật): thử tay tối đa vài lượt bằng tài khoản của chính mình; không chạy hàng loạt.
- [ ] `.env` quyền 600; backup đầu tiên đã tạo (§6).

## 6. Backup và khôi phục

```bash
docker compose --profile local-db exec -T db pg_dump -U fraudweave -Fc fraudweave > backup.dump
chmod 600 backup.dump
docker compose --profile local-db exec -T db createdb -U fraudweave restore_check
docker compose --profile local-db exec -T db pg_restore -U fraudweave -d restore_check < backup.dump
docker compose --profile local-db exec -T db dropdb -U fraudweave restore_check
```

Dump chỉ dùng được với **đúng** `FW_HMAC_KEY` đã tạo nó; cất khoá ở chỗ khác với dump. Không commit
dump.

Rollback bản triển khai: `git checkout <tag trước>` rồi `docker compose up -d --build`. Schema `0003`
tương thích ngược về dữ liệu; không chạy `alembic downgrade` trên database đang dùng.

## 7. Giới hạn đã biết

- Một worker duy nhất: rate limit, quota và **ngân sách Casso** nằm trong bộ nhớ, reset khi restart;
  cache `screening_id` của Guardian mất khi restart.
- Dependency của model Guardian (`torch`, `transformers`) chưa được khoá phiên bản.
- Dữ liệu cảnh báo công khai không phải kết luận pháp lý; hạn tính từ ngày công bố.
- Chưa có: kiểm thử đầu-cuối Discord → Guardian → SafeTransfer.

## 8. Xử lý sự cố

| Triệu chứng | Nguyên nhân thường gặp |
| --- | --- |
| `/web` trả 404 | `FW_WEB_MODE` trống hoặc `off` |
| `/web/api/*` trả 403 | `FW_WEB_TRUSTED_ORIGINS` không khớp origin hoặc `Host` |
| Mọi request 500 | thiếu hoặc sai cấu hình (xem log container; ví dụ Casso bật mà thiếu budget) |
| Mọi người cùng bị 429 | proxy không được tin (§4) |
| Bootstrap: `wrong passphrase, or the payload was modified` | sai passphrase, hoặc file ZIP hỏng khi tải |
| Bootstrap: `rows that this bundle and FW_HMAC_KEY did not create` | database cũ, hoặc đã đổi khoá |
| Đã tồn tại claim tổ chức thật mà ra ĐỎ C2 với mọi tài khoản | API chạy khác `FW_HMAC_KEY` lúc import |

## 9. Tạo lại artifact (chỉ TV3)

```bash
uv run --extra deploy  python scripts/build_deploy_bundle.py --t34-staging ... --t34-approval ... \
    --t43-staging ... --t43-approval ...
uv run --extra release python scripts/build_btc_testkit.py --site-url https://<tên miền>/web
```

Trước khi commit hai ZIP: chỉ phân phối khi được phép (duyệt import **không** phải duyệt phân phối
lại), xác nhận ZIP dữ liệu chỉ có `README_DATA.md`, `DATA_MANIFEST.json`, `payload.bin`; TestKit
không có mã truy cập, secret hay tài khoản thật ngoài phần đã được phép.
