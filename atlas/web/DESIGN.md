# Trang chủ và đăng nhập: thiết kế

## Việc chính
Trong 10 giây, người xem thấy một tin nhắn lừa đảo bị mổ ra ở đâu, và biết bấm vào đâu.

## Token màu
| Token | Giá trị | Nghĩa duy nhất |
| --- | --- | --- |
| `--ink` / `--card` / `--line` | `#0c0c0f` / `#15151a` / `#2e2e37` | nền, mặt giấy tối, đường kẻ |
| `--text` / `--muted` | `#ededf0` / `#a6a6b2` | chữ (cả hai đạt AA trên nền và thẻ) |
| `--red` | `#ff6b61` | ĐỎ: không nên chuyển |
| `--amber` | `#ffb62e` | VÀNG: cần kiểm tra thêm |
| `--grey` | `#b9bec9` | XÁM: chưa đủ dữ liệu |
| `--green` | `#4fd07a` | XANH: khớp thông tin đã biết |
| `--pen` | `#9db0ff` | bút biên tập: ghi chú bên lề, gạch chân, liên kết, viền focus |

Nút chính màu giấy sáng trên nền tối, không mượn màu verdict. Không có màu "neon" trang trí.

## Chữ
- Thân: Be Vietnam Pro 400/500/700, 17px, dòng 1.55.
- Ghi chú bên lề: Patrick Hand, 20px. Khác hẳn chữ thân nên đọc ra ngay là "người phân tích viết thêm".
- Cả hai có subset tiếng Việt, tự host (`fonts/`), kiểm bằng chuỗi `ữ ặ ỡ ỷ Đ`.

## Bố cục
```
FraudWave                                    Atlas điều tra · Đăng nhập
Một tin nhắn, đọc như người điều tra
┌ tin nhắn mẫu (mô phỏng) ───────────┐  ghi chú bút
│ Em là nhân viên điện lực EVN.      │  ← mạo danh EVN
│ Quý khách được hoàn 2.150.000đ…    │  ← mồi hoàn tiền
│ truy cập evn-uudai-moi[.]demo      │  ← link không chính chủ
│ chuyển phí vào MB ******5005       │  ← STK ngoài danh bạ EVN
│ gấp trong hôm nay ạ.               │  ← tạo gấp gáp
└────────────────────────────────────┘
XÁM lúc nhận → ghi chú: đồ thị nhận ra kịch bản → điều tra viên xác nhận → VÀNG
[Thử trong Case Lab]
Kiểm tra trước khi chuyển: [__________] [Kiểm tra]
Kiểu lừa đang gặp: thẻ to + thẻ nhỏ không đều
Theo tỉnh (chỉ khi có đủ dữ liệu thật)
Vào theo vai
Trang này biết gì, không biết gì (thật/mô phỏng, ngày cập nhật, Zero-PII)
```
Dưới 760px: ghi chú chuyển xuống ngay dưới câu nó chú thích.

## Nguyên tắc
1. Hero là vật thật của sản phẩm (tin nhắn bị chú thích), không phải khẩu hiệu kèm số liệu.
2. Một chuyển động tự chạy duy nhất: các ghi chú hiện lần lượt. `prefers-reduced-motion` thì đứng yên.
3. Không số liệu nếu không có dữ liệu thật.
4. Một hành động một tên: "Kiểm tra", "Thử trong Case Lab", "Hỏi FraudWave".

## Tự phê bình bản phác đầu (mặc định hay gặp) và cách sửa
- Tiêu đề gradient căn giữa, một màu neon: bỏ; căn trái, màu chỉ theo nghĩa verdict.
- Ba thẻ tính năng bằng nhau: thay bằng lưới không đều theo số kiểu lừa thật sự có.
- Kính mờ, bo tròn lớn: bỏ; bo 6px, đường kẻ 1px như hồ sơ.
- Đường nối SVG từ ghi chú sang chữ: gãy khi xuống dòng; thay bằng lưới hai cột, mỗi câu một hàng.
- Ba chấm XÁM → VÀNG dễ đọc thành "máy tự đoán": ghi rõ bước "điều tra viên xác nhận" ở giữa.

## Đăng nhập (bài học chống giả mạo)
Chọn vai bằng một chạm, không có ô mật khẩu. Hiện tên miền đang mở (tô đậm phần chính) và "dấu tin cậy"
người dùng tự chọn lần đầu. Vai chỉ đổi giao diện, không phải bảo mật.

## Chụp màn hình và sửa (desktop 1440, mobile 390)
| Thấy trên ảnh | Sửa |
| --- | --- |
| Trang chủ lỗi JS, thẻ và tỉnh đứng ở "Đang tải" | Sửa cách lấy phần tử trong `home.js` |
| Menu mobile thụt vào vì ô "dấu tin cậy" rỗng | Ẩn ô khi rỗng |
| Cảnh báo "đừng nhập mật khẩu thật" bị làm mờ | Cho chữ sáng, cách khối dưới |
| Thẻ lớn trống một khoảng | Câu mẫu cỡ lớn, nguồn neo đáy thẻ |
| Console: nhãn vai đè thanh trên; tab "Đường dây / Hàng chờ" bị bóp còn một vạch | Nhãn vai nằm dưới tên; tab không co |
| Mobile: bảng chi tiết che nút xác nhận; khung chat hở phía trên | Không tự mở chi tiết trên điện thoại; CSS `section` chỉ áp cho trang |

Đã kiểm: không cuộn ngang ở 390px, font Be Vietnam Pro và Patrick Hand tải được, mở từ tệp (không máy chủ) vẫn chạy.

## Chưa làm
- Console chỉ đủ dùng trên điện thoại (một bảng toàn màn hình), chưa thiết kế riêng cho màn nhỏ.
- Chưa kiểm với trình đọc màn hình. Tương phản tính theo WCAG: chữ, chữ mờ, bút và 4 màu verdict đều ≥ 6,5:1 trên nền và thẻ.
