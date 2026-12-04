## 6. Real-world Fraud Intelligence Dataset

Dataset dưới đây đã được research và đối chiếu với nguồn công bố công khai ngày 02/12/2026.

Tổng cộng:

- 79 unique bank-account pairs.
- 11 case groups.
- Không chứa synthetic accounts.
- Nguồn công bố từ năm 2025 đến 2026.
- Không phải dữ liệu blacklist trực tiếp từ hệ thống ngân hàng.

Source IDs F01–F11 là ID của dataset, không phải Task ID trong Harness.

Mọi STK phải được xử lý dưới dạng string, giữ nguyên các số 0 đầu.

Không yêu cầu research thêm dataset. Sử dụng chính xác dữ liệu được cung cấp.

### F01 — Mạo danh nhà chùa

Authority: Công an tỉnh Thái Nguyên.

Published: 2026-05-17.

Scam category candidate: charity_impersonation.

Evidence context: Cơ quan Công an công bố tài khoản được sử dụng để nhận tiền công đức trong vụ việc giả danh sư thầy chùa Thạch Long.

Records:

VCB:

- 1055860492

Source:

[https://bocongan.gov.vn/bai-viet/thai-nguyen-xu-ly-doi-tuong-mao-danh-su-thay-chua-thach-long-de-lua-dao-chiem-doat-tien-ung-ho-cong-duc-1778989161](https://bocongan.gov.vn/bai-viet/thai-nguyen-xu-ly-doi-tuong-mao-danh-su-thay-chua-thach-long-de-lua-dao-chiem-doat-tien-ung-ho-cong-duc-1778989161)

Count: 1.

### F02 — Mạo danh giáo xứ

Authority: Cơ quan An ninh điều tra Công an tỉnh Hà Tĩnh.

Published: 2026-10-01.

Scam category candidate: charity_impersonation.

Evidence context: Vụ án giả danh giáo xứ để kêu gọi quyên góp xây dựng nhà thờ. Cơ quan điều tra đề nghị người từng chuyển tiền vào các tài khoản sau trình báo.

Records:

Vikki Bank:

- 0110699914

Agribank:

- 1802281018635

Source:

[https://bocongan.gov.vn/bai-viet/khoi-to-2-doi-tuong-lap-fanpage-gia-danh-giao-xu-lua-dao-tien-tu-thien-1790823696](https://bocongan.gov.vn/bai-viet/khoi-to-2-doi-tuong-lap-fanpage-gia-danh-giao-xu-lua-dao-tien-tu-thien-1790823696)

Count: 2.

Note: Vụ án đang được điều tra tại thời điểm công bố. Không kết luận người đứng tên tài khoản đã bị kết án.

### F03 — Lừa đảo đặt cọc nông sản

Authority: Công an tỉnh Thái Nguyên.

Published: 2026-05-13.

Scam category candidate: purchase_deposit_fraud.

Evidence context: Cơ quan điều tra xác định ba tài khoản được sử dụng để nhận tiền trong vụ án lừa đảo đặt cọc mua hàng.

Records:

MB Bank:

- 012349399999

MSB:

- 02001011879584

VPBank:

- 273364177

Source:

[https://congan.thainguyen.gov.vn/index.php/tin-tuc/an-ninh-trat-tu/tim-bi-hai-trong-vu-lua-dao-chiem-doat-tai-san-xay-ra-tren-khong-gian-mang-tai-tinh-thai-nguyen-3538.html](https://congan.thainguyen.gov.vn/index.php/tin-tuc/an-ninh-trat-tu/tim-bi-hai-trong-vu-lua-dao-chiem-doat-tai-san-xay-ra-tren-khong-gian-mang-tai-tinh-thai-nguyen-3538.html)

Count: 3.

### F04 — Lừa đảo bán cây cảnh

Authority: Công an tỉnh Hưng Yên.

Published: 2026-07-26.

Scam category candidate: online_shopping_fraud.

Evidence context: Tài khoản nhận tiền đặt cọc trong vụ án bán cây cảnh qua mạng.

Records:

VietinBank:

- 100875019561

Source:

[https://congan.hungyen.gov.vn/thong-bao-tim-bi-hai-c238414.html](https://congan.hungyen.gov.vn/thong-bao-tim-bi-hai-c238414.html)

Count: 1.

### F05 — Lừa đảo bán điện thoại

Authority: Công an tỉnh Hưng Yên.

Published: 2026-04-03.

Scam category candidate: online_shopping_fraud.

Evidence context: Tài khoản nhận tiền trong vụ án giả mạo cửa hàng bán điện thoại qua mạng.

Records:

MSB:

- 0868668488

Source:

[https://congan.hungyen.gov.vn/thong-bao-truy-tim-bi-hai-trong-vu-an-hinh-su-lua-dao-chiem-doat-tai-san-xay-ra-tren-khong-gian-mang-c234848.html](https://congan.hungyen.gov.vn/thong-bao-truy-tim-bi-hai-trong-vu-an-hinh-su-lua-dao-chiem-doat-tai-san-xay-ra-tren-khong-gian-mang-c234848.html)

Count: 1.

### F06 — Lừa đảo dịch vụ vận chuyển

Authority: Công an tỉnh Ninh Bình.

Published: 2025-11-05.

Scam category candidate: service_payment_fraud.

Evidence context: Tài khoản được xác định liên quan đến hành vi chiếm đoạt tiền của lái xe và chủ xe.

Records:

Vietcombank:

- 0411000997642

Source:

[https://bocongan.gov.vn/bai-viet/tim-bi-hai-co-lien-quan-den-vu-an-lua-dao-chiem-doat-tai-san-xay-ra-tai-ninh-binh-1762331235](https://bocongan.gov.vn/bai-viet/tim-bi-hai-co-lien-quan-den-vu-an-lua-dao-chiem-doat-tai-san-xay-ra-tai-ninh-binh-1762331235)

Count: 1.

### F07 — Lừa đảo mua bán đá quý

Authority: Công an tỉnh Ninh Bình.

Published: 2025-11-21.

Scam category candidate: online_shopping_fraud.

Evidence context: Hai tài khoản nhận tiền trong vụ án mua bán đá quý qua livestream.

Records:

BVBank:

- 1277041000696

VPBank:

- 0377936693

Source:

[https://bocongan.gov.vn/bai-viet/tim-bi-hai-lien-quan-den-vu-an-hinh-su-lua-dao-chiem-doat-tai-san-xay-ra-tai-ninh-binh-1763721150](https://bocongan.gov.vn/bai-viet/tim-bi-hai-lien-quan-den-vu-an-hinh-su-lua-dao-chiem-doat-tai-san-xay-ra-tai-ninh-binh-1763721150)

Count: 2.

### F08 — Lừa đảo trò chơi qua livestream và rửa tiền

Authority: Công an tỉnh Hưng Yên phối hợp Công an tỉnh Lạng Sơn.

Published: 2025-12-17.

Scam category candidate: online_prize_fraud.

Evidence context: Thông báo tìm bị hại trong vụ án lừa đảo chiếm đoạt tài sản và rửa tiền, liệt kê các tài khoản được sử dụng để thực hiện hành vi lừa đảo.

Records:

MB Bank:

- 9999238952999
- 3382856384333
- 83319297177000
- 2278382878888
- 8228398271999
- 0709330899999
- 67586854166686
- 68258447858888
- 9999258328999
- 22225002222
- 0346465788481
- 0974931891
- 2102200468686
- 3356766754555
- 0268888555965
- 1209032002222
- 2051055856582
- 2105910585288
- 02551234567800
- 3546638383547
- 4185646676575
- 5665585589965
- 32123355665588
- 32622266388666
- 9990116022003
- 5256866664675
- 56688557855888
- 95708199999

Source:

[https://congan.hungyen.gov.vn/co-quan-an-ninh-dieu-tra-cong-an-tinh-hung-yen-thong-bao-tim-bi-hai-trong-vu-an-lua-dao-chiem-doat-t-c232281.html](https://congan.hungyen.gov.vn/co-quan-an-ninh-dieu-tra-cong-an-tinh-hung-yen-thong-bao-tim-bi-hai-trong-vu-an-lua-dao-chiem-doat-t-c232281.html)

Count: 28.

### F09 — Nghi vấn lừa đảo bán cát đãi vàng

Authority: Công an tỉnh Sơn La.

Published: 2026-05-29.

Scam category candidate: online_shopping_fraud.

Evidence context: Cơ quan điều tra đang xác minh vụ việc có dấu hiệu tội phạm liên quan đến hoạt động bán cát đãi vàng qua mạng.

Records:

VPBank:

- 0334736641
- 394810468
- 0855950649
- 0778693229

VIB:

- 087723980
- 087062452
- 082171329

Source:

[https://bocongan.gov.vn/bai-viet/tim-bi-hai-trong-vu-viec-lua-dao-chiem-doat-tai-san-tren-khong-gian-mang-xay-ra-tai-tinh-son-la-va-cac-tinh-lien-quan-1780049777](https://bocongan.gov.vn/bai-viet/tim-bi-hai-trong-vu-viec-lua-dao-chiem-doat-tai-san-tren-khong-gian-mang-xay-ra-tai-tinh-son-la-va-cac-tinh-lien-quan-1780049777)

Count: 7.

Important: Đây là nhóm tài khoản liên quan đến vụ việc đang xác minh. Không tự động elevate thành verified fraud evidence hoặc RED chỉ vì nguồn là cơ quan Công an.

### F10 — Lừa đảo đầu tư giả danh quỹ VinFast

Authority: Cục Cảnh sát hình sự, Bộ Công an.

Publisher: Báo Công an Nhân dân.

Published: 2026-11-30.

Scam category candidate: investment_fraud.

Evidence context: Thông báo tìm bị hại trong vụ án lừa đảo đầu tư, công bố các tài khoản được sử dụng để nhận tiền của người bị hại.

Records:

LPBank:

- 131880613353

MB Bank:

- 098765363636
- 158999968
- 0584825288
- 294623636
- 81100235
- 3674936366
- 228188188
- 00023232
- 3105829999
- 0963751988
- 857524368

Vietcombank:

- 1047466746
- 1047545330

VPBank:

- 1709091990
- 345719385
- 321146252

Techcombank:

- 19039975043015
- 18505154

ACB:

- 559656

Eximbank:

- 318606064

MSB:

- 3101010823704
- 80000638706

VietinBank:

- 117640798686
- 111002983213
- 113002982442

HDBank:

- 01070407007679
- 0812637288

BIDV:

- 8600261111
- 8600681111

Source:

[https://cand.vn/cuc-canh-sat-hinh-su-thong-bao-tim-nguoi-bi-hai-trong-vu-an-post829115.html](https://cand.vn/cuc-canh-sat-hinh-su-thong-bao-tim-nguoi-bi-hai-trong-vu-an-post829115.html)

Count: 30 unique accounts.

Data quality note: Bài công bố có 31 dòng nhưng MB Bank 3674936366 xuất hiện hai lần ở dòng 16 và 21. Dataset đã deduplicate.

### F11 — Lừa đảo mua bán đá quý, vụ án khác

Authority: Công an tỉnh Ninh Bình.

Publisher: Báo Ninh Bình.

Published: 2025-11-19.

Official notice: 822/TB-ANĐT-Đ1, ngày 2025-11-12.

Scam category candidate: online_shopping_fraud.

Evidence context: Thông báo tìm bị hại trong vụ án mua bán đá quý qua livestream, khác vụ án F07.

Records:

VIB:

- 076898165
- 081828644
- 077358318

Source:

[https://baoninhbinh.org.vn/cong-an-tinh-ninh-binh-thong-bao-tim-bi-hai-251119161236167.html](https://baoninhbinh.org.vn/cong-an-tinh-ninh-binh-thong-bao-tim-bi-hai-251119161236167.html)

Count: 3.

