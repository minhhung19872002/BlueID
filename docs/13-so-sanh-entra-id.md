# 13. So sánh BlueID với Microsoft Entra ID

Ngày lập: 2026-12-15 · Căn cứ: tài liệu công khai của Microsoft Entra ID (learn.microsoft.com/entra), đặc tả
`PROMPT_BlueID_ClaudeCode.md`, quyết định `docs/00`, hợp đồng `docs/05`, mã nguồn tại commit lập bảng.

Tài liệu Microsoft dùng để đối chiếu (theo nhóm):
- Tổng quan: https://learn.microsoft.com/entra/fundamentals/whatis
- Phương thức xác thực, TAP, SSPR: https://learn.microsoft.com/entra/identity/authentication/concept-authentication-methods ,
  https://learn.microsoft.com/entra/identity/authentication/howto-authentication-temporary-access-pass ,
  https://learn.microsoft.com/entra/identity/authentication/concept-sspr-howitworks
- Truy cập có điều kiện: https://learn.microsoft.com/entra/identity/conditional-access/overview
- Bảo vệ danh tính: https://learn.microsoft.com/entra/id-protection/overview-identity-protection
- Định danh bên ngoài (B2B): https://learn.microsoft.com/entra/external-id/what-is-b2b

## 13.1. Cách đọc

| Trạng thái | Nghĩa |
|---|---|
| **Có** | BlueID có tính năng tương đương (API và giao diện cổng hoặc BlueAdmin) |
| **Một phần** | Có phần lõi; cột "Ghi chú" nói phần còn thiếu |
| **Chưa** | Không có; thuộc phạm vi một nhà cung cấp định danh như BlueID |
| **Cố ý khác** | BlueID chọn cách khác, có quyết định trong `docs/00` |
| **Ngoài phạm vi** | Đặc tả (mục 12) hoặc `docs/00` loại ra |

Cột "Admin": mã yêu cầu BlueAdmin đã gửi BlueID (`B-nn`, docs/05 mục 13) hoặc mã BlueID gửi sang BlueAdmin (`A-nn`, mục 13.4
dưới đây) cho phần giao diện quản trị thuộc BlueAdmin.

## 13.2. Trải nghiệm người dùng

### Trang đăng nhập
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 1a | Đăng nhập hỏi tên trước | Có | Đặc tả 6.1; `Pages/Login`; D24 | Bước tên → tìm nhà cung cấp theo miền → mật khẩu/passkey |
| 1b | "Duy trì đăng nhập" | Có | D84; `Pages/Login` | Ô chọn ở bước mật khẩu (mặc định chọn); cookie hết khi đóng trình duyệt nếu bỏ chọn |
| 1c | Chọn tài khoản, nhiều tài khoản | Có | D33; `Pages/Accounts` | Tối đa 5 phiên, `prompt=select_account` |
| 1d | Passkey không cần tên | Có | D17 | Discoverable credential + UV |
| 1e | Chọn ngôn ngữ | Có | D80 | `ui_locales` → cookie trang → cài đặt riêng → tiếng Anh |
| 1f | Thương hiệu công ty khi đăng nhập | Có | D22; `BrandingLookup` | Chỉ sau khi biết miền đã xác minh |
| 1g | Chấp nhận điều khoản sử dụng | Có | D96 (1.40) | Trang `/terms`, phiên bản, ghi nhận ai chấp nhận lúc nào; `TermsUrl` (D22) vẫn là đường dẫn chung |

### My Account (`/me/v1`, cổng)
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 2a | Xem/sửa hồ sơ | Có | `AccountPage.tsx` | Ngôn ngữ, múi giờ, đại từ (D69); trường danh bạ do quản trị viên sửa (như Entra) |
| 2b | Thông tin bảo mật (thêm/xoá/mặc định) | Có | `SecurityPage.tsx`; D17 | Đổi phương thức cần đăng nhập trong 30 phút |
| 2c | My Sign-ins, "không phải tôi" | Có | `me/v1/sign-ins/{id}/report` (1.40) | Kết thúc phiên khác, ghi nhật ký kiểm toán, dẫn sang đổi mật khẩu |
| 2d | Thiết bị | Có | `me/v1/devices`; D22 | Thiết bị trình duyệt: người dùng và quản trị viên (1.40) xem, quên; BitLocker ngoài phạm vi (MDM) |
| 2e | Tổ chức, rời tổ chức | Có | `me/v1/organizations` (1.40); D21, D85 | Liệt kê tổ chức nhà và tổ chức làm khách, rời tổ chức làm khách |
| 2f | Tải dữ liệu của tôi | Có | `me/v1/export`; D22, D27, D142 (1.64) | JSON, không có bí mật, có nhật ký |
| 2g | Mật khẩu ứng dụng | Có | D19 | Tối đa 20, mỗi mật khẩu một tài nguyên |

### My Apps, My Groups, My Access
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 3a | Trình chạy ứng dụng được gán | Có | `me/v1/launch` (1.40); D26, D79 | Ứng dụng SAML, ứng dụng OIDC của tổ chức có trang chủ (theo gán), ô tuỳ chỉnh | B-31 |
| 3b | Bộ sưu tập ứng dụng | Có | D109 | Tab trong "Ứng dụng của tôi"; mỗi người chỉ thấy ứng dụng mình mở được, không gán bộ cho nhóm | A-10 |
| 3c | Tự xin quyền dùng ứng dụng | Có | D104 (1.40) | Qua gói truy cập chứa ứng dụng (phân công ứng dụng), có phê duyệt | |
| 3d | My Groups (tham gia, rời, xin vào; chủ nhóm quản lý) | Có | D93 (1.40), D139 (1.61) | Vào nhóm công khai, rời, chủ nhóm sửa thành viên; nhóm riêng tư: chủ nhóm thêm, hoặc bật cho người khác xin vào rồi duyệt | |
| 3e | My Access (gói truy cập) | Có | D104 (1.40) | Tài khoản của tôi → "Xin quyền truy cập", "Yêu cầu chờ duyệt" | |

### Mật khẩu
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 4a | Đổi mật khẩu | Có | `Pages/ChangePassword` | Kết thúc các phiên khác | |
| 4b | Tự đặt lại mật khẩu (SSPR) | Có | D17, D60 | Liên kết thư + yếu tố thứ hai nếu đã đăng ký; chính sách theo tổ chức | B-20 |
| 4c | Chiến dịch đăng ký phương thức | Có | D92 (1.40); `Pages/LoginNudge` | Bắt đăng ký khi chính sách đòi MFA; lời nhắc hoãn được 1–14 ngày | |
| 4d | Hết hạn mật khẩu | Có | D17 | |  |
| 4e | Danh sách mật khẩu cấm (chung + riêng) | Có | D17, D87 (1.40) | Danh sách chung 100 000 + tên người + từ cấm riêng của tổ chức (≤ 1000, so sau khi gộp hoa/thường, chữ thay bằng số, dấu) | A-03 |
| 4f | Khoá thông minh | Có | D12, D17 | Khoá mềm theo tài khoản/IP, thiết bị quen không bị khoá, phát hiện rải mật khẩu | |

### Phương thức MFA
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 5a | Ứng dụng TOTP | Có | D17; `Totp.cs` | |
| 5b | Thông báo đẩy, khớp số | Cố ý khác | D118 | Duyệt trên điện thoại = passkey trên điện thoại qua mã QR (hybrid, chống lừa đảo); không làm ứng dụng xác thực riêng |
| 5c | Passkey FIDO2 (nền tảng, khoá rời) | Có | D17, D31 | Danh sách AAGUID cho phép |
| 5d | Windows Hello | Có | D17 | Là passkey nền tảng |
| 5e | SMS | Ngoài phạm vi | Đặc tả 6.1, 12 | |
| 5f | Gọi thoại | Ngoài phạm vi | Đặc tả 12 | |
| 5g | Mã qua thư | Có | D17 | Gửi tới địa chỉ đã xác minh riêng |
| 5h | Mã truy cập tạm (TAP) | Có | D91 (1.40) | 10 phút–24 giờ, một lần hoặc nhiều lần, `amr` `tap`+`mfa`; chỉ thành viên |
| 5i | Đăng nhập bằng chứng chỉ người dùng | Có | D117, hợp đồng 1.42 | CA gốc/trung gian của tổ chức, CRL bắt buộc kiểm khi khai báo, khớp UPN/e-mail, tuỳ chọn tính hai yếu tố; host certauth riêng sau proxy |
| 5j | Khoá OATH phần cứng | Có | D94 (1.40) | Quản trị viên nhập sê-ri + bí mật (30/60 giây, 6/8 số), chứng minh bằng mã đang hiện |
| 5k | Mã khôi phục | Có | D17 | 10 mã, dùng một lần |

### Thiết bị
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 6a | Đăng ký/nhập thiết bị | Ngoài phạm vi | Đặc tả 12 (MDM) | Luồng mã thiết bị (D20) là OAuth, không phải danh tính thiết bị |
| 6b | Truy cập có điều kiện theo thiết bị tuân thủ | Ngoài phạm vi | Đặc tả 12 (MDM) | |
| 6c | Danh sách thiết bị của người dùng (quản trị) | Có | `admin/v1/users/{id}/devices` (1.40) | Xem, quên thiết bị; ngăn "Bảo mật" của người dùng ở cổng |

## 13.3. Quản trị

### Người dùng
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 7a | Tạo/sửa/xoá/khôi phục 30 ngày | Có | D18, D19 | Giữ pháp lý | B-03, B-15 |
| 7b | Nhập hàng loạt CSV | Có | D18 | Bảng lỗi, sửa tại chỗ | |
| 7c | Thao tác hàng loạt | Có | `users/bulk`; D18 | Tối đa 500 | |
| 7d | Tìm kiếm, lọc | Có | docs/05 8.2; `Filter.cs` | | B-11 |
| 7e | Đặt lại mật khẩu | Có | D56 | Sinh mật khẩu, hiện một lần | B-03 |
| 7f | Thu hồi phiên | Có | `/admin/v1/users/{id}/revoke-sessions` | | |
| 7g | Chặn đăng nhập | Có | D11 | Sản phẩm biết trong 5 giây (SET) | |
| 7h | Người quản lý | Có | `users/{id}/manager` | | |
| 7i | Đơn vị tổ chức / đơn vị quản trị | Có | D18 | Phạm vi vai trò theo đơn vị (quản lý người dùng) | |
| 7j | Giấy phép, cấp phép theo nhóm | Có | D18, D68 | Giới hạn chỗ | B-12, B-23 |
| 7k | Thuộc tính bảo mật tuỳ chỉnh | Có | D110 | Chỉ 2 vai trò thuộc tính (quản trị toàn cục cũng không); không bộ thuộc tính, không ABAC | A-11 |
| 7l | Thuộc tính mở rộng / lược đồ tuỳ chỉnh | Có | D107, D137 (1.59) | Tối đa 50 thuộc tính có kiểu cho người (chuỗi, số, đúng/sai, ngày); ID token qua claim tuỳ chọn (9i), bộ lọc và luật nhóm động; SCIM đi vào (D145, 1.66) | B-24 |

### Nhóm
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 8a | Nhóm bảo mật / nhóm Microsoft 365 | Một phần | Đặc tả 6.3 | Bảo mật, phân phối, bảo mật có thư; tài nguyên dùng chung là việc của sản phẩm | |
| 8b | Thành viên động | Có | D18 | | B-14 |
| 8c | Nhóm lồng nhau | Có | D18 | 5 tầng, chống vòng | |
| 8d | Chủ nhóm | Có | `groups/{id}/owners` | | |
| 8e | Chính sách hết hạn | Có | D67 | | B-22 |
| 8f | Chính sách đặt tên | Có | D67 | | B-22 |
| 8g | Khôi phục nhóm đã xoá | Có | D59 | | B-19 |
| 8h | Nhóm gán được vai trò | Có (1.86) | D169 | `isAssignableToRole` như Entra: đặt lúc tạo, thành viên chọn tay, chỉ quản trị viên toàn cục sửa; vai trò ứng dụng gán cho nhóm được | B-10, B-57 |
| 8i | Đối tác quản trị tổ chức khách (GDAP) | Có (1.87) | D170 | Khách chấp nhận từng vai trò, 1–730 ngày, không tự gia hạn, gỡ được ngay; chặt hơn Microsoft: không uỷ thác quản trị viên toàn cục | B-58 |

### Đăng ký ứng dụng
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 9a | Tạo ứng dụng | Có | D22 | Bí mật hoặc công khai, PAR, ES256, nhiều tổ chức |
| 9b | Địa chỉ chuyển hướng | Có | `PUT admin/v1/applications/{id}/redirect-uris` (1.40) | Sửa địa chỉ chuyển hướng và địa chỉ sau đăng xuất; vẫn khớp chính xác |
| 9c | Bí mật ứng dụng | Có | D22, D86 (1.40) | Xoay vòng giữ bí mật cũ tối đa 30 ngày (hai bí mật chồng thời gian), dừng sớm được |
| 9d | Chứng chỉ | Có | D81 | Tối đa 3 |
| 9e | Quyền API uỷ quyền/ứng dụng | Có | D22, D76 | |
| 9f | Công bố API (phạm vi, vai trò ứng dụng) | Có | D62, D112 (1.42) | Tổ chức định nghĩa vai trò, gán cho người/nhóm, vào `roles` của thẻ tab; phạm vi giữ một cái cố định `access_as_user` (cố ý, D112) |
| 9g | Manifest | Có | D111 | JSON của cả đăng ký; sửa redirect, trang chủ, claim tuỳ chọn, API tab; phần còn lại chỉ đọc |
| 9h | Chủ ứng dụng | Có | D105 | Chủ giữ cho ứng dụng chạy (bí mật, địa chỉ, chứng chỉ); không xoá/đổi quyền như Entra (chọn an toàn hơn) |
| 9i | Claim tuỳ chọn (optional claims) | Có | D108 | Phòng ban, chức danh, mã NV, văn phòng và thuộc tính mở rộng vào ID token của ứng dụng của tổ chức (phạm vi profile) |
| 9j | Thương hiệu, xác minh nhà phát hành | Cố ý khác | D82 | Không có logo ứng dụng; hiện tên nhà phát hành đã xác minh |

### Ứng dụng doanh nghiệp
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 10a | Danh mục ứng dụng | Có | D75 | Người vận hành duyệt | B-30 |
| 10b | SSO SAML | Có | D26, D51 | Đăng xuất đơn, mã hoá | |
| 10c | SSO OIDC | Có | Giai đoạn 2; D26 | | |
| 10d | Bắt buộc gán người dùng | Có | D26 | | |
| 10e | Cấp phát ra ngoài (SCIM) | Có | D26, D146 (1.67), D147 (1.68) | Người và nhóm được gán; vô hiệu hoá, không xoá; ánh xạ trường gửi thêm, kể cả thuộc tính mở rộng | |
| 10f | Application Proxy | Ngoài phạm vi | D83 | Proxy ngược vào mạng nội bộ không phải việc của BlueID | |
| 10g | Tự phục vụ (người dùng xin quyền) | Có | D104 (1.40) | Xin gói gồm nhóm và ứng dụng; quản lý hoặc người được chọn duyệt | |
| 10h | Nhật ký đăng nhập theo ứng dụng | Có | `ListSignInLogs(ClientId)` | | |

### Đồng ý
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 11a | Thiết lập đồng ý của người dùng | Có | D97 (1.40) | Mọi ứng dụng / chỉ quyền rủi ro thấp của nhà phát hành đã xác minh / không | |
| 11b | Đồng ý của quản trị | Có | D22 | | |
| 11c | Quy trình xin đồng ý của quản trị | Có | D73 | | B-28 |
| 11d | Phân loại quyền | Có | D97 (1.40) | Danh sách quyền rủi ro thấp của tổ chức | |
| 11e | Thu hồi đồng ý | Có | D22 | Thu hồi thẻ | |
| 11f | Chặn ứng dụng | Có | D74 | | B-29 |

### Truy cập có điều kiện
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 12a | Điều kiện người/nhóm/vai trò/khách, ứng dụng | Có | D23 | |
| 12b | Vị trí | Một phần | D23 | Chỉ CIDR; không theo quốc gia (không GeoIP, D32) |
| 12c | Nền tảng thiết bị | Có | D95 (1.40) | Gồm/trừ Android, iOS, Windows, macOS, Linux, khác; đọc từ User-Agent như Entra |
| 12d | Loại ứng dụng khách | Có | D23 | Trình duyệt, di động/máy tính, giao thức cũ |
| 12e | Điều kiện rủi ro | Một phần | D23 | Theo số lần sai; rủi ro học máy ngoài phạm vi |
| 12f | Cấp quyền: MFA | Có | D23 | |
| 12g | Cấp quyền: thiết bị tuân thủ | Ngoài phạm vi | Đặc tả 12 (MDM) | (1.56, D134) Sản phẩm biết trình duyệt có chạy trên máy của tổ chức qua chứng chỉ (`managed_device`); không có điều kiện truy cập theo máy |
| 12h | Cấp quyền: điều khoản sử dụng | Có | D96 (1.40) | `grant.requireTermsOfUse`; trang của BlueID không đòi (nơi đọc điều khoản) |
| 12i | Phiên: tần suất đăng nhập | Có | D23 | |
| 12j | Phiên: trình duyệt bền | Có | D84 | `neverPersistentBrowser` thắng lựa chọn của người dùng |
| 12k | Chế độ chỉ báo cáo | Có | D23 | |
| 12l | Công cụ What-if | Có | `AccessFeatures` | |
| 12m | Vị trí đặt tên | Có | D23 | |
| 12n | Mức xác thực (authentication strengths) | Có | D23, D98 (1.40) | Mức cố định + mức tự định nghĩa từ 5 tổ hợp phương thức |

### Nhật ký
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 13a | Đăng nhập tương tác | Có | `auth.sign_in_logs` | Có kết quả chính sách và rủi ro | B-13 |
| 13b | Đăng nhập không tương tác / của ứng dụng | Có | D90 (1.40) | Làm mới thẻ và client credentials ghi `kind`; thành công gộp mỗi giờ | B-13 |
| 13c | Lọc | Có | `InsightFeatures` | | |
| 13d | Xuất nhật ký | Có | D88 (1.40) | CSV nhật ký đăng nhập và kiểm toán theo bộ lọc; xuất cả tổ chức (D40) | A-04 |
| 13e | Thời hạn lưu | Có | D88 (1.40) | Nhật ký đăng nhập 30–3650 ngày hoặc mãi mãi (mặc định); nhật ký kiểm toán luôn giữ (chuỗi băm) | A-04 |
| 13f | Nhật ký kiểm toán | Có | Chuỗi băm (D82) | Có giá trị trước khi đổi | B-13 |
| 13g | Đẩy sang SIEM | Có | D101 (1.40) | Luồng HTTPS (JSON theo dòng, Splunk HEC) cho nhật ký kiểm toán và đăng nhập | |
| 13h | Báo cáo sử dụng | Có | D22, D136 (1.58) | Độ phủ MFA, người không hoạt động, đăng nhập sai, bí mật sắp hết hạn; mức dùng từng ứng dụng, phương thức đã đăng ký và có dùng | |

### Bảo vệ danh tính
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 14a | Lần đăng nhập rủi ro | Một phần | D17, D23 | Quy tắc cơ bản (IP đáng ngờ, số lần sai) |
| 14b | Người dùng rủi ro, xử lý | Có | D99 (1.40) | Phát hiện cơ bản (đúng mật khẩu sau chuỗi sai), xác nhận bị lộ, bỏ qua, tự xử lý bằng đổi mật khẩu |
| 14c | Di chuyển bất khả thi, IP ẩn danh, vị trí lạ | Ngoài phạm vi | Đặc tả 12; D32 | Có thư "mạng mới" (D32) |
| 14d | Lộ thông tin đăng nhập | Một phần | D17 | Danh sách chặn khi đặt mật khẩu; không có nguồn rò rỉ liên tục (không gọi ra ngoài) |
| 14e | Chính sách theo rủi ro | Có | D23, D99, D119 | Điều kiện rủi ro đăng nhập + rủi ro người dùng; chính sách đòi MFA rồi đổi mật khẩu, đổi xong hết rủi ro (1.42) |

### Định danh bên ngoài (B2B)
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 15a | Mời khách | Có | D21, D61 | Cả từ sản phẩm |
| 15b | Nhận lời mời | Có | D21 | Tài khoản BlueID hoặc mã qua thư |
| 15c | Thiết lập liên tổ chức vào/ra | Có | D21 | |
| 15d | B2B direct connect | Có | D63 | |
| 15e | Vòng đời khách, rà soát quyền | Có | D21, D103, D106 | Hết hạn 1–730 ngày; đợt rà soát riêng cho tài khoản khách (`GUESTS`): từ chối → tắt tài khoản |
| 15f | Tự đăng ký | Có | D113 (1.42) | Người có thư ở tên miền tổ chức bật tự tạo tài khoản thành viên sau khi chứng minh hộp thư; khách vẫn chỉ vào bằng lời mời (cố ý) |

### Thương hiệu, miền
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú |
|---|---|---|---|---|
| 16a | Logo, nền, màu, chữ | Có | D22 | Kèm liên kết điều khoản, quyền riêng tư |
| 16b | Thương hiệu theo ngôn ngữ | Có | D89 (1.40) | Tên và lời nhắn theo ngôn ngữ trang (en, vi); thiếu thì dùng chữ mặc định; BlueAdmin A-05 |
| 16c | CSS tuỳ chỉnh | Cố ý khác | D22, D83 | CSP và kiểm tương phản; chỉ màu nhấn |
| 17a | Thêm miền, xác minh TXT | Có | D18 | |
| 17b | Liên kết theo miền | Có | D24 | |
| 17c | Miền chính | Có | docs/05 8.7 | Tên máy đăng nhập riêng theo tổ chức: ngoài phạm vi |

### Khác
| # | Tính năng Entra | Trạng thái | Căn cứ | Ghi chú | Admin |
|---|---|---|---|---|---|
| 18a | Vai trò dựng sẵn | Có | D18, D66 | 9 vai trò + vai trò quản trị sản phẩm | B-10 |
| 18b | Vai trò tuỳ chỉnh | Có | D100 (1.40) | Từ quyền BlueID (trừ gán vai trò, nền tảng); chỉ cho BlueID, không vào `bid_admin_roles` | |
| 18c | Vai trò theo đơn vị quản trị | Có | D18 | Quản lý người dùng | |
| 18d | PIM (vai trò đúng lúc) | Có | D102 (1.40), D141 (1.63) | Đủ điều kiện → tự kích hoạt có thời hạn, MFA, lý do, tự hết; có thể bắt buộc quản trị viên khác duyệt trước | |
| 18e | Rà soát quyền truy cập | Có | D103 (1.40), D138 (1.60) | Đợt rà soát thành viên nhóm và vai trò quản trị cố định; người rà soát: chủ nhóm, quản lý, người chọn, tự rà soát; tự gỡ khi kết thúc; lặp lại mỗi 1, 3, 6, 12 tháng | |
| 18f | Quản lý quyền theo gói | Có | D104 (1.40), D140 (1.62) | Gói nhóm + ứng dụng, ai được xin, phê duyệt một hoặc hai bước, thời hạn, chỉ thu lại phần gói đã thêm; chưa có catalog, người ngoài tổ chức | |
| 18g | Quy trình vòng đời | Có | 2026-12-21 (D115, hợp đồng 1.42) | Vào làm / nghỉ việc theo ngày trên hồ sơ, độ lệch ±60 ngày, phạm vi đơn vị; bước cố định qua writer (bật/tắt, nhóm, giấy phép, thư chào mừng, báo quản lý, xoá mềm), chạy tay, lịch sử lượt chạy; không trao thông tin đăng nhập, bỏ qua quản trị viên. Chưa có bước gọi ra ngoài | |
| 18h | API kiểu Graph | Có | docs/05 8; D56 | `/directory/v1` (delta), `/admin/v1` (OpenAPI) | B-03 |
| 18i | SCIM vào | Có | D25, D52 | | |
| 18j | Cấp phát từ hệ thống nhân sự | Có | 2026-12-21 (D116, hợp đồng 1.42) | Theo kiểu "API-driven inbound provisioning": SCIM Bulk (≤ 100 thao tác, `bulkId`), khớp theo `externalId`, mở rộng HR (ngày vào làm/nghỉ việc, quản lý theo mã nhân viên) nuôi quy trình vòng đời (18g). Không có kết nối dựng sẵn với Workday/SuccessFactors | |
| 18k | Đồng bộ AD/LDAP tại chỗ | Có | D25, D50 | BlueID Connect | |
| 18l | Xác thực chuyển tiếp | Có | D25 | | |
| 18m | Liên kết SAML/OIDC với IdP ngoài | Có | D24, D51 | | |
| 18n | Chính sách thời hạn thẻ | Có | `TokenLifetimes` | | |
| 18o | Thiết lập cấp tổ chức | Có | `SettingsPage.tsx` | | B-03, B-25 |
| 18p | Quản lý nhiều tổ chức | Có | D37–D41 | | B-07 |

## 13.4. Số liệu và kế hoạch

Lập bảng: Có 75, Một phần 25, Chưa 28, Cố ý khác 3, Ngoài phạm vi 7. Hiện tại (138 dòng): **Có 122**, **Một phần 5**, **Chưa 0**, **Cố ý khác 4**, **Ngoài phạm vi 7**.

Các dòng Chưa/Một phần thuộc BlueID được làm theo thứ tự dưới đây; mỗi dòng xong sửa bảng trên (trạng thái + căn cứ) và
ghi vào docs/08 hoặc docs/00 khi có quyết định. Thay đổi hợp đồng đi qua docs/05 (MINOR).

| Đợt | Dòng | Nội dung |
|---|---|---|
| 1 | ~~1b, 12j~~ | ✅ 2026-12-15 (D84, hợp đồng 1.40) |
| 1 | ~~2c~~ | ✅ 2026-12-15 (hợp đồng 1.40) |
| 1 | ~~2d, 6c~~ | ✅ 2026-12-15 (hợp đồng 1.40) |
| 1 | ~~2e~~ | ✅ 2026-12-15 (hợp đồng 1.40, D85) |
| 1 | ~~3a~~ | ✅ 2026-12-15 (hợp đồng 1.40) |
| 1 | ~~4e~~ | ✅ 2026-12-15 (hợp đồng 1.40, D87) |
| 1 | ~~9b, 9c~~ | ✅ 2026-12-15 (hợp đồng 1.40, D86) |
| 1 | ~~13d, 13e~~ | ✅ 2026-12-15 (hợp đồng 1.40, D88) |
| 1 | ~~16b~~ | ✅ 2026-12-15 (hợp đồng 1.40, D89) |
| 2 | ~~1g, 12h~~ | ✅ 2026-12-16 (hợp đồng 1.40, D96) |
| 2 | ~~4c~~ | ✅ 2026-12-15 (hợp đồng 1.40, D92) |
| 2 | ~~5h~~ | ✅ 2026-12-15 (hợp đồng 1.40, D91) |
| 2 | ~~5j~~ | ✅ 2026-12-16 (hợp đồng 1.40, D94) |
| 2 | ~~12c~~ | ✅ 2026-12-16 (hợp đồng 1.40, D95) |
| 2 | ~~13b~~ | ✅ 2026-12-15 (hợp đồng 1.40, D90) |
| 2 | ~~3d~~ | ✅ 2026-12-16 (hợp đồng 1.40, D93) |
| 3 | ~~11a, 11d~~ ✅ 2026-12-19 (D97); ~~12n~~ ✅ 2026-12-19 (D98); ~~14b~~ ✅ 2026-12-19 (D99); ~~18b~~ ✅ 2026-12-20 (D100); ~~13g~~ ✅ 2026-12-20 (D101) | Mức đồng ý, phân loại quyền, mức xác thực tuỳ chỉnh, người dùng rủi ro, vai trò tuỳ chỉnh, đẩy SIEM |
| 4 | ~~3b~~ ✅ 2026-12-21 (D109, hợp đồng 1.41), ~~3c~~ ✅, ~~3e~~ ✅, 5b, 5i, ~~7k~~ ✅ 2026-12-21 (D110, hợp đồng 1.41), ~~7l~~ ✅ 2026-12-20 (D107, hợp đồng 1.41), ~~9f~~ ✅ 2026-12-21 (D112, hợp đồng 1.42), ~~9g~~ ✅ 2026-12-21 (D111, hợp đồng 1.41), ~~9h~~ ✅ 2026-12-20 (D105, hợp đồng 1.41), ~~9i~~ ✅ 2026-12-21 (D108, hợp đồng 1.41), ~~10g~~ ✅, ~~15e~~ ✅ 2026-12-20 (D106, hợp đồng 1.41), ~~15f~~ ✅ 2026-12-21 (D113, hợp đồng 1.42), ~~18d~~ ✅ 2026-12-20 (D102), ~~18e~~ ✅ 2026-12-20 (D103), ~~18f~~ ✅ 2026-12-20 (D104, cùng 3c, 3e, 10g), ~~18g~~ ✅ 2026-12-21 (D115, hợp đồng 1.42), ~~18j~~ ✅ 2026-12-21 (D116, hợp đồng 1.42) | Hệ con lớn: mỗi cái một quyết định riêng trong docs/00 trước khi làm |

**Trạng thái (2026-12-20):**

- Đã xong trên `main` (hợp đồng 1.40, chưa gắn tag): đợt 1 hết; đợt 2 các dòng 13b (D90), 5h (D91), 4c (D92), 3d (D93), 5j (D94), 12c (D95), 1g + 12h (D96) — đợt 2 xong.
- Đợt 3: 11a + 11d (D97) xong 2026-12-19.
- Đợt 3: 12n (D98) xong 2026-12-19.
- Đợt 3: 14b (D99) xong 2026-12-19.
- Đợt 3: 18b (D100) xong 2026-12-20.
- Đợt 3: 13g (D101) xong 2026-12-20 — **đợt 3 xong**.
- Đợt 4: 18d (D102), 18e (D103), 18f + 3c + 3e + 10g (D104) xong 2026-12-20.
- Tag `v1.40.0` đã gắn ở fb47cf1 (gói phát hành xanh); bản thật id.bluestar.com.vn đã nâng lên 1.40 ngày 2026-12-20 (kiểm sau nâng PASS).
- Lỗi khởi động khi cài mới trên CSDL trống: sửa (BUG-145).
- Đợt 4: 9h (D105), 15e (D106), 7l (D107), 9i (D108), 3b (D109), 7k (D110), 9g (D111) — hợp đồng 1.41, chưa gắn tag — xong 2026-12-21.
- Tag `v1.41.0` đã gắn ở 05950fd; bản thật đã nâng lên 1.41 ngày 2026-12-21.
- Đợt 4: 9f (D112), 15f (D113), 18g (D115), 18j (D116), 5i (D117) — hợp đồng 1.42 — xong 2026-12-21; 5b quyết định không làm (D118).
  Không còn dòng "Chưa".
- 14e (D119, hợp đồng 1.42) xong 2026-12-22. Sáu dòng Một phần còn lại (8a, 12b, 12e, 13h, 14a, 14d) là giới hạn đã quyết (D22, D23, D17: không GeoIP,
  không học máy, không nguồn ngoài) hoặc thuộc sản phẩm khác.
- 13h (D136, hợp đồng 1.58) xong 2026-12-24: xem lại thì không quyết định nào chặn. Còn năm dòng Một phần (8a, 12b, 12e, 14a, 14d).
- Tag `v1.42.0` đã gắn ở 91f84bf (gói phát hành xanh); bản thật đã nâng lên 1.42 ngày 2026-12-22 (kiểm sau nâng PASS).

Giao diện quản trị thuộc BlueAdmin (BlueID làm API, BlueAdmin làm màn hình). Mã gửi BlueAdmin:

| Mã | Nội dung | Dòng |
|---|---|---|
| A-01 | Màn hình thiết bị đã biết của một người (xem, quên): `GET/DELETE /admin/v1/users/{id}/devices` (1.40) | 6c |
| A-02 | Sửa địa chỉ chuyển hướng và bí mật thứ hai của ứng dụng: `PUT …/redirect-uris`, `keepPreviousDays`, `DELETE …/secret/previous` (1.40) | 9b, 9c |
| A-03 | Danh sách mật khẩu cấm riêng của tổ chức: `bannedWords` của `policies/password` (1.40) | 4e |
| A-04 | Xuất nhật ký đăng nhập/kiểm toán, thời hạn lưu: `…/export.csv`, `sign-in-logs/retention` (1.40) | 13d, 13e |
| A-05 | Chữ thương hiệu theo ngôn ngữ: `localized` của `branding` (1.40) | 16b |
| A-06 | Ô "không giữ đăng nhập sau khi đóng trình duyệt" (`session.neverPersistentBrowser`) trong màn hình chính sách truy cập | 12j |
| A-07 | Chủ ứng dụng: `GET\|POST /admin/v1/applications/{id}/owners`, `DELETE …/owners/{userId}` (1.41) | 9h |
| A-08 | Thuộc tính mở rộng: `/admin/v1/extension-attributes` và trường `extensions` của người dùng (1.41) | 7l |
| A-09 | Claim tuỳ chọn của ứng dụng: `PUT /admin/v1/applications/{id}/optional-claims`, trường `optionalClaims` (1.41) | 9i |
| A-10 | Bộ sưu tập ứng dụng: `/admin/v1/app-collections` (1.41) | 3b |
| A-11 | Thuộc tính bảo mật: `/admin/v1/security-attributes`, `/admin/v1/users/{id}/security-attributes`, vai trò `ATTRIBUTE_ASSIGNMENT_*` (1.41) | 7k |
| A-12 | Manifest ứng dụng: `GET\|PUT /admin/v1/applications/{id}/manifest` (1.41) | 9g |
| A-13 | Vai trò API của ứng dụng: `PUT /admin/v1/applications/{id}/api/roles`, `/admin/v1/applications/{id}/api/role-assignments` (1.42) | 9f |
| A-15 | Ô "đòi đổi mật khẩu" (`grant.requirePasswordChange`, cần `userRisk` và MFA) và kết quả what-if `passwordChangeRequired` trong màn hình chính sách truy cập (1.42) | 14e |
| A-14 | Chính sách tự đăng ký: `GET\|PUT /admin/v1/policies/self-service-signup` (1.42) | 15f |

Mã A-nn được thêm khi các đợt sau mở API mới; mỗi mã ghi ở docs/05 mục 13 khi API có trong hợp đồng.
