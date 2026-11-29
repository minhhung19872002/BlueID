# 02 — Hướng dẫn quản trị (quản trị viên tổ chức và nền tảng)

Cổng quản trị: `https://<BlueID>/portal/` (mục quản trị hiện theo vai trò). Mọi thao tác ghi nhật ký kiểm toán.

## Việc đầu tiên

1. **Tên miền** (Tổ chức → Tên miền): thêm, tạo bản ghi DNS TXT `blueid-verify=…`, bấm **Xác minh**. Chỉ tên miền đã xác minh mới
   dùng làm tên đăng nhập.
2. **Tài khoản khẩn cấp** (Truy cập có điều kiện): chọn 1–5 quản trị viên toàn cục đứng ngoài mọi chính sách — bắt buộc trước khi
   bật chính sách có thể chặn. Đăng nhập của họ bị cảnh báo.
3. **Chính sách mật khẩu và MFA** (Cài đặt): độ dài, bắt MFA, cho "nhớ thiết bị", cho mật khẩu ứng dụng.

## Người dùng và nhóm

- Người dùng: tạo, sửa, đổi tên đăng nhập (giữ địa chỉ cũ làm bí danh), khoá (ngắt mọi phiên và báo các sản phẩm trong vài giây),
  xoá (khôi phục được 30 ngày, sau đó xoá vĩnh viễn — không còn dòng nào trỏ tới người đó, trừ nhật ký kiểm toán), nhập/xuất CSV,
  đặt lại MFA, giữ pháp lý.
- Nhóm: bảo mật / thư / bảo mật có thư; thành viên trực tiếp hoặc lồng (≤ 5 tầng, không vòng); nhóm động theo luật.
- Giấy phép, vai trò ứng dụng, vai trò quản trị theo đơn vị tổ chức.

## Đăng nhập liên kết (IdP của tổ chức)

Đăng nhập liên kết → thêm nhà cung cấp SAML 2.0 (dán metadata) hoặc OpenID Connect (issuer, client ID, secret) → khai địa chỉ của
BlueID ở IdP (trang hiện sẵn: redirect URI, entity ID, ACS) → chọn tên miền **Đăng nhập bằng** IdP đó. Tuỳ chọn: tạo tài khoản lần
đầu (JIT), tin MFA của IdP. Tên miền đã chuyển không nhận mật khẩu BlueID nữa.

## Cấp phát (đưa người dùng vào từ hệ thống của bạn)

- **SCIM** (Entra ID, Okta, Google…): Cấp phát → thêm client kiểu token → sao chép token (hiện một lần) và địa chỉ SCIM vào IdP.
- **BlueID Connect** (AD/LDAP): trên máy trong mạng công ty chạy `blueid-connect keygen agent.pem`, dán khoá công khai vào
  Cấp phát → thêm tác tử; cấu hình theo `README.md` (mục BlueID Connect); `blueid-connect run`. Bật **xác thực chuyển tiếp** để
  người dùng đăng nhập bằng mật khẩu AD (tác tử chỉ gọi ra ngoài, không mở cổng vào mạng công ty).
- Mỗi nguồn chỉ thấy và sửa người do nó đưa vào; người rời danh bạ bị tắt (không xoá).

## Ứng dụng

- **Ứng dụng** (OIDC): đăng ký ứng dụng của tổ chức, bí mật có hạn, đồng ý thay mọi người, rút đồng ý.
- **Ứng dụng doanh nghiệp**: thêm ứng dụng SAML (entity ID, ACS của ứng dụng; gửi cho ứng dụng metadata BlueID), gán người/nhóm
  được dùng, tuỳ chọn đẩy SCIM (BlueID tạo, cập nhật, tắt tài khoản người được gán trong ứng dụng). Ứng dụng OIDC có thể bật
  "chỉ người được gán". Chứng chỉ ký SAML: 3 năm; khi xoay, báo các ứng dụng nạp metadata mới trong 30 ngày.

## Truy cập có điều kiện

Chính sách = ai (người, nhóm, vai trò, khách) + ứng dụng + vị trí mạng + loại máy khách + rủi ro → chặn / bắt MFA / bắt chống lừa đảo,
tần suất đăng nhập lại. Bắt đầu bằng **chỉ báo cáo**, xem nhật ký đăng nhập ("sẽ chặn"), dùng **Thử (what-if)**, rồi mới bật.
BlueID từ chối lưu chính sách sẽ khoá chính bạn.

## Khách và liên tenant

Khách: mời bằng thư, hạn dùng, xem lại định kỳ. Cài đặt liên tenant: cho/không cho khách vào, tin MFA của tổ chức nhà, cho người
của mình đi làm khách.

## Nhật ký và báo cáo

Nhật ký đăng nhập (kết quả, lý do, chính sách), nhật ký kiểm toán (chuỗi băm, không sửa được), báo cáo (người không MFA, không hoạt
động, giấy phép).

## Quản trị nền tảng

Tenant (tạo, tạm ngừng / mở lại ở trang Tenants: tạm ngừng đăng xuất mọi người của tenant ngay, từ chối đăng nhập, làm mới thẻ, thẻ
của các ứng dụng và đồng bộ SCIM của tenant cho tới khi mở lại; các sản phẩm nhận `tenant.suspended`), sản phẩm đã đăng ký và sức khoẻ giao sự kiện, khoá ký (xoay khi khoá kế tiếp đã công bố ≥ 48 giờ). Vận hành
máy chủ: `docs/04`; sao lưu, khoá chủ: `docs/03`.
