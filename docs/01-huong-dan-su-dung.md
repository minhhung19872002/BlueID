# 01 — Hướng dẫn sử dụng (người dùng)

BlueID là tài khoản chung cho BlueMail, BlueChat, BlueDrive và các ứng dụng tổ chức của bạn cho phép.

## Đăng nhập

1. Mở ứng dụng → **Đăng nhập** → gõ tên đăng nhập (dạng `ten@congty.vn`) → **Tiếp**.
2. Tuỳ tổ chức:
   - **Mật khẩu BlueID**: gõ mật khẩu.
   - **Mã truy cập tạm** (quản trị viên đưa cho bạn khi mới vào hay khi mất điện thoại/khoá): gõ mã vào ô mật khẩu, rồi vào
     **Bảo mật** đăng ký passkey hoặc ứng dụng xác thực ngay.
   - **Tổ chức dùng hệ thống đăng nhập riêng** (Microsoft, Google, Keycloak…): BlueID chuyển bạn tới đó; đăng nhập như thường ngày.
   - **Mật khẩu Windows/AD của công ty** (xác thực chuyển tiếp): gõ đúng mật khẩu bạn dùng ở công ty.
3. Nếu tổ chức yêu cầu bước hai: mã 6 số từ ứng dụng xác thực, khoá bảo mật/passkey, hoặc mã gửi qua thư.
4. **Passkey** (vân tay, khuôn mặt, PIN máy): bấm **Đăng nhập bằng passkey** ở trang đầu, không cần gõ gì.
5. **Duy trì đăng nhập** (ở trang mật khẩu, mặc định chọn): trên máy dùng chung hoặc máy công cộng hãy bỏ chọn — đóng trình duyệt là
   đăng xuất. Tổ chức có thể đặt chính sách luôn đăng xuất khi đóng trình duyệt.

Gặp "Tổ chức của bạn không cho phép lần đăng nhập này" là do chính sách truy cập (vị trí, thiết bị, mức đảm bảo) — hỏi quản trị viên.

## Đổi mật khẩu

Cổng tài khoản → **Bảo mật** → thẻ **Mật khẩu** → **Đổi mật khẩu**: gõ mật khẩu hiện tại, rồi mật khẩu mới hai lần. Mọi nơi khác đang đăng nhập
(kể cả ứng dụng trên máy khác) bị đăng xuất; trình duyệt đang dùng vẫn đăng nhập. Người dùng hệ thống đăng nhập riêng của tổ chức hoặc mật khẩu AD
được báo đổi ở hệ thống đó.

## Quên mật khẩu

Trang đăng nhập → **Quên mật khẩu** → gõ tên đăng nhập → mở thư → gõ mã → đặt mật khẩu mới. Với tổ chức dùng hệ thống đăng nhập
riêng hoặc mật khẩu AD, hãy đổi mật khẩu ở hệ thống đó.

## Tự tạo tài khoản

Nếu tổ chức cho phép, trang đăng nhập có dòng **Chưa có tài khoản?** → gõ địa chỉ thư công việc → mở thư (liên kết dùng trong 1 giờ) → chọn
tên và mật khẩu → đăng nhập bằng tài khoản mới. Không nhận được thư nghĩa là tổ chức không nhận đăng ký cho địa chỉ đó, hoặc địa chỉ đã có tài
khoản (dùng **Quên mật khẩu**).

## Trang "Tài khoản của tôi" (`/portal/`)

| Mục | Việc làm được |
|---|---|
| Hồ sơ | Xem thông tin; đổi ảnh; ngôn ngữ, múi giờ, dạng giờ 12/24 |
| Tổ chức của tôi | Đơn vị, quản lý |
| Ứng dụng của tôi | Mở các ứng dụng doanh nghiệp tổ chức đã gán cho bạn (đăng nhập một lần) |
| Đăng nhập và bảo mật | Đổi mật khẩu; thêm/xoá ứng dụng xác thực, passkey, mã khôi phục; mật khẩu ứng dụng cho chương trình thư cũ |
| Phiên | Thiết bị đang đăng nhập; đăng xuất từng phiên hoặc tất cả |
| Hoạt động | Lần đăng nhập gần đây (thành công, thất bại, bị chặn) — thấy lạ bấm **Không phải tôi**: mọi phiên khác bị đăng xuất, quản trị viên thấy báo cáo trong nhật ký, rồi bạn đổi mật khẩu |
| Ứng dụng có quyền | Ứng dụng bạn đã cho phép truy cập; rút quyền |
| Điều khoản đã chấp nhận | (`GET /me/v1/terms`) điều khoản sử dụng của tổ chức bạn đã chấp nhận, phiên bản và lúc chấp nhận. Khi một ứng dụng đòi điều khoản, BlueID hiện chúng trước khi mở ứng dụng: Chấp nhận để tiếp tục, Từ chối thì ứng dụng không mở |
| Nhóm của tôi | Nhóm bạn đang ở (rời được); tìm và vào nhóm công khai; nhóm riêng tư có nhận yêu cầu thì bấm **Xin vào nhóm** và chờ chủ nhóm (thư báo kết quả); nhóm bạn làm chủ: gia hạn, xem/thêm (theo tên đăng nhập)/bỏ thành viên, bật **Cho người khác xin vào nhóm** và duyệt yêu cầu. Nhóm cho vai trò quản trị hay vai trò ứng dụng, nhóm động và nhóm đồng bộ chỉ quản trị viên sửa |
| Ứng dụng tôi làm chủ | (từ 1.41) chỉ hiện khi quản trị viên giao bạn làm chủ một ứng dụng của tổ chức: xoay bí mật (bí mật cũ còn dùng 7 ngày), sửa địa chỉ chuyển hướng, trang chủ, chứng chỉ |
| Tải dữ liệu của tôi | Tệp JSON mọi dữ liệu BlueID giữ về bạn (không có bí mật) |

## Khách của tổ chức khác

Được mời làm khách: mở thư mời → **Chấp nhận** → đăng nhập bằng tài khoản ở tổ chức của bạn (hoặc mã qua thư). Đổi giữa các
tổ chức: menu tài khoản → **Đổi tổ chức**. Thẻ **Tổ chức** ở trang tài khoản liệt kê tổ chức của bạn và các tổ chức bạn làm khách;
**Rời** xoá tài khoản khách ở tổ chức đó (phiên ở đó kết thúc; tổ chức đó khôi phục được trong 30 ngày). Không rời được tổ chức của chính mình.

## Thiết bị không có bàn phím (TV, máy in…)

Thiết bị hiện một mã ngắn và địa chỉ `…/device`: mở địa chỉ trên điện thoại, đăng nhập, gõ mã, kiểm tên ứng dụng rồi **Cho phép**.
Chỉ nhập mã mà chính bạn đang thấy trên thiết bị của mình.
