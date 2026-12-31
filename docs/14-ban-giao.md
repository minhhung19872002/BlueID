# Trạng thái và bàn giao

Cập nhật: 2026-12-31. Trang này nói đang ở đâu và còn gì; chi tiết từng thay đổi nằm ở docs/05 mục 14 (hợp đồng), docs/00 (quyết định)
và docs/08 (lỗi).

## Đang ở đâu

| Nơi | Commit | Hợp đồng |
|---|---|---|
| `main` (mã nguồn) | `2b0273b`, sau đó chỉ có trang này | 1.90 |
| Bản thật | `7eb4b87` (nâng 2026-12-27, kiểm sau khi nâng đạt) | 1.89 |
| Dev | `2b0273b` | 1.90 |
| Gói đã đăng (`BlueID.AspNetCore`, `@blueid/client`) | thẻ `v1.80.0` | 1.80 |

Không có nhánh nào còn việc dở: mọi nhánh đã nằm trong `main`, không có pull request đang mở.

## Đã xong gần đây

- 1.87 đối tác quản trị khách hàng (D170), 1.88 người quản lý và cấp dưới trong `/admin/v1`, 1.89 công tắc khách cho mọi nhóm cộng tác (D171).
- BUG-218: đăng nhập lặp vô hạn khi dùng PAR; đã có ở bản thật.
- BUG-219: `groups/delta` báo `hardDeleted` cho nhóm đã xoá hẳn; có ở `main` và dev, **chưa** có ở bản thật. Không gấp.
- 1.90 (BlueAdmin B-53, B-54, B-55, B-62; D172): lọc nhóm không chủ và người chưa có giấy phép, thêm trường khi tạo người, báo trường lạ khi được yêu cầu,
  đủ mã lỗi trong hợp đồng. Có ở `main` và dev, CI đạt, BlueAdmin đã thử (trừ `withoutLicense`, mới thử với BlueID giả); **chưa** có ở bản thật.
- BlueAdmin, BlueChat và BlueDrive đã thử với 1.89 trên dev; BlueDrive bản thật đã dùng nhóm cộng tác và `guestAccess`.

## Còn lại

1. Đưa BUG-219 và 1.90 lên bản thật (image `2b0273b` đã dựng, quét, diễn tập từ `7eb4b87` đạt ngày 31/12) trong lần nâng sau: dựng image từ `main`, quét, diễn tập từ `7eb4b87`, rồi hỏi chủ dự án. Không có migration mới.
2. Phép thử của BUG-219 đạt trên CI nhưng chưa được chạy với mã cũ để thấy nó đỏ.
3. BlueAdmin thử `withoutLicense` với dev khi API dev của BlueMail chạy.

## Chờ chủ dự án

- Bí danh của hộp thư quản trị ở Microsoft 365, rồi gửi một thư thử.
- Nhà cung cấp máy chủ đổi bản ghi PTR sang tên máy gửi thư. Không gấp.
- Để sau, theo quyết định đã có: đăng gói 1.89.0, người vận hành nền tảng thứ hai, nơi giữ bản sao lưu ngoài máy chủ.
- Đăng ký BlueSite ở bản thật (địa chỉ chuyển hướng) khi phiên BlueDrive cần và chủ dự án đồng ý.
- Mỗi lần nâng bản thật cần sự đồng ý riêng.
