# 02 — Hướng dẫn quản trị (quản trị viên tổ chức và nền tảng)

Cổng quản trị: `https://<BlueID>/portal/` (mục quản trị hiện theo vai trò). Mọi thao tác ghi nhật ký kiểm toán.

## Việc đầu tiên

1. **Tên miền** (Tổ chức → Tên miền): thêm, tạo bản ghi DNS TXT `blueid-verify=…`, bấm **Xác minh**. Chỉ tên miền đã xác minh mới
   dùng làm tên đăng nhập. Công tắc **Thư** (mặc định bật): tắt khi thư của tên miền ở máy chủ khác — tên miền chỉ dùng làm tên đăng
   nhập, sản phẩm thư Blue không nhận thư cho nó.
2. **Tài khoản khẩn cấp** (Truy cập có điều kiện): chọn 1–5 quản trị viên toàn cục đứng ngoài mọi chính sách — bắt buộc trước khi
   bật chính sách có thể chặn. Đăng nhập của họ bị cảnh báo.
3. **Chính sách mật khẩu và MFA** (Cài đặt): độ dài, **từ cấm** của tổ chức (tên công ty, sản phẩm, địa danh — mỗi dòng một từ), bắt MFA,
   cho "nhớ thiết bị", cho mật khẩu ứng dụng. **Nhắc đăng ký** (số ngày được hoãn, 0 = tắt): khi chưa bắt MFA, người chưa có passkey hay
   ứng dụng xác thực được nhắc thêm sau khi đăng nhập bằng mật khẩu; họ thiết lập ngay hoặc hoãn chừng ấy ngày.

## Người dùng và nhóm

- Người dùng: tạo (nút *Thêm người dùng*: mật khẩu ban đầu sinh sẵn, chỉ hiện một lần sau khi tạo; hoặc nhập nhiều người bằng CSV), sửa, đổi tên đăng nhập (giữ địa chỉ cũ làm bí danh), khoá (ngắt mọi phiên và báo các sản phẩm trong vài giây),
  xoá (khôi phục được 30 ngày, sau đó xoá vĩnh viễn — không còn dòng nào trỏ tới người đó, trừ nhật ký kiểm toán), nhập/xuất CSV,
  đặt lại MFA, giữ pháp lý; ngăn **Bảo mật** liệt kê thiết bị (trình duyệt) người đó đã đăng nhập — **Quên** khi máy bị mất: lần sau tính
  là thiết bị mới và phải qua bước hai lại. **Mã truy cập tạm** (cũng ở ngăn Bảo mật): cho người mới hay người mất điện thoại/khoá
  đăng nhập một lần (hoặc tới khi hết hạn, 1–24 giờ) không cần mật khẩu và bước hai, rồi tự đăng ký passkey hay ứng dụng xác thực. Mã
  chỉ hiện một lần; đưa cho người đó qua kênh tin cậy (gặp trực tiếp, điện thoại). Tạo mã mới thì mã cũ thôi dùng được. **Khoá phần cứng
  (OATH)**: nhập số sê-ri và bí mật base32 từ tệp của nhà cung cấp, bước 30/60 giây, mã 6/8 số, cùng mã khoá đang hiện (nhập sai bí mật thì
  không qua). Mỗi khoá chỉ thuộc một người; gỡ bằng **Đặt lại MFA** hoặc người đó tự xoá ở trang Bảo mật.
- **Nhóm giữ vai trò quản trị** (từ 1.86): đánh dấu *Có thể giữ vai trò quản trị* lúc tạo nhóm bảo mật (chỉ quản trị viên toàn cục, không đổi được về sau), rồi gán vai trò cho nhóm ở
  trang *Tổ chức*. Người trong nhóm có mọi vai trò của nhóm; ra khỏi nhóm là hết ngay.
- **Đối tác** (từ 1.87, trang *Đối tác*): cho một công ty khác quản trị tổ chức mình. Đối tác tạo lời mời và gửi mã cho bạn; bấm *Dùng lời mời*, **kiểm tên miền đã xác minh**, bỏ bớt vai trò không cần rồi
  *Chấp nhận* (phải đăng nhập bằng bước hai). Quyền tự hết đúng ngày đã nhận, có thư nhắc trước 30, 7 và 1 ngày; gỡ từng vai trò hoặc *Kết thúc* lúc nào cũng được, có hiệu lực ngay. Khi kết thúc hãy xem lại
  nhật ký: người dùng và ứng dụng họ đã tạo vẫn còn.
- Làm đối tác của tổ chức khác: cùng trang, thẻ *Khách hàng của tổ chức* → *Mời khách hàng*, gửi mã; khi khách đã nhận thì *Chọn người* rồi *Vào quản trị*. *Về tổ chức của tôi* ở góc trên đưa về nhà.
- Nhóm: bảo mật / thư / bảo mật có thư / **cộng tác** (từ 1.84: người làm việc cùng nhau; chỉ nhận người, chỉ nhận khách khi bật *Khách được làm thành viên*); thành viên trực tiếp hoặc lồng (≤ 5 tầng, không vòng); nhóm động theo luật. Sửa tên, mô tả, luật ở
  ngăn *Thông tin*; nhóm đã xoá nằm ở thẻ *Nhóm đã xoá* cuối trang, khôi phục được 30 ngày. Quy tắc đặt tên và thời hạn nhóm: trang *Cài đặt*.
- Trang *Cài đặt* còn có: địa chỉ và liên hệ của tổ chức, *Bộ phận hỗ trợ* (các sản phẩm hiện cho người dùng khi cần giúp), ai được mời khách, tự đặt lại mật khẩu, cấp giấy phép khi dùng lần đầu, mục hồ sơ tuỳ chọn.
- Người nghỉ việc mà địa chỉ thư vẫn cần: ngăn *Bảo mật* của người đó → *Chuyển thành hộp thư dùng chung*.
- Giấy phép, vai trò ứng dụng, vai trò quản trị theo đơn vị tổ chức.
- **Tài khoản tài nguyên** (trang *Tài khoản tài nguyên*): hộp thư dùng chung, phòng họp (sức chứa, vị trí), thiết bị. Có địa chỉ
  và bí danh như người (không trùng với người hay nhóm nào), có **chủ sở hữu** (hiện là người quản lý), nhưng **không bao giờ đăng
  nhập**, không đặt được mật khẩu hay vai trò quản trị, không giữ giấy phép và không tính ghế. Ai được đọc, gửi với tư cách, gửi thay
  hay đặt phòng thì đặt trong sản phẩm (BlueMail). Bí danh, chủ sở hữu, đổi tên, khoá, xoá/khôi phục: ở trang *Người dùng* như với
  người. Chỉ quản trị viên người dùng toàn tenant mới tạo được.

## Vai trò quản trị và nhóm mang quyền

Người dùng nói không nhận được thư đặt lại mật khẩu (từ 1.82): mở người đó → thẻ *Địa chỉ*. Có cảnh báo *Thư gửi người này không tới nơi* thì nơi nhận đã trả thư
lại; sửa địa chỉ hoặc tạo hộp thư ở đó. Cảnh báo tự mất khi một thư sau tới nơi. Không có cảnh báo thì bảo họ xem thư rác.

Tài khoản của một quản trị viên (mọi vai trò) chỉ quản trị viên toàn cục mới đặt lại mật khẩu/MFA, khoá, xoá, đổi tên được. Nhóm giữ
vai trò trong sản phẩm hoặc được nêu trong chính sách truy cập có điều kiện là **nhóm đặc quyền**: chỉ quản trị viên toàn cục đổi thành
viên của nó. Nhóm mang quyền nên là nhóm **gán tay** — nhóm động nhận người theo thuộc tính, mà thuộc tính thì quản trị viên người dùng
sửa được.

**Vai trò tuỳ chỉnh** (từ 1.40): Tổ chức → "Vai trò tuỳ chỉnh" → tên, mô tả, chọn quyền (VD chỉ `directory.users.read` +
`directory.users.security` cho nhóm hỗ trợ đặt lại phương thức đăng nhập). Gán như vai trò dựng sẵn ở thẻ "Vai trò quản trị"; vai trò chỉ gồm
quyền quản lý người dùng thì gán được theo đơn vị tổ chức. Vai trò tuỳ chỉnh không bao giờ có quyền gán vai trò (`roles.write`) và quyền nền
tảng, nên không ai tự nâng quyền qua nó. Các sản phẩm Blue không thấy vai trò tuỳ chỉnh (không có trong `bid_admin_roles`). Muốn xoá thì gỡ
các lần gán trước; sửa quyền có hiệu lực ngay ở yêu cầu tới.

**Vai trò đủ điều kiện (đúng lúc, từ 1.40)**: Tổ chức → "Vai trò đủ điều kiện" → chọn người, vai trò, phạm vi → **Cho đủ điều kiện**. Người đó
chưa giữ vai trò; khi cần, họ vào Tài khoản của tôi → "Vai trò quản trị của tôi" → **Kích hoạt**, chọn số giờ (tối đa theo cài đặt, mặc định 8,
tối đa 24) và nêu lý do. Mặc định lần đăng nhập đang dùng phải có yếu tố thứ hai (nếu không: đăng nhập lại có MFA). Vai trò tự hết khi hết
giờ (quyền mất ngay, dòng được đóng trong vòng một phút); người đó có thể **Kết thúc ngay**. Mỗi lần kích hoạt/kết thúc ghi nhật ký kiểm
toán kèm lý do. Gỡ điều kiện thì lần kích hoạt đang chạy cũng kết thúc. Lần kích hoạt không bao giờ được tính là "quản trị viên toàn cục
cuối cùng" — luôn giữ ít nhất một quản trị viên toàn cục cố định (và tài khoản khẩn cấp). Từ 1.63 bật **Cần duyệt** ở một dòng thì người đó phải
xin trước: các quản trị viên khác có quyền gán vai trò nhận thư và bấm **Duyệt** hoặc **Từ chối** ngay trên bảng này; yêu cầu tự hết sau 24 giờ.
Nên có ít nhất hai quản trị viên như vậy, vì không ai tự duyệt được yêu cầu của mình.

**Manifest (từ 1.41, D111)**: Ứng dụng → **Manifest**: toàn bộ đăng ký dạng JSON; sửa địa chỉ chuyển hướng, trang chủ, claim tuỳ chọn, API rồi Lưu — lưu tất
cả hoặc không gì; các trường khác chỉ đọc (bí mật và chứng chỉ có nút riêng).

**Vai trò của API (từ 1.42, D112)**: Ứng dụng → **API** → phần **Vai trò**: thêm vai trò (giá trị như `Reports.Read`, tên hiển thị, mô tả), rồi
**Gán** cho người hoặc nhóm của tổ chức. Thẻ mà sản phẩm Blue xin cho API của ứng dụng (tab) mang `roles` = vai trò người đó giữ (trực tiếp hoặc
qua nhóm); ứng dụng dùng `roles` để phân quyền. Bỏ một vai trò thì mọi lượt gán của nó mất theo. Giữ vai trò không thay cho gán ứng dụng.

**Tự đăng ký (từ 1.42, D113)**: Cài đặt → **Tự đăng ký**: bật, chọn tên miền đã xác minh (không liên kết IdP) và nhóm tĩnh người mới vào (không
nhóm cấp vai trò sản phẩm hay có trong chính sách truy cập có điều kiện). Người có thư ở các tên miền đó tự tạo tài khoản thành viên sau khi mở
liên kết gửi đến hộp thư; không giấy phép, không vai trò. Tắt thì liên kết đã gửi hết hiệu lực ngay. Nhật ký kiểm toán: `user.signed_up`.

**Quy trình vòng đời (từ 1.42, D115)**: Cài đặt → **Quy trình vòng đời** (vai trò `LIFECYCLE_WORKFLOWS_ADMIN` hoặc quản trị viên toàn cục). Đặt
"Ngày vào làm" / "Ngày nghỉ việc" trên tab hồ sơ của người; quy trình *Vào làm* (bật tài khoản, thêm vào nhóm tĩnh, gán giấy phép, thư chào mừng,
báo quản lý) hay *Nghỉ việc* (tắt tài khoản, gỡ nhóm tĩnh, gỡ giấy phép gán trực tiếp, báo quản lý, xoá — khôi phục được 30 ngày) chạy một lần
vào ngày đó cộng độ lệch (−60..60 ngày), theo múi giờ của tổ chức, trong các đơn vị đã chọn. Người giữ vai trò quản trị không bao giờ bị đụng tới;
không bước nào gửi mật khẩu. "Lượt chạy" cho thấy từng bước của từng người; "Chạy ngay" chạy cho một người bất kể ngày.

**Đăng nhập bằng chứng chỉ (từ 1.42, D117)**: Cài đặt → **Đăng nhập bằng chứng chỉ** (cần người vận hành bật, docs/04). Thêm CA gốc (và CA trung
gian nếu có) của tổ chức bằng PEM — không bao giờ dán khoá riêng — kèm địa chỉ danh sách thu hồi (CRL; không có thì chứng chỉ bị thu hồi vẫn dùng
được, nên luôn khai báo). Chọn khớp tài khoản theo UPN hay e-mail trong chứng chỉ, rồi bật. "Chứng chỉ tính là hai yếu tố" chỉ khi khoá nằm trên thẻ
thông minh/token có PIN; tắt thì chính sách MFA của tổ chức vẫn hỏi bước hai như sau mật khẩu. Không tải được CRL thì đăng nhập bị từ chối (an toàn
hơn chấp nhận chứng chỉ có thể đã thu hồi). Gỡ CA gốc cuối cùng sẽ tự tắt.

**Nhận ra thiết bị của tổ chức (từ 1.56, D134)**: cùng thẻ cài đặt. Thêm CA gốc với công tắc **Cấp chứng chỉ cho thiết bị** (CA riêng, không dùng chung với CA
của người), phát chứng chỉ của nó xuống từng máy bằng GPO hay công cụ quản lý máy, rồi bật **Kiểm tra thiết bị của tổ chức**. Mỗi lần đăng nhập trình duyệt được hỏi
chứng chỉ một lần; các sản phẩm Blue nhờ đó hạn chế được máy lạ (ví dụ chỉ xem, không tải). BlueID không chặn ai vì lý do này.
Nên làm: tạo khoá trong TPM và cấm xuất; đặt chính sách trình duyệt `AutoSelectCertificateForUrls` (Chrome, Edge) cho địa chỉ certauth để không hiện hộp chọn; khai CRL.
Mất máy: thu hồi chứng chỉ **và** thu hồi phiên của người dùng, vì kết quả cũ còn được dùng tới 7 ngày.

**Thuộc tính bảo mật tuỳ chỉnh (từ 1.41, D110)**: quản trị viên toàn cục gán vai trò `ATTRIBUTE_ASSIGNMENT_ADMIN` (hoặc `…_READER` chỉ đọc) ở trang
Tổ chức; người có vai trò thấy thẻ "Thuộc tính bảo mật tuỳ chỉnh" ở Cài đặt và tab cùng tên trong ngăn người dùng. Không ai khác thấy giá trị.

**Bộ sưu tập ứng dụng (từ 1.41, D109)**: cuối trang Ứng dụng → **Bộ sưu tập mới** (tên, thứ tự, các ứng dụng). Trong "Ứng dụng của tôi" mỗi bộ là
một tab; mỗi người chỉ thấy ứng dụng mình mở được.

**Claim tuỳ chọn (từ 1.41, D108)**: Ứng dụng → **Claim tuỳ chọn** của ứng dụng của tổ chức → chọn phòng ban, chức danh, mã nhân viên, văn phòng
hay thuộc tính mở rộng; chúng vào ID token khi ứng dụng xin phạm vi `profile` (chỉ với người của tổ chức).

**Nhóm động theo thuộc tính mở rộng (từ 1.59)**: trong luật viết `extensions.<tên>`, ví dụ `extensions.costCenter eq "CC-42"`. Thuộc tính đang có
trong luật thì phải sửa luật trước khi xoá.

**Thuộc tính mở rộng (từ 1.41, D107)**: Cài đặt → "Thuộc tính mở rộng" → **Thuộc tính mới** (tên camelCase không đổi được, kiểu: văn bản,
số nguyên, có/không, ngày; tối đa 50). Giá trị của từng người: Người dùng → mở người đó → tab "Thuộc tính mở rộng" (để trống = xoá). Sản phẩm
đọc chúng trong danh bạ (`extensions`). Xoá một thuộc tính xoá giá trị của mọi người. Định nghĩa cần `tenant.settings.write`.

**Rà soát quyền truy cập (từ 1.40)**: Truy cập có điều kiện → "Rà soát quyền truy cập" → **Đợt rà soát mới**. Chọn nội dung (thành viên trực
tiếp của một nhóm gán tay, hoặc mọi vai trò quản trị cố định của người), người rà soát (chủ sở hữu nhóm; người quản lý của từng người — kèm
người dự phòng cho ai không có quản lý; người được chọn; hoặc từng người tự rà soát), cách xử lý khi không ai quyết định (giữ hoặc gỡ) và
thời gian 1–180 ngày. Danh sách được chụp lúc bắt đầu; người rà soát nhận thư và quyết định ở Tài khoản của tôi → "Rà soát quyền truy cập"
(thấy cả lần đăng nhập cuối). Không ai tự quyết định về quyền của chính mình (trừ kiểu tự rà soát). Khi hết hạn (hoặc bấm **Kết thúc ngay**)
BlueID gỡ những gì bị từ chối và, nếu chọn "gỡ", cả những gì chưa ai quyết định; quản trị viên toàn cục cố định cuối cùng luôn được giữ.
**Huỷ** dừng đợt mà không đổi gì. Cần quyền chính sách (`policies.write`) và quyền gỡ bằng tay tương ứng (nhóm: `directory.groups.write`;
vai trò: `roles.write`). Mọi quyết định và lần gỡ đều vào nhật ký kiểm toán.
Từ 1.41 có thêm nội dung **Tài khoản khách** (D106): mọi khách đang bật; khách bị từ chối (hoặc chưa ai quyết định khi chọn "gỡ") bị **tắt**
tài khoản, không bị xoá — bật lại được ở trang người dùng. Cần `directory.users.write`.
Từ 1.60 có ô **Lặp lại** (mỗi tháng, 3 tháng, 6 tháng, mỗi năm): đợt sau tự mở với danh sách người lúc đó và gửi thư cho người rà soát. **Huỷ** chỉ huỷ đợt đang
diễn ra; muốn dừng hẳn bấm **Ngừng lặp lại**. Đợt không mở được (nhóm trống, người rà soát đã nghỉ) thì bỏ qua kỳ đó và ghi lý do ngay trong danh sách.

**Gói truy cập (từ 1.40; từ 1.62 có thể thêm người duyệt bước hai, nên chọn ít nhất hai người vì người duyệt bước một không duyệt được bước hai)**: Truy cập có điều kiện → "Gói truy cập" → **Gói truy cập mới**: nhóm (gán tay, không đặc quyền) và/hoặc ứng
dụng, ai được xin (mọi thành viên, hoặc thành viên trực tiếp của vài nhóm; khách không xin được), phê duyệt (người quản lý của người xin —
kèm người dự phòng —, hoặc người được chọn; hoặc không cần duyệt), bắt buộc lý do, thời hạn 1–365 ngày. Người dùng xin ở Tài khoản của tôi →
"Xin quyền truy cập"; người duyệt nhận thư và quyết định ở "Yêu cầu chờ duyệt" (không ai tự duyệt yêu cầu của mình; yêu cầu tự hết sau 14
ngày). Khi được duyệt BlueID thêm người vào nhóm và phân công ứng dụng; khi hết hạn, khi người dùng "Trả lại" hoặc quản trị viên "Kết thúc",
BlueID chỉ thu lại những gì gói đã thêm (quyền người đó có sẵn từ trước được giữ; thứ mà gói khác của họ cũng cấp được giữ đến khi gói cuối
cùng kết thúc). Quản trị viên cũng gán gói trực tiếp được. Sửa gói chỉ áp dụng cho lần cấp sau. Cần `policies.write` và quyền cấp bằng tay
tương ứng (`directory.groups.write` cho nhóm, `apps.write` cho ứng dụng).

## Đăng nhập liên kết (IdP của tổ chức)

Đăng nhập liên kết → thêm nhà cung cấp SAML 2.0 (dán metadata) hoặc OpenID Connect (issuer, client ID, secret) → khai địa chỉ của
BlueID ở IdP (trang hiện sẵn: redirect URI, entity ID, ACS) → chọn tên miền **Đăng nhập bằng** IdP đó. Tuỳ chọn: tạo tài khoản lần
đầu (JIT), tin MFA của IdP. Tên miền đã chuyển không nhận mật khẩu, passkey hay mật khẩu ứng dụng của BlueID nữa — khoá người ở IdP
là đủ (ứng dụng thư của họ dùng OAuth).
IdP SAML có địa chỉ đăng xuất một lần (lấy từ metadata) thì đăng xuất ở BlueID cũng đăng xuất ở IdP và ngược lại; IdP muốn yêu cầu có ký
thì BlueID ký bằng chứng chỉ SP hiện ở trang (cũng dùng để nhận assertion mã hoá — khai chứng chỉ này ở IdP nếu muốn mã hoá).

Tên đăng nhập lấy từ IdP OIDC theo mặc định: `email` khi IdP báo đã xác minh (`email_verified`), nếu không thì `upn`. IdP không gửi
`email_verified` (ví dụ Entra ID) thì khai rõ claim mang tên đăng nhập ở ô **Tên đăng nhập** của phần ánh xạ (`upn` hoặc
`preferred_username`) — chỉ làm vậy khi người dùng không tự đổi được giá trị đó ở IdP.

## Cấp phát (đưa người dùng vào từ hệ thống của bạn)

- **SCIM** (Entra ID, Okta, Google…): Cấp phát → thêm client kiểu token → sao chép token (hiện một lần) và địa chỉ SCIM vào IdP.
- **Hệ thống nhân sự** (từ 1.42, D116): tạo một client kiểu token riêng cho nguồn nhân sự; kịch bản của nguồn gửi lô `POST …/Bulk` (tối đa 100
  người mỗi lô), mỗi người mang `externalId` = mã nhân viên, `hireDate`/`leaveDate` và `managerEmployeeNumber` trong mở rộng HR. Gửi lại cả hồ sơ là
  cập nhật (khớp theo `externalId`). Ngày vào làm/nghỉ việc chạy các quy trình vòng đời (Cài đặt → Quy trình vòng đời).
- **BlueID Connect** (AD/LDAP): trên máy trong mạng công ty chạy `blueid-connect keygen agent.pem`, dán khoá công khai vào
  Cấp phát → thêm tác tử; cấu hình theo `README.md` (mục BlueID Connect); chạy thử `blueid-connect sync`, rồi `blueid-connect install` (cửa sổ quản trị trên Windows, `sudo` trên
  Linux) để chạy như dịch vụ. Bật **xác thực chuyển tiếp** để
  người dùng đăng nhập bằng mật khẩu AD (tác tử chỉ gọi ra ngoài, không mở cổng vào mạng công ty).
  Từ 1.73: tác tử ngừng gọi về hoặc lỗi kéo dài, đẩy sang ứng dụng hay luồng nhật ký lỗi quá 3 giờ thì mọi trang quản trị hiện cảnh báo đỏ và
  quản trị viên nhận một thư; chạy lại được là cảnh báo tự tắt.
- Mỗi nguồn chỉ thấy và sửa người do nó đưa vào; người rời danh bạ bị tắt (không xoá).

## Ứng dụng

- **Ứng dụng** (OIDC): đăng ký ứng dụng của tổ chức, bí mật có hạn, đồng ý thay mọi người, rút đồng ý. **Bí mật mới** giữ bí mật cũ
  thêm 7 ngày để kịp triển khai lại ứng dụng (**Dừng bí mật cũ** khi xong); **Địa chỉ** sửa địa chỉ chuyển hướng, quay về sau đăng xuất và **trang chủ** (có trang
  chủ thì ứng dụng hiện trong "Ứng dụng của tôi" của những người được dùng nó).
  Ứng dụng bí mật (bot, dịch vụ nền) tự lấy thẻ của chính nó (client credentials) khi được gán vai trò ứng dụng của một sản phẩm
  (Vai trò ứng dụng → chọn ứng dụng, ví dụ `Chat.Bot` của BlueChat); gỡ vai trò hoặc chặn ứng dụng là thôi cấp thẻ mới (từ 1.36).
  **Chứng chỉ** (từ 1.39): ứng dụng bí mật có thể xác thực bằng chứng chỉ thay cho bí mật — mở ứng dụng → Chứng chỉ → dán chứng chỉ (PEM,
  chỉ phần công khai; tối đa 3 để thay dần). Ứng dụng ký assertion bằng khoá riêng của nó và ghi `kid` là mã hiện bên cạnh chứng chỉ.
  Báo cáo "Bí mật sắp hết hạn" liệt kê trước 30 ngày; từ 1.72 BlueID còn gửi thư khi còn 30, 7 và 1 ngày cho quản trị viên và chủ ứng
  dụng (gồm cả chứng chỉ SAML, chứng chỉ IdP liên kết và CA). Hết hạn là ứng dụng không lấy được thẻ.
  **Chủ ứng dụng** (từ 1.41, D105): nút **Chủ ứng dụng** của từng ứng dụng → thêm thành viên (tối đa 20). Người chủ tự xoay bí mật, sửa
  địa chỉ chuyển hướng, trang chủ và chứng chỉ ở trang tài khoản của họ (thẻ "Ứng dụng tôi làm chủ"), không cần vai trò quản trị; họ không
  xoá được ứng dụng, không đổi API, phạm vi, đồng ý hay phân công. Mọi việc ghi nhật ký kiểm toán với tên người chủ.
- **Ứng dụng doanh nghiệp**: thêm ứng dụng SAML (entity ID, ACS của ứng dụng; gửi cho ứng dụng metadata BlueID), gán người/nhóm
  được dùng, tuỳ chọn đẩy SCIM (BlueID tạo, cập nhật, tắt tài khoản người được gán trong ứng dụng). Ứng dụng OIDC có thể bật
  "chỉ người được gán". Chứng chỉ ký SAML: 3 năm; khi xoay, báo các ứng dụng nạp metadata mới trong 30 ngày.
  Dán metadata SP của ứng dụng là cách nhanh nhất: BlueID đọc entity ID, ACS, địa chỉ đăng xuất một lần và chứng chỉ. Có chứng chỉ ký →
  mọi yêu cầu của ứng dụng phải ký (và ứng dụng yêu cầu đăng xuất được); có chứng chỉ mã hoá → assertion được mã hoá (AES-256-GCM, chọn
  CBC nếu ứng dụng không hỗ trợ GCM). Đăng xuất ở BlueID đăng xuất lần lượt các ứng dụng SAML có địa chỉ đăng xuất một lần.
  **Đẩy SCIM** (nút **Ai được dùng** của ứng dụng): ứng dụng luôn nhận họ tên, tên đăng nhập, chức danh. **Trường gửi thêm** (từ 1.67): chọn từng trường
  (phòng ban, mã nhân viên, văn phòng, thuộc tính mở rộng) và tên thuộc tính ở ứng dụng; không chọn thì không gửi. **Đẩy cả các nhóm được gán** (từ 1.68): mỗi
  nhóm được gán có một nhóm cùng tên ở ứng dụng. Nếu ứng dụng đã có nhóm trùng tên thì BlueID không đụng tới và báo lỗi ngay trên trang: đổi tên một trong hai.
  Bỏ gán thì nhóm ở ứng dụng thành rỗng, không bị xoá. Lỗi của lượt gần nhất hiện trong ô đỏ; BlueID tự thử lại sau 5 phút.
- **Hệ thống nhân sự gửi vào qua SCIM** ghi được cả thuộc tính mở rộng (từ 1.66): định nghĩa thuộc tính trước, rồi hệ thống gửi khối
  `urn:blueid:params:scim:schemas:extension:organisation:1.0:User`. Hệ thống không gửi khối này thì giá trị đã nhập giữ nguyên.

## Truy cập có điều kiện

Chính sách = ai (người, nhóm, vai trò, khách) + ứng dụng + vị trí mạng + loại máy khách + rủi ro → chặn / bắt MFA / bắt chống lừa đảo,
tần suất đăng nhập lại, không nhớ thiết bị, **không giữ đăng nhập sau khi đóng trình duyệt** (máy dùng chung, ki-ốt; thắng ô "Duy trì
đăng nhập" của người dùng). Bắt đầu bằng **chỉ báo cáo**, xem nhật ký đăng nhập ("sẽ chặn"), dùng **Thử (what-if)**, rồi mới bật.
BlueID từ chối lưu chính sách sẽ khoá chính bạn. **Nền tảng thiết bị** (Android, iOS/iPadOS, Windows, macOS, Linux, khác) đọc từ
User-Agent mà thiết bị tự khai: dùng để thu hẹp chính sách (VD "chặn mọi nền tảng trừ Android và iOS" cho một ứng dụng di động), không
dùng để tin một thiết bị. **Điều khoản sử dụng**: tạo ở thẻ "Điều khoản sử dụng" (tên + nội dung văn bản thường), rồi chọn **Đòi chấp nhận
điều khoản** trong chính sách. Lần đầu mở ứng dụng mà chính sách nhắm tới, người dùng thấy trang điều khoản và bấm Chấp nhận; sửa nội dung là
phiên bản mới, mọi người chấp nhận lại. **Ai đã chấp nhận** liệt kê người, phiên bản, thời điểm. Trang tài khoản của BlueID không đòi điều
khoản; giao thức cũ (IMAP/SMTP qua mật khẩu ứng dụng) bị chặn vì không hiện được điều khoản.

**Mức xác thực** (từ 1.40): thẻ "Mức xác thực" tạo một tên + các tổ hợp được nhận (passkey; mật khẩu + khoá bảo mật; mật khẩu + mã một lần;
mã truy cập tạm; đăng nhập liên kết có MFA), rồi chọn **Đòi mức xác thực** trong chính sách. Phiên không khớp tổ hợp nào phải đăng nhập lại
(mức chỉ gồm passkey/khoá bảo mật thì đòi chống lừa đảo). "Mã một lần" gồm ứng dụng xác thực, khoá OATH phần cứng, mã qua thư và mã khôi
phục — muốn bỏ mã qua thư thì tắt nó trong chính sách MFA. Nếu đăng nhập lại cũng không thể ra tổ hợp đã chọn (VD mức chỉ nhận mã truy cập
tạm), lần truy cập bị chặn. Không xoá được mức đang được chính sách dùng.

**Người dùng rủi ro** (từ 1.40): BlueID đánh dấu một người là rủi ro **trung bình** khi họ nhập đúng mật khẩu ngay sau chuỗi ≥ 10 lần sai trong
một giờ (có thể mật khẩu đã bị đoán). Thẻ "Người dùng rủi ro" liệt kê họ; **Xác nhận bị lộ** nâng lên **cao**, đăng xuất người đó khỏi mọi nơi,
thu hồi mật khẩu ứng dụng và bắt đặt mật khẩu mới ở lần đăng nhập tới; **Bỏ qua** khi chắc là chính họ. Người đó tự đặt mật khẩu mới (đổi
hoặc quên mật khẩu) là **đã xử lý**; mật khẩu tạm do quản trị viên đặt thì chưa. Chính sách có điều kiện **Rủi ro người dùng** (không rủi ro,
thấp, trung bình, cao) để chặn hoặc đòi MFA trong lúc chờ. **Đòi đổi mật khẩu** (từ 1.42): chọn cùng điều kiện rủi ro người dùng (thấp, trung bình
hoặc cao) và đăng nhập hai bước — người đó qua bước hai, đổi mật khẩu rồi đi tiếp, rủi ro tự hết. Chính sách cho **mọi ứng dụng** thì cổng tài khoản
cũng đóng tới khi đổi xong. Người không có mật khẩu ở BlueID được báo nhờ quản trị viên. Người đồng bộ từ thư mục của khách hàng đổi mật khẩu ở đó, nên quản trị viên bấm Bỏ qua.

## Khách và liên tenant

Khách: mời bằng thư, hạn dùng, xem lại định kỳ. Cài đặt liên tenant: cho/không cho khách vào, tin MFA của tổ chức nhà, cho người
của mình đi làm khách.

## Nhật ký và báo cáo

Báo cáo **Mức dùng ứng dụng** (1.58): số người dùng, lần cuối, số lần bị từ chối của từng ứng dụng, kể cả ứng dụng không ai dùng; tính từ khi máy chủ lên 1.58.
Báo cáo **Phương thức đăng nhập đã đăng ký**: bao nhiêu người có và có dùng passkey, khoá bảo mật, ứng dụng xác thực…

Nhật ký đăng nhập (kết quả, lý do, chính sách), nhật ký kiểm toán (chuỗi băm, không sửa được), báo cáo (người không MFA, không hoạt
động, giấy phép). **Xuất CSV** theo bộ lọc đang chọn (tối đa 100 000 dòng; việc xuất cũng được ghi vào nhật ký kiểm toán). **Giữ nhật ký
đăng nhập**: mặc định mãi mãi; chọn 30–730 ngày thì bản cũ hơn bị xoá mỗi giờ. Nhật ký kiểm toán luôn được giữ. Ô **Loại** chọn giữa đăng
nhập tương tác (mặc định), lần ứng dụng làm mới thẻ không có người (mỗi người, ứng dụng, địa chỉ: một dòng mỗi giờ) và ứng dụng tự đăng
nhập bằng bí mật của nó.

**Luồng nhật ký (SIEM)** (từ 1.40): Cài đặt → "Luồng nhật ký" → địa chỉ https của bộ thu, định dạng (JSON theo dòng, hoặc Splunk HEC), loại
nhật ký (kiểm toán, đăng nhập), header xác thực (VD `Authorization: Splunk <token>`; lưu mã hoá, không hiện lại). Mỗi phút BlueID gửi các
dòng mới **từ lúc tạo luồng** (lịch sử cũ thì dùng Xuất CSV), theo thứ tự, tối đa 500 dòng một lần. Bộ thu trả lỗi → cột Trạng thái hiện mã
lỗi, BlueID thử lại sau 1, 2, 4… phút (tối đa 1 giờ) và không mất dòng nào. Đổi địa chỉ thì phải nhập lại giá trị header. Tối đa 5 luồng;
địa chỉ nội bộ/riêng bị chặn như mọi kết nối ra ngoài của BlueID. Dòng đăng nhập không tương tác được gộp theo giờ được gửi lúc xuất hiện
lần đầu (số lần cộng thêm sau đó không gửi lại).

## Quản trị nền tảng

Tenant (tạo, tạm ngừng / mở lại ở trang Tenants: tạm ngừng đăng xuất mọi người của tenant ngay, từ chối đăng nhập, làm mới thẻ, thẻ
của các ứng dụng và đồng bộ SCIM của tenant cho tới khi mở lại; các sản phẩm nhận `tenant.suspended`), sản phẩm đã đăng ký và sức khoẻ giao sự kiện, khoá ký (xoay khi khoá kế tiếp đã công bố ≥ 48 giờ). Vận hành
máy chủ: `docs/04`; sao lưu, khoá chủ: `docs/03`.

### Quản trị tenant (người điều hành nền tảng)

- **Tạo tenant** — Tenants → *Tenant mới*: tổ chức (tên, tên ngắn, ngôn ngữ, múi giờ, vùng dữ liệu), tên miền chính, quản trị viên đầu
  tiên. Tenant có ngay tên miền ban đầu `{tên ngắn}.{tên miền nền tảng}` (đã xác minh); tên miền chính chờ bản ghi TXT hiện ở bước cuối
  (gửi cho tổ chức). Quản trị viên đầu tiên đăng nhập bằng tên ở tên miền ban đầu; thư mời tới địa chỉ liên hệ có liên kết đặt mật khẩu
  (7 ngày, một lần). Không ai trên nền tảng biết mật khẩu đó.
- **Gói** — trang tenant → *Thêm gói* / *Sửa / gia hạn*: SKU, số ghế, ngày hết hạn, dùng thử (bắt buộc có ngày hết hạn). Ghế đã dùng /
  đã mua hiện ở cả trang tenant và trang Tổ chức của quản trị viên tenant. 14 ngày trước khi hết hạn: một thư cho quản trị viên toàn cục
  của tenant và người điều hành, nhãn "sắp hết hạn" ở cả hai trang. Hết hạn: người có giấy phép mất sản phẩm ngay (thẻ không còn SKU,
  sản phẩm nhận `user.license_changed`); việc gán được giữ — gia hạn là có lại.
- **Xin giấy phép theo quy trình riêng** (1.57) — trang Tổ chức, dưới bảng gói: bật *Nhận yêu cầu giấy phép theo quy trình riêng*, viết lời nhắn
  (bắt buộc) và đường dẫn https (không bắt buộc). Người dùng đọc lời nhắn ở trang tài khoản thay cho nút xin; yêu cầu đã gửi trước đó vẫn duyệt được.
- **Trang tenant** — tên miền và bản ghi TXT, số người, gói, tình trạng ở từng sản phẩm (sản phẩm chưa có endpoint tình trạng thì
  "không báo"), lịch sử tạm ngừng, kiểm toán gần đây.
- **Đăng nhập hộ (hỗ trợ)** — chọn người, ghi lý do (≥ 10 ký tự, gửi cho quản trị viên của tenant và chính người đó), số phút (5–120).
  Trình duyệt chuyển sang người đó tới hết giờ; phiên của bạn vẫn ở danh sách tài khoản (`/accounts`) để chuyển về. Không đổi được mật
  khẩu, phương thức đăng nhập, cài đặt của người đó; mọi thao tác ghi kiểm toán là "support: <bạn>".
  Tổ chức có thể tự duyệt (cổng quản trị › Cài đặt › *Quyền hỗ trợ*): khi bật, thao tác này gửi yêu cầu; quản trị viên toàn cục duyệt hoặc từ chối trong 12 giờ,
  duyệt xong bạn bấm *Mở phiên* ở trang tenant (một lần).
- **Đổi tên ngắn** — trang của tenant, *Tên ngắn* → *Đổi*: địa chỉ riêng của tổ chức (ví dụ BlueSite) đổi theo; liên kết dùng tên cũ vẫn dẫn tới địa chỉ mới và không tổ chức
  nào khác lấy được tên cũ. Tên miền, tên đăng nhập và địa chỉ thư không đổi.
- **Kết thúc tenant** — *Xuất toàn bộ dữ liệu* (JSON, không có cột bí mật) trước; *Xoá tenant*: gõ lại tên ngắn, lý do, thời gian chờ
  7–90 ngày. Tenant tạm ngừng ngay; hết thời gian chờ thì mọi dữ liệu của tenant bị xoá hẳn và các sản phẩm nhận `tenant.deleted` để xoá
  dữ liệu của họ. Trước hạn có thể *Huỷ việc xoá*. Có người đang bị giữ dữ liệu pháp lý thì không xoá được.
- Kiểm trên dev bằng trình duyệt thật: `python scripts/dev-tenant-admin-check.py [thư mục ảnh]`.

**Đồng ý cho ứng dụng** — Cài đặt → Tổ chức → *Người dùng được tự đồng ý cho ứng dụng*. Tắt: ứng dụng của nhà phát hành khác chỉ dùng
được sau khi quản trị viên đồng ý cho cả tổ chức (Ứng dụng → Đồng ý); người dùng thấy trang đồng ý ở chế độ **yêu cầu**: họ gửi yêu cầu kèm lý do cho quản trị viên (từ 1.33).
Sản phẩm Blue (first-party) không bị ảnh hưởng. Mức giữa (từ 1.40): **Chỉ quyền rủi ro thấp của nhà phát hành đã xác minh** — người dùng tự
đồng ý khi mọi quyền xin là quyền đăng nhập cơ bản (openid, profile, email, offline_access) hoặc nằm trong danh sách **Quyền được phân loại
rủi ro thấp** của tổ chức, và ứng dụng là sản phẩm Blue, ứng dụng của chính tổ chức, hoặc đã được nền tảng duyệt trong danh mục. Còn lại thì
trang đồng ý ở chế độ yêu cầu như trên.

**Yêu cầu đồng ý** (từ 1.33) — quản trị viên toàn cục và quản trị viên ứng dụng nhận thư khi có người gửi yêu cầu mới; duyệt hoặc từ chối ở
trang *Ứng dụng* của cổng (thẻ *Đề nghị dùng ứng dụng*, chỉ hiện khi có người chờ) hoặc ở trung tâm quản trị (BlueAdmin). Duyệt = đồng ý cho cả tổ chức (gộp vào quyền đã cấp); từ chối đóng mọi
yêu cầu đang chờ của ứng dụng đó. Người gửi nhận thư báo kết quả.

**Chặn ứng dụng** (từ 1.34) — trang *Ứng dụng* → *Ứng dụng bị chặn*, hoặc ở trung tâm quản trị: không ai trong tổ chức đăng nhập hay làm mới thẻ
của ứng dụng đó nữa (thẻ đang dùng hết hạn trong tối đa 15 phút), trang đồng ý báo ứng dụng bị chặn. Đồng ý và gán người được giữ: bỏ chặn
là dùng lại như cũ, người dùng chỉ cần đăng nhập lại. Không chặn được sản phẩm Blue và trung tâm quản trị (dùng giấy phép để tắt sản phẩm).

**Danh mục ứng dụng** (từ 1.35) — tổ chức phát hành ứng dụng nhiều tổ chức đưa nó vào danh mục (mô tả, loại, trang chủ, chính sách riêng
tư); người vận hành nền tảng duyệt rồi tổ chức khác mới thấy. Sửa mục hoặc đổi ứng dụng (tên, phạm vi, địa chỉ chuyển hướng) thì phải duyệt
lại; trong lúc chờ, bản đã duyệt vẫn hiện. Bên phát hành bấm *Đăng danh mục* ở ứng dụng của mình; người vận hành duyệt ở trang *Vận hành*. Tổ chức khác tìm trong danh mục, thêm ứng dụng như thêm bằng client ID, rồi đồng ý riêng.

**Ứng dụng của nhà phát hành khác** — Ứng dụng → *Ứng dụng của nhà phát hành khác*: nhập client ID của ứng dụng nhiều tổ chức (nhà phát hành
cung cấp) để người trong tổ chức dùng được; gỡ thì đăng nhập và làm mới thẻ dừng ngay. Khi đăng ký ứng dụng của chính tổ chức, chọn
*Tổ chức khác được thêm ứng dụng này* nếu muốn phát hành cho tổ chức khác.
