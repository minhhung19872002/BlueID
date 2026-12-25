# 10 — Đối chiếu OWASP ASVS 4.0.3, mức 2

Mục tiêu PROMPT 7: ASVS mức 2. Bảng theo chương; mỗi dòng gom các yêu cầu cùng chủ đề (mã ASVS trong cột đầu), trạng thái
**✅ đạt** (có bằng chứng), **◐ một phần** (nêu phần thiếu), **N/A** (không áp dụng, nêu lý do). Bằng chứng là phép thử
(`tests/…`), script kiểm thật (`scripts/…`) hoặc quyết định (`docs/00` D…). Cập nhật 2026-11-29 (Phase 12).

## V1 Kiến trúc, thiết kế, mô hình mối đe doạ

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 1.1.1–1.1.7 | Vòng đời phát triển an toàn, mô hình đe doạ, kiến trúc có tài liệu | ✅ | Quyết định và lý do an ninh ở `docs/00` (D1–D27), hợp đồng `docs/05`, sổ lỗi `docs/08` (mỗi lỗi có phép thử đỏ→xanh), mô hình đe doạ STRIDE (mục dưới) |
| 1.2.1–1.2.4 | Kiến trúc xác thực: một cơ chế tập trung, tài khoản dịch vụ ít quyền | ✅ | Một lối hoàn tất đăng nhập `SignInService.CompleteAsync` cho mật khẩu, passkey, IdP liên kết, khách; một bộ đánh giá truy cập có điều kiện (D23); Api/Web chạy user không đặc quyền (Dockerfile `USER blueid`) |
| 1.4.1–1.4.5 | Kiểm soát truy cập tập trung ở phía máy chủ, mặc định từ chối | ✅ | Mọi endpoint khai báo quyền: `Every_api_endpoint_states_its_guard` (bài học 3); `[RequirePermission]`/`[RequireScope]`/`[RequireProvisioningClient]` |
| 1.5.1–1.5.4 | Định nghĩa tin cậy dữ liệu vào, mã hoá ra | ✅ | `InputFilterMiddleware` (U+0000, UTF-8 hỏng), Razor mã hoá đầu ra, JSON chuẩn |
| 1.6.1–1.6.4 | Quản lý khoá mật mã có chính sách | ✅ | Khoá chủ (môi trường), khoá ký xoay 48 giờ công bố trước (D15), chứng chỉ SAML riêng tenant (D26), `docs/03` |
| 1.8.1–1.8.2 | Phân loại dữ liệu nhạy cảm | ✅ | Bí mật mã hoá theo mục đích (`MasterKey.Encrypt(purpose)`), mật khẩu/bí mật ứng dụng/token cấp phát chỉ lưu băm |
| 1.9.1–1.9.2 | Giao tiếp giữa thành phần được mã hoá và xác thực | ✅ | Ngoài vào: TLS (Caddy). Caddy ↔ web/api trên máy khác: mTLS bằng CA nội bộ (D34, `InternalTlsTests` qua Kestrel thật; bản production thử với `deploy/docker-compose.internal-tls.yml`, P12-22). PostgreSQL trên máy khác: `SSL Mode=VerifyFull` (`docs/04`); Valkey: `ssl=true`. Compose một máy: mạng nội bộ Docker (mTLS bật được). Dừng/bật bản qua mTLS: 8 lượt liên tiếp 0 lỗi (OBS-003 không tái hiện) |
| 1.11.1–1.11.3 | Logic nghiệp vụ không tranh chấp | ✅ | "Một …" là ràng buộc duy nhất ở CSDL; phép thử thật song song (bài học 1); khoá tư vấn cho việc nền nhiều nút (D27) |
| 1.14.1–1.14.6 | Tách thành phần, cấu hình build | ✅ | Image không chứa SDK, không có gói thừa; `Directory.Packages.props` khoá phiên bản; `docs/09` liệt kê gói (phép thử) |

## V2 Xác thực

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 2.1.1–2.1.4 | Mật khẩu ≥ 12 ký tự (BlueID: theo chính sách tenant, mặc định 12), cho phép ≥ 64, mọi ký tự Unicode, không cắt | ✅ | `PasswordRules`, chuẩn hoá NFC; Phase 3 |
| 2.1.5–2.1.6 | Đổi mật khẩu cần mật khẩu hiện tại | ✅ | `/me/v1` đổi mật khẩu |
| 2.1.7 | Chặn mật khẩu bị lộ / phổ biến | ✅ | Danh sách chặn `common-passwords.txt.gz`, phần tên người dùng (Phase 3) |
| 2.1.8–2.1.12 | Thước đo độ mạnh, không luật thành phần, không xoay định kỳ bắt buộc, dán được, hiện/ẩn | ✅ | Trang đăng nhập/đổi mật khẩu; tuổi tối đa là tuỳ chọn của tenant |
| 2.2.1 | Chống dò mật khẩu | ✅ | Khoá theo cặp người–IP và theo tài khoản (thiết bị đã biết được miễn), giới hạn tốc độ, thời gian đăng nhập tối thiểu 400 ms; P3 |
| 2.2.2–2.2.3 | Xác thực yếu (SMS/email) chỉ bổ trợ, thông báo sự kiện an ninh | ✅ | Mã thư là phương thức phụ; thư báo khi đổi mật khẩu/MFA/đăng nhập mới (`SecurityNotices`) |
| 2.2.4–2.2.7 | Chống lừa đảo (WebAuthn), MFA | ✅ | Passkey/WebAuthn, `acr` phr (P3, `dev-webauthn-check.py`) |
| 2.3.1–2.3.3 | Mật khẩu ban đầu ngẫu nhiên, buộc đổi | ✅ | Tài khoản quản trị nền tảng buộc đổi lần đầu; lời mời khách bằng mã |
| 2.4.1–2.4.5 | Lưu mật khẩu: KDF chuẩn, salt, tham số | ✅ | PBKDF2-HMAC-SHA512 210 000 vòng, salt 16 byte (D1), nâng số vòng khi đăng nhập |
| 2.5.1–2.5.7 | Khôi phục: không gợi ý, không câu hỏi bí mật, liên kết một lần, không lộ tài khoản | ✅ | Đặt lại mật khẩu bằng mã thư một lần, phản hồi giống nhau dù có tài khoản hay không (P3) |
| 2.7.1–2.7.6 | Mã ngoài băng (thư): ngắn hạn, một lần, chống dò | ✅ | Mã thư 10 phút, một lần, giới hạn lượt (P3) |
| 2.8.1–2.8.7 | TOTP: bí mật mã hoá, một lần, cửa sổ thời gian | ✅ | `Totp` (vector RFC 6238), dùng lại mã bị từ chối (phép thử song song), bí mật mã hoá bằng khoá chủ |
| 2.9.1–2.9.3 | Thiết bị mật mã (WebAuthn) | ✅ | Bộ kiểm WebAuthn tự viết trên `System.Security.Cryptography`, bộ đếm, origin/rpId (trình xác thực ảo Chrome) |
| 2.10.1–2.10.4 | Bí mật dịch vụ không cứng trong mã | ✅ | Mọi bí mật từ môi trường; repo công khai không chứa bí mật (`.env.dev` chỉ giá trị dev) |

## V3 Quản lý phiên

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 3.1.1 | Không lộ token phiên trong URL | ✅ | Cookie; PAR/`form_post` cho sản phẩm (BUG-024) |
| 3.2.1–3.2.3 | Token phiên mới khi đăng nhập, ngẫu nhiên đủ, lưu an toàn | ✅ | Phiên mới mỗi lần đăng nhập; cookie `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax` (Phase 1 trial) |
| 3.3.1–3.3.4 | Đăng xuất/hết hạn huỷ phiên phía máy chủ, xem/kết thúc phiên khác | ✅ | Phiên ở `auth.sessions`, kiểm mỗi yêu cầu; `/me/v1/sessions`; back-channel logout (conformance); tần suất đăng nhập lại của chính sách áp cho cả trang BlueID, phiên kết thúc được dọn sau 30 ngày (BUG-054); thời hạn thẻ cấu hình theo tenant/tài nguyên (BUG-050) |
| 3.4.1–3.4.5 | Thuộc tính cookie | ✅ | Như 3.2 |
| 3.5.1–3.5.3 | Token không trạng thái được ký, kiểm, thu hồi | ✅ | JWT ký RS256/ES256, `aud` bắt buộc, thu hồi liên tục bằng SET (< 5 giây, P5) |
| 3.7.1 | Xác thực lại trước thao tác nhạy cảm | ✅ | `acr_values`, `max_age`, `prompt=login` (mốc BUG-009) |

## V4 Kiểm soát truy cập

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 4.1.1–4.1.5 | Kiểm ở máy chủ, mặc định từ chối, quyền tối thiểu | ✅ | Phép thử quét endpoint; vai trò quản trị theo đơn vị tổ chức (`AdminReach`) |
| 4.2.1–4.2.2 | Chống IDOR, CSRF | ✅ | Mọi truy vấn lọc theo `tenant_id` (query filter + phép thử chéo tenant mỗi phase); CSRF: anti-forgery Razor, tiêu đề `X-BlueID-CSRF` cho API cookie |
| 4.3.1–4.3.3 | Giao diện quản trị có MFA, không liệt kê thư mục | ✅ | Truy cập có điều kiện cho vai trò quản trị; không có liệt kê tệp tĩnh |

## V5 Kiểm dữ liệu vào, mã hoá ra

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 5.1.1–5.1.5 | Kiểm dữ liệu vào theo danh sách cho phép, chuyển hướng an toàn | ✅ | Redirect URI khớp chính xác (phép thử âm), `SafeReturnUrl` chỉ đường dẫn nội bộ |
| 5.2.1–5.2.8 | Làm sạch, chống SSRF | ✅ | URL IdP khách/ứng dụng chỉ https (http chỉ ngoài Production), không theo chuyển hướng, có thời hạn; kết nối tới URL do quản trị viên tenant nhập bị chặn nếu địa chỉ phân giải ra là nội bộ (loopback, mạng riêng, link-local, CGNAT…), kiểm **lúc kết nối** (chống DNS rebinding); mạng nội bộ hợp lệ của bản cài tại chỗ mở bằng `BID_OUTBOUND_ALLOWED_NETWORKS` (`OutboundGuard`, `OutboundGuardTests`) |
| 5.3.1–5.3.10 | Mã hoá đầu ra, chống tiêm (SQL, LDAP, XML, JSON) | ✅ | EF tham số hoá; bộ lọc danh bạ/SCIM thành cây biểu thức; lọc LDAP thoát theo RFC 4515 (Connect); XML cấm DTD/resolver (SAML, D24/D26) |
| 5.4.1–5.4.3 | An toàn bộ nhớ | N/A | .NET quản lý bộ nhớ |
| 5.5.1–5.5.4 | Giải tuần tự an toàn | ✅ | Chỉ JSON có kiểu; XML không DTD; giới hạn kích thước (SCIM 1 MB, SAML 256 KB) |

## V6 Mật mã khi lưu

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 6.1.1–6.1.3 | Dữ liệu nhạy cảm mã hoá khi lưu | ✅ | AES-GCM với khoá chủ theo mục đích: khoá ký, TOTP, bí mật IdP khách, token đẩy SCIM, chứng chỉ SAML, Data Protection |
| 6.2.1–6.2.8 | Thuật toán chuẩn, không tự viết mật mã | ✅ | Chỉ `System.Security.Cryptography` (quy tắc dự án); so bí mật `FixedTimeEquals` |
| 6.3.1–6.3.3 | Số ngẫu nhiên an toàn | ✅ | `RandomNumberGenerator` cho mọi mã, token, salt |
| 6.4.1–6.4.2 | Quản lý bí mật | ✅ | Khoá chủ trong HashiCorp Vault / OpenBao: bản bọc Transit + AppRole chỉ gỡ bọc, token tự thu hồi, kiểm toán ở Vault (D48, docs/03 mục 4a; `VaultMasterKeyTests` với Vault thật); khoá Transit không xuất được — khoá gốc không bao giờ nằm ở BlueID. Biến môi trường vẫn được nhận cho bản cài đơn giản. HSM phần cứng: qua Vault (seal HSM) nếu người vận hành cần |

## V7 Xử lý lỗi và ghi nhật ký

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 7.1.1–7.1.4 | Không ghi bí mật, ghi đủ sự kiện an ninh | ✅ | Không ghi mật khẩu/OTP/token (quy tắc, nhật ký tác tử Connect kiểm trong `dev-connect-check.py`); nhật ký đăng nhập và kiểm toán |
| 7.2.1–7.2.2 | Ghi mọi quyết định xác thực và kiểm soát truy cập | ✅ | `auth.sign_in_logs` (kể cả chính sách nào chặn, cả khi kiểm lại phiên của trang BlueID — BUG-054), kiểm toán mọi ghi danh bạ; đăng nhập của quản trị viên vào chuỗi kiểm toán (`admin.signed_in`, BUG-053); phiên hỗ trợ ghi tên người điều hành (D41) |
| 7.3.1–7.3.4 | Bảo vệ nhật ký | ✅ | Nhật ký kiểm toán chuỗi băm (Phase 1), chỉ ghi thêm |
| 7.4.1–7.4.3 | Thông báo lỗi chung, không lộ chi tiết | ✅ | `ErrorHandlingMiddleware`, trang đăng nhập báo lỗi chung (kể cả khi tác tử chuyển tiếp vắng, D25) |

## V8 Bảo vệ dữ liệu

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 8.1.1–8.1.6 | Không cache dữ liệu nhạy cảm, sao lưu | ✅ | `Cache-Control: no-store` cho trang đăng nhập/xuất dữ liệu/tự-POST; sao lưu thử thật (`docs/03`) |
| 8.2.1–8.2.3 | Phía trình duyệt không giữ dữ liệu nhạy cảm | ✅ | Không localStorage cho token (BFF); cookie HttpOnly |
| 8.3.1–8.3.8 | Dữ liệu cá nhân: tối thiểu, xuất, xoá, đồng ý | ✅ | Xuất dữ liệu của tôi (gồm liên kết IdP, ứng dụng được gán); xoá vĩnh viễn không để lại dòng trỏ tới người (phép thử quét toàn CSDL, D27); đồng ý ứng dụng xem/rút được |

## V9 Giao tiếp

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 9.1.1–9.1.3 | TLS cho mọi kết nối ngoài, cấu hình mạnh | ✅ | Caddy (TLS 1.2+, chứng chỉ tự động), HSTS (trial Phase 1); LDAP của Connect chỉ ldaps/StartTLS (văn bản trần phải bật rõ cho thư mục thử) |
| 9.2.1–9.2.5 | Kết nối ra ngoài kiểm chứng chỉ | ✅ | HttpClient mặc định kiểm chứng chỉ; ngoại lệ duy nhất là chế độ conformance dev (D14, không bao giờ Production); Connect: CA riêng vẫn kiểm chuỗi và tên |

## V10 Mã độc / chuỗi cung ứng

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 10.3.1–10.3.3 | Toàn vẹn phụ thuộc, không tải mã lúc chạy | ✅ | Phiên bản gói cố định, `docs/09` giấy phép (phép thử); CSP `script-src 'self'`, không script ngoài |

## V11 Logic nghiệp vụ

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 11.1.1–11.1.8 | Thứ tự bước, giới hạn tốc độ, chống tự động hoá, cảnh báo bất thường | ✅ | Vé `PendingSignIn` giữa các bước; giới hạn tốc độ; rủi ro đăng nhập cơ bản (D23); tài khoản khẩn cấp đăng nhập bị cảnh báo |

## V12 Tệp và tài nguyên

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 12.1–12.6 | Tải tệp lên an toàn | ✅ | Chỉ ảnh đại diện/logo: đọc tiêu đề ảnh (`ImageProbe`) để nhận định dạng, bắt đúng kích thước từng cỡ, giới hạn dung lượng; phục vụ với kiểu nội dung đã nhận dạng, `nosniff`, không thực thi (không mã hoá lại ảnh) |

## V13 API và dịch vụ web

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 13.1.1–13.1.5 | Cùng mã hoá, không lộ khoá API trong URL, phương thức đúng | ✅ | Bearer trong tiêu đề; SCIM 405 cho phương thức sai (BUG-036) |
| 13.2.1–13.2.6 | REST: kiểm kiểu nội dung, CSRF, phương thức | ✅ | JSON có kiểu; CSRF cho API cookie; SCIM `application/scim+json` |
| 13.3.1–13.3.2 | Kiểm lược đồ XML | ✅ | SAML: cấu trúc chặt (D24), không DTD |

## V14 Cấu hình

| ASVS | Yêu cầu | | Bằng chứng / ghi chú |
|---|---|---|---|
| 14.1.1–14.1.5 | Build lặp lại, cấu hình cứng | ✅ | Dockerfile nhiều tầng, SDK/runtime ghim phiên bản; chạy user không đặc quyền |
| 14.2.1–14.2.6 | Phụ thuộc cập nhật, không thành phần thừa | ✅ | `docs/09`; image runtime tối thiểu |
| 14.3.1–14.3.3 | Không lộ thông tin máy chủ | ✅ | Lỗi chung; không trang lỗi chi tiết ngoài Development |
| 14.4.1–14.4.7 | Tiêu đề bảo mật: CSP, nosniff, HSTS, Referrer-Policy, frame-ancestors | ✅ | `SecurityHeadersMiddleware` (CSP không `unsafe-inline`, nonce cho portal — BUG-005), kiểm ở `dev-portal-check.py` (0 lỗi CSP) |
| 14.5.1–14.5.4 | Kiểm tiêu đề Host/Origin, CORS chặt | ✅ | Không CORS mở; proxy tin cậy theo dải (`BID_TRUSTED_PROXIES`) |

## Mô hình đe doạ (STRIDE) — ASVS 1.1.2

Ranh giới tin cậy: (1) trình duyệt ↔ Caddy (Internet); (2) sản phẩm/ứng dụng bên thứ ba ↔ BlueID (OAuth, SAML, SCIM, sự kiện);
(3) BlueID ↔ hệ thống của khách (IdP khách, ứng dụng nhận SCIM, tác tử Connect trong mạng khách); (4) web/api ↔ PostgreSQL;
(5) người vận hành ↔ khoá chủ và bản sao lưu.

| Loại | Mối đe doạ | Biện pháp | Bằng chứng |
|---|---|---|---|
| **S** giả danh | Đánh cắp/đoán mật khẩu | PBKDF2, chặn mật khẩu phổ biến, khoá mềm theo tài khoản và cặp người–IP, giới hạn tốc độ, MFA/passkey, truy cập có điều kiện | P3, `tests/perf/guessing.js` |
| S | Giả SAML/OIDC của IdP khách | XSW1–8, chỉ chứng chỉ đã cấu hình, nonce/state/PKCE, issuer khớp, phạm vi tên miền của IdP | D24, `SamlTests`, P9 |
| S | Giả tác tử Connect / client SCIM | Mỗi yêu cầu tác tử là JWT ký gắn thân+đường dẫn+jti; token SCIM chỉ lưu băm, theo tenant | D25, P10-05 |
| S | Giả máy khách OAuth | `private_key_jwt`/bí mật có hạn, redirect URI khớp chính xác, PKCE bắt buộc | Bộ kiểm thử tuân thủ OpenID, P2 |
| **T** sửa đổi | Sửa thẻ, assertion, payload SCIM | JWT ký (xoay khoá công bố trước 48 giờ), assertion ký, thân yêu cầu tác tử nằm trong chữ ký | D15, D24–D26 |
| T | Sửa nhật ký kiểm toán | Chuỗi băm chỉ ghi thêm; xoá dữ liệu cá nhân không đụng chuỗi | Phase 1, D27 |
| **R** chối bỏ | Quản trị viên chối một thay đổi | Mọi ghi danh bạ qua `IDirectoryWriter` ghi kiểm toán + change log + outbox trong cùng giao dịch | Quy tắc dự án |
| **I** lộ thông tin | Dò tài khoản tồn tại | Lỗi chung ở đăng nhập/quên mật khẩu (kể cả chuyển tiếp vắng), thời gian tối thiểu 400 ms | P3, D25 |
| I | Lộ bí mật khi lưu / trong bản sao lưu | Bí mật mã hoá bằng khoá chủ theo mục đích; khoá chủ không nằm trong CSDL/bản sao lưu | `docs/03` |
| I | Chéo tenant | Bộ lọc truy vấn theo tenant + phép thử chéo tenant mỗi phase; SCIM/tác tử chỉ thấy đối tượng của nguồn mình | P4, P10-03 |
| I | Dữ liệu người đã xoá còn sót | Xoá vĩnh viễn + phép thử quét toàn CSDL | P12-01 |
| **D** từ chối dịch vụ | Dò hàng loạt, yêu cầu lớn | Giới hạn tốc độ theo địa chỉ, giới hạn kích thước (SCIM 1 MB, SAML 256 KB, filter 2 KB/độ sâu 16), nhiều nút + đóng êm | D27, P12-07 |
| D | Mất một nút / khởi động đồng thời | 2 web + 2 api, Caddy kiểm `/health/ready` và thử nút khác, đóng êm, khoá tư vấn khi khởi động | D27, `scripts/ha-check.py` 0 yêu cầu lỗi (BUG-038) |
| **E** nâng quyền | Gọi endpoint không có kiểm quyền | Mọi endpoint khai báo quyền (phép thử quét) | `Every_api_endpoint_states_its_guard` |
| E | SSRF qua URL do quản trị viên tenant nhập | `OutboundGuard` chặn địa chỉ nội bộ lúc kết nối | `OutboundGuardTests` |
| E | Khách / quản trị viên đơn vị vượt phạm vi | Khách chỉ thấy hồ sơ mình; `AdminReach` theo đơn vị tổ chức | P4, P6 |
| S | Người điều hành nền tảng đăng nhập hộ (hỗ trợ) bị lạm dụng hoặc vé lộ | Vé 256 bit một lần, 2 phút, chỉ mở trong trình duyệt của chính người điều hành đã xin; lý do bắt buộc; hạn cố định không trượt; thư cho quản trị viên tenant và người được hỗ trợ; thẻ mang `act` + `amr support`; chỉ đọc ở `/me/v1`, `/admin/v1` và mọi trang (`SupportPageFilter`, trang mới phải được xếp loại; trang đồng ý tự từ chối về ứng dụng) — dấu lấy từ dòng phiên; không mở phiên khách sang tenant khác; phiên hết ngay khi người điều hành bị khoá/xoá/mất vai trò (BUG-065, 068, 069, 073) | D41, P12-28 |
| S | Câu hỏi tình trạng tenant giả danh BlueID tới sản phẩm | JWT do BlueID ký (JWKS), `typ blueid-status+jwt`, `aud` = tài nguyên, `tid` khớp đường dẫn, sống ≤ 2 phút | D39, docs/05 7.7 |
| R | Người điều hành chối việc đăng nhập hộ / xoá / xuất | Kiểm toán ở tenant và nền tảng (`support.granted`, `support.session_opened`, `tenant.deletion_scheduled`, `tenant.exported`); mọi thao tác trong phiên hỗ trợ ghi tên `support: <người điều hành>` | D40, D41 |
| I | Tệp xuất dữ liệu tenant lộ bí mật | Bỏ mọi cột và thuộc tính jsonb có tên chứa hash/secret/key/token/password/private/ciphertext/encrypted/nonce/salt/pfx/stamp/credential, bỏ hàng đợi thư (BUG-066); chỉ người điều hành nền tảng; ghi kiểm toán | D40, P12-29 |
| I | Dữ liệu tenant còn sót sau khi kết thúc | Xoá mọi bảng có `tenant_id` trong một giao dịch, thẻ/uỷ quyền OAuth, payload sự kiện cũ mất trường cá nhân; `tenant.deleted` để sản phẩm xoá phần của họ | D40, P12-29 |
| E | Ứng dụng nhiều tenant của bên thứ ba vào tenant chưa đồng ý dùng | Liên kết theo tenant (`apps.tenant_links`) kiểm ở authorize và làm mới; chặn tự đồng ý theo chính sách tenant | BUG-058, BUG-063 |
| T | Ghi đồng thời làm mất thay đổi (thương hiệu, luật Token Exchange) | Khoá tư vấn theo tenant/cặp trong transaction, đọc lại trước khi ghi; phép thử song song thật | BUG-070 |
| S | Tenant chiếm tên máy của dịch vụ qua tên miền ban đầu đã xác minh | Slug dành riêng + nhãn issuer → `slug_reserved` | BUG-071 |
| E | Giấy phép còn hiệu lực sau khi gói hết hạn | Giấy phép chỉ tính khi gói còn sống; hết hạn phát `user.license_changed` | D37, BUG-055 |
| E | Quản trị viên cấp thấp chiếm tài khoản quản trị viên mạnh hơn | Tài khoản quản trị viên chỉ quản trị viên toàn cục đổi được; nhóm đặc quyền (mang vai trò sản phẩm / trong chính sách) chỉ quản trị viên toàn cục sửa | BUG-094, BUG-095 |
| E | Mật khẩu vượt MFA bằng ghi danh yếu tố mới | Vé ghi bước; ghi danh chỉ cho người chưa có yếu tố, kiểm ở mọi handler | BUG-091 |
| E | Phạm vi cần quản trị viên đồng ý được người dùng tự cấp | Chỉ đồng ý của quản trị viên cấp; phạm vi riêng của sản phẩm không cấp cho ứng dụng tenant | BUG-103 |
| S | Danh tính liên kết cũ / email chưa xác minh từ IdP khách | Liên kết kiểm tên miền hiện tại; `email` chỉ khi `email_verified`; passkey/mật khẩu ứng dụng không dùng cho tên miền liên kết | BUG-083..085 |
| S | Đoán mã một lần song song | Mọi mã (TOTP, thư, khôi phục, khách) giữ chỗ lượt thử trước khi so | BUG-086, BUG-092 |
| I | Dò tài khoản qua thời gian / câu trả lời (mật khẩu ứng dụng, khách, xác thực chuyển tiếp) | Cùng đường, cùng đếm, cùng thời gian; đệm theo thời gian trả lời của tác tử | BUG-102, BUG-116, BUG-118 |
| T | Tác tử Connect đọc thiếu → tắt hàng loạt | Ngưỡng tắt mỗi lượt, đọc rỗng không tắt, mã LDAP khác Success là lỗi | BUG-110 |
| D | Làm cạn giới hạn API nội bộ của sản phẩm bằng token giả | Giới hạn theo ứng dụng đã xác thực, còn lại theo địa chỉ | BUG-098 |
| R | Một sản phẩm gỡ lệnh giữ pháp lý của sản phẩm khác | Lệnh giữ theo sản phẩm, mốc chung là muộn nhất | BUG-099 |
| S | Đoán mật khẩu bằng một phiên bị bỏ quên (trang đổi mật khẩu) | Cùng bộ đếm khoá với trang đăng nhập | BUG-143 |
| E | Thẻ bearer của phiên hỗ trợ/phiên hết hạn vẫn dùng ở `/admin/v1`, `/directory/v1` | Một chỗ kiểm phiên (`SessionService.LoadValidAsync`) cho cookie và bearer | BUG-144 |

## Đợt kiểm bảo mật 2026-12-15 (chỉ dev/test)

Rà từng kiểu tấn công, kiểu nào chỉ "mã có vẻ đúng" thì thêm phép thử. Kết quả: hai lỗi thật (BUG-143, BUG-144, mỗi lỗi có phép thử đỏ trước khi
sửa), phần còn lại mã đã đúng và nay có phép thử canh:

| Nhóm | Kiểu tấn công | Phép thử |
|---|---|---|
| Thẻ | Khoá lạ cùng `kid`, `jku`/`x5u`/`jwk` trỏ khoá kẻ tấn công, `alg=none`, HS256 khoá bằng khoá công khai, hết hạn, chưa tới `nbf`, sai `iss`/`aud`, thẻ id dùng làm thẻ truy cập, đổi `tid`/`sid` — ở chính API của BlueID (`/admin/v1`, `/directory/v1`) | `Contract123Tests.BlueIDs_own_apis_refuse_forged_tokens` |
| Thẻ | Phiên hết hạn, phiếu hỗ trợ hết, người vận hành bị khoá | `Contract123Tests.Bearer_tokens_stop_at_once_when_their_session_no_longer_holds` |
| Thẻ | Dùng lại refresh token, người dùng bị khoá/xoá, tenant khác | Có từ trước: `Phase2NegativeTests`, `Phase2SessionTests`, `Phase1Tests`, `Phase4Tests` |
| Giao thức | Mã không có `code_verifier`, client khác, `redirect_uri` khác | `SecuritySweepTests.A_code_is_redeemed_only_with_its_verifier_by_its_client_at_its_redirect` |
| Giao thức | Chuyển hướng mở sau đăng nhập (`https://`, `//`, `/\`, `\\`, `https:`, `javascript:`, vòng `/login`), xuống dòng trong địa chỉ về | `SecuritySweepTests.Return_urls_that_leave_BlueID_end_at_the_portal`, `A_line_break_in_a_return_url_never_becomes_a_header` |
| Giao thức | CSRF: POST trang không có mã chống giả mạo, trang tắt kiểm | `SecuritySweepTests.A_page_post_without_its_anti_forgery_token_is_refused`, `No_page_or_controller_turns_the_anti_forgery_check_off` |
| Giao thức | Nhúng khung (trang lỗi, 404, authorize sai, trang API) | `SecuritySweepTests.Pages_and_errors_of_the_sign_in_host_cannot_be_framed`, `Errors_of_the_api_host_cannot_be_framed_either` |
| Giao thức | Cố định phiên | `SecuritySweepTests.Every_sign_in_gives_a_new_session_and_cookie_even_in_a_browser_that_had_one` |
| Đoán | Mọi trang nhận mật khẩu hoặc mã (gồm mã thiết bị, lời mời, đổi tổ chức — nay thêm giới hạn) qua bộ giới hạn đăng nhập | `SecuritySweepTests.Every_page_that_takes_a_password_or_a_code_is_rate_limited` |
| Đầu vào | JSON lồng 5 000 tầng, 300 tầng object, chuỗi 2 MB, JSON hỏng, NUL/ký tự điều khiển, nửa cặp surrogate, sai kiểu, XML có DTD/thực thể ngoài | `SecuritySweepTests.Hostile_bodies_never_cause_server_errors` |

Chấp nhận, ghi lại: `GET /switch?tenant=` đổi phiên đang dùng sang phiên khách của **chính người đó** (hoặc gửi mã tới địa chỉ được mời của chính
họ) khi được mở từ trang khác — sản phẩm dùng đúng liên kết này để chuyển tổ chức (docs/05), không mở thêm quyền nào; đổi sang POST sẽ vỡ
liên kết của sản phẩm.

## Còn lại (theo dõi)

1. **6.4.x** HSM phần cứng: BlueID không nói chuyện thẳng với HSM; ai cần thì để Vault/OpenBao giữ khoá chủ (D48) và niêm phong Vault bằng HSM.
