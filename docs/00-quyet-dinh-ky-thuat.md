# 00 — Quyết định kỹ thuật (Technical decisions)

Mỗi quyết định ghi: **bối cảnh → quyết định → bằng chứng → hệ quả**. Theo đặc tả (mục 0, nguyên tắc 6), kỹ sư chính
tự quyết định ở các điểm cần chọn, theo hướng an toàn hơn, ghi lại ở đây và làm tiếp.

Ngày lập: 2026-11-25 (Phase 0).

---

## D1. Băm mật khẩu: PBKDF2-HMAC-SHA512 (phương án a)

**Bối cảnh.** Đặc tả mục 1: .NET chưa có Argon2; chọn (a) PBKDF2 có sẵn trong BCL hoặc (b) thư viện Argon2id đã kiểm
toán; mặc định đề xuất (a).

**Quyết định.** (a). `Rfc2898DeriveBytes.Pbkdf2` (BCL), HMAC-SHA512, **210 000 vòng** (OWASP Password Storage Cheat
Sheet, mức hiện hành cho PBKDF2-HMAC-SHA512), muối ngẫu nhiên 16 byte, đầu ra 64 byte. Định dạng chuỗi có tiền tố thuật
toán (kiểu PHC):

```
$pbkdf2-sha512$i=210000$<muối base64 không đệm>$<băm base64 không đệm>
```

- Kiểm bằng `CryptographicOperations.FixedTimeEquals`.
- Đọc lại tham số từ chuỗi khi kiểm → tăng số vòng về sau không làm hỏng mật khẩu cũ; số vòng thấp hơn mức hiện hành →
  `SuccessRehashNeeded` → băm lại ở lần đăng nhập thành công (đặc tả 6.1).
- Chặn chuỗi bất thường từ CSDL bị sửa: số vòng ngoài khoảng [100 000; 5 000 000], muối/băm sai độ dài → coi là sai mật
  khẩu (không đốt CPU, không ném lỗi ra ngoài).
- Cắm vào ASP.NET Core Identity qua `IPasswordHasher<User>` (một lớp).

**Nhập người dùng từ BlueMail** (hợp đồng mục 13): BlueMail đang lưu `$argon2id$v=19$m=19456,t=2,p=1$…` qua
Konscious.Security.Cryptography.Argon2. Quyết định: công cụ chuyển đổi (Phase 5) nhận chuỗi này nguyên dạng; bộ kiểm có
**một nhánh chỉ-kiểm** cho tiền tố `$argon2id$` dùng đúng thư viện BlueMail đang dùng (MIT, đã ghi ở docs/09 của
BlueMail), luôn trả `SuccessRehashNeeded` để đổi sang PBKDF2 ngay lần đăng nhập đầu. Không băm mới bằng Argon2. Khi không
còn chuỗi `$argon2id$` nào trong CSDL thì gỡ nhánh và gói (phép thử kiểm số dòng còn lại trước khi gỡ).

**Hệ quả.** Không thêm thư viện mật mã ngoài cho đường chính. PBKDF2 kém chống GPU hơn Argon2id → bù bằng danh sách mật
khẩu phổ biến/đã lộ, độ dài tối thiểu 12, giới hạn dò (đặc tả 6.1).

## D2. Ghim phiên bản

| Thành phần | Phiên bản | Ghi chú |
|---|---|---|
| .NET SDK / runtime | 10.0.405 / 10.0 | |
| ASP.NET Core Identity, EF Core | 10.0.16 | Cùng BlueMail; dòng 11.0 là của .NET 11 |
| Npgsql.EntityFrameworkCore.PostgreSQL | 10.0.4 | |
| OpenIddict | 7.9.0 | Bản ổn định mới nhất (NuGet, 2026-11-25) |
| MediatR | 12.5.0 | Theo đặc tả |
| FluentAssertions | 7.2.0 | Theo đặc tả (bản cuối giấy phép Apache-2.0) |
| PostgreSQL | 16.16 (alpine) | |
| Valkey | 8.1.12 | |
| Caddy | 2.10.2 | |

Mọi gói NuGet/npm phải có trong `docs/09` (phép thử kiểm từ Phase 1).

## Z1. Mạng dev (`deploy/docker-compose.dev.yml`)

**Bối cảnh.** Máy dev đã có nhiều dự án Docker (172.17–31/16, 192.168.x/20, BlueMail 10.77.0.0/24).

**Quyết định.** Mạng `10.78.0.0/24`, project `blueid-dev`. Tiến trình BlueID chạy trên máy (`scripts/dev-run.sh`),
Caddy đứng trước cấp TLS.

| IP | Dịch vụ | Cổng trên máy (chỉ 127.0.0.1) |
|---|---|---|
| 10.78.0.10 | PostgreSQL 16.16 (`citext`, `pg_trgm`) | 54432 |
| 10.78.0.12 | Valkey 8.1.12 | 54379 |
| 10.78.0.13 | Mailpit 1.30.0 (máy nhận thư dev) | UI 54025, SMTP 54026 |
| 10.78.0.20 | Caddy 2.10.2 — `id.blue.test`, `sample.blue.test` | 54443 |
| 10.78.0.30 | Keycloak 26.4.7, realm `doitac` (`idp.doitac.test`) — **chỉ kiểm thử** | 54080 |
| 10.78.0.31 | OpenLDAP (osixia 1.5.0), `dc=doitac,dc=test` — **chỉ kiểm thử** | 54389 |
| 10.78.0.40–42 | Bộ kiểm thử tuân thủ OpenID (mongo, server, nginx) — **chỉ kiểm thử** | 8443 |

**Issuer dev = `https://id.blue.test:54443`.** Caddy nghe đúng cổng 54443 cả trong container lẫn trên máy, và có
alias mạng `id.blue.test`, nên **cùng một URL** dùng được từ trình duyệt trên máy (thêm dòng hosts
`127.0.0.1 id.blue.test sample.blue.test idp.doitac.test`) và từ bộ kiểm thử tuân thủ trong mạng Docker. Cổng 443 của
máy dev đã bị dự án khác chiếm, nên không dùng 443.

**Bằng chứng (2026-11-25).** `sh scripts/dev-phase0-check.sh` → `PHASE 0 CHECK: PASS` (11/11 mục, kể cả 10 000
người dùng LDAP và đủ 5 kế hoạch kiểm thử của OpenID).

## Z2. Bộ kiểm thử tuân thủ OpenID

**Quyết định.** Dùng image dựng sẵn của OpenID Foundation `registry.gitlab.com/openid/conformance-suite:release-v5.3.4`
và `…/nginx:release-v5.3.4` (ghim theo thẻ phát hành, không build Java). Bản 5.3.5 ra ngày 2026-11-24 — chọn 5.3.4 vì đã
có một tháng; nâng có chủ đích. MongoDB **6.0.13** đúng như compose gốc: bộ kiểm thử tự đặt FCV 6.0, chạy trên mongo 7
thì dừng lúc khởi động (docs/08 BUG-002). Kịch bản chạy kế hoạch (`scripts/run-test-plan.py` của bộ kiểm thử) lấy từ bản
sao `.cache/conformance-suite` cùng thẻ (không commit).

Kế hoạch dùng ở Phase 2 (đặc tả mục 7): `oidcc-basic-certification-test-plan`, `oidcc-config-certification-test-plan`,
`oidcc-formpost-basic-certification-test-plan`, `oidcc-rp-initiated-logout-certification-test-plan`,
`oidcc-backchannel-rp-initiated-logout-certification-test-plan`.

## Z3. IdP đối chứng: Keycloak 26.4.7

Realm `doitac` (nhập từ `deploy/keycloak/realm-doitac.json`): 3 người dùng tên nhiều nước, máy khách OIDC `blueid`
(bí mật, PKCE S256, redirect `https://id.blue.test:54443/federation/oidc/callback`), máy khách SAML với entityID
`https://id.blue.test:54443/federation/saml/metadata`, ACS `…/federation/saml/acs`, ký assertion + response RSA-SHA256.
Chỉ dùng trong kiểm thử (đặc tả mục 9). Đường dẫn `federation/*` là cam kết với Phase 9.

## Z4. Thư mục khách: OpenLDAP (osixia/openldap 1.5.0)

Image cũ (2021) nhưng là bản phổ biến nhất có bootstrap LDIF; chỉ dùng kiểm thử. Dữ liệu sinh bằng
`scripts/dev-gen-ldap.py` (seed cố định → chạy lại cho cùng dữ liệu, cần cho nghiệm thu Phase 10 "chạy lại không trùng"):
`BID_LDAP_USERS` (mặc định 10 000) người `inetOrgPerson` tên nhiều nước, 8 nhóm `groupOfNames` theo phòng ban. Giá trị
ngoài ASCII mã hoá base64 trong LDIF (RFC 2849). Tệp sinh ra không commit.

## Z5. Máy nhận thư dev: Mailpit 1.30.0

Nhận SMTP mọi địa chỉ (không gửi ra ngoài), API `GET /api/v1/search` để phép thử đọc thư đặt lại mật khẩu/lời mời.

## D8. Biên bản duyệt hợp đồng tích hợp 1.0

**Bối cảnh.** Đặc tả Phase 0 (đã sửa theo yêu cầu chủ sản phẩm ngày 2026-11-25: "bạn tự duyệt luôn, sửa spec lại"):
kỹ sư chính tự duyệt `docs/05`, ghi biên bản ở đây.

**Duyệt ngày 2026-11-25, người duyệt: kỹ sư chính (Claude).** Danh mục đã đối chiếu:

| Mục | Kết quả |
|---|---|
| Đủ claims của đặc tả 2.3 (`sub`, `tid`, `sid`, hồ sơ, `acct`, `home_tid`, `amr/acr/auth_time`, `roles`, `scp`, `lic`, `groups/hasgroups` ngưỡng 200, `xms_cc`, `client_id/azp`, `idtyp`) | Đủ; thêm `hour_cycle` (đặc tả 6.7 yêu cầu mọi sản phẩm cùng cài đặt 12/24 giờ) và `ver` |
| Đủ 19 loại sự kiện của đặc tả 2.4 | Đủ, định danh `urn:blueid:event:<loại>:v1` |
| SET đúng RFC 8417; đẩy RFC 8935 (202, lỗi 400 dạng `err`); kéo RFC 8936 | Đúng |
| Thứ tự trong từng đối tượng, chống trùng `jti` | `bid_seq` theo đối tượng + `jti` |
| Thách thức lại (`insufficient_claims`) có định dạng cụ thể | Có (7.6) |
| Back-Channel Logout 1.0: logout token đúng chuẩn | Có `events` đúng URI, không `nonce` |
| RFC 8707: một thẻ một `aud` | Có; phạm vi không tiền tố + `resource` bắt buộc |
| Điều cấm của đặc tả mục 3 (implicit, hybrid front-channel, ROPC, PKCE plain) có mã lỗi | Có (mục 4) |
| API danh bạ: delta, lọc, chọn trường, con trỏ, sắp có khoá duy nhất cuối, đếm cùng tập dòng (bài học 9) | Có (mục 8) |
| API nội bộ: kiểm mật khẩu ứng dụng, tra theo địa chỉ, trạng thái phiên | Có (mục 10); cùng kiểm tra như đăng nhập web (bài học 8) |
| Chính sách phiên bản: chỉ thêm, bỏ qua thứ không biết, chu kỳ báo trước | Có (mục 1; `Deprecation`/`Sunset`, 12 tháng) |
| **Tương thích BlueMail hiện tại** (đọc `D:\Source\BlueMail`: docs/00 D3, D25; docs/05 "BlueID (OIDC)"; `OidcController`) | Giữ nguyên đường dẫn `/connect/*`; bảng chuyển claim `bm_tenant→tid`, `bm_sid→sid`; bỏ `bm_stamp` thay bằng sự kiện; giữ Guid người dùng làm `sub`; mật khẩu ứng dụng chuyển sang API nội bộ; Argon2id cũ kiểm được (D1). Thay đổi bắt buộc phía BlueMail: gửi `resource`, kiểm `aud` mới, nhận SET |

Những điểm cố ý **không** có trong 1.0 (thêm được về sau mà không phá vỡ): claim nhóm theo tên (chỉ có mã), sự kiện
`org_unit.*`, webhook không ký.

**Hệ quả.** Từ Phase 1, mọi thay đổi claims/sự kiện/API phải sửa `docs/05`, tăng MINOR, thêm dòng mục 14 và phép thử
hợp đồng.

## D9. Bí mật dev nằm trong git

`deploy/.env.dev`, mật khẩu Keycloak/LDAP/người dùng mẫu, `BID_MASTER_KEY` dev: cố ý commit (chỉ dùng cho tên miền
`.test`, mạng dev). Repo GitHub `minhhung19872002/BlueID` để **public** → bí mật production **không bao giờ** nằm trong
repo; production đọc từ biến môi trường của máy chủ (`docs/04`).

## D10. ASP.NET Core Identity: dùng bộ băm, không dùng `UserManager`

**Bối cảnh.** Đặc tả: người dùng/mật khẩu trên ASP.NET Core Identity; nhưng mọi ghi danh bạ phải qua **một**
`IDirectoryWriter` (mục 11) và mật khẩu nằm ở `auth.passwords` (mục 4, có lịch sử). `UserManager` + store EF của Identity
ghi thẳng vào bảng người dùng (và bảng `AspNet*`), đi vòng qua cả hai luật.

**Quyết định.** Dùng các abstraction của Identity — `IPasswordHasher<User>` (cài bằng `Pbkdf2PasswordHasher`, D1) và
`PasswordVerificationResult` (kể cả `SuccessRehashNeeded`) — trong `PasswordService`; người dùng là entity riêng
`directory.users`. Không có bảng `AspNet*`. Cookie phiên là cookie authentication của ASP.NET Core (D11).

**Hệ quả.** Đổi mật khẩu đi qua `IDirectoryWriter.ChangePasswordAsync` (thu hồi mọi phiên, đổi security stamp, sự kiện
`user.credentials_changed` trong cùng giao dịch). Phase 3 thêm lịch sử N mật khẩu và danh sách mật khẩu lộ vào
`PasswordService.Validate`.

## D11. Phiên trình duyệt của BlueID và cổng tài khoản/quản trị

- Cookie `__Host-bid_session` (dev HTTP: `bid_session`): `Secure; HttpOnly; SameSite=Lax; Path=/`, nội dung bảo vệ bằng
  Data Protection, vòng khoá chung trong `auth.data_protection_keys` (Web và Api cùng đọc; nhiều nút dùng chung).
- **Mỗi yêu cầu** kiểm lại dòng `auth.sessions` (chưa thu hồi, chưa hết hạn), trạng thái người dùng, trạng thái tenant và
  security stamp: khoá tài khoản/thu hồi phiên có tác dụng ngay với trang của chính BlueID (phép thử
  `Disabled_user_cannot_sign_in_and_loses_open_sessions_at_once`). Một truy vấn có chỉ mục; chưa cần bộ đệm.
- Portal (React) là ứng dụng first-party **cùng origin** với BlueID (Caddy chia đường dẫn: `/me/v1`, `/admin/v1`,
  `/directory`, `/internal/v1`, `/scim` → Api; còn lại → Web), nên dùng thẳng cookie phiên — đúng mô hình BFF, trình
  duyệt không cầm thẻ. Chống CSRF cho API: mọi lệnh ghi phải có tiêu đề `X-BlueID-CSRF` (biểu mẫu chéo trang không đặt
  được; script khác origin cần pre-flight CORS mà BlueID không cho) cộng `SameSite=Lax`. Trang Razor dùng anti-forgery
  token chuẩn.
- CSP portal: Ant Design chèn `<style>` lúc chạy → `index.html` của portal được phục vụ kèm **nonce ngẫu nhiên mỗi phản
  hồi** và `style-src 'self' 'nonce-…'` chỉ cho phản hồi đó; không bao giờ `'unsafe-inline'` (BUG-005).

## D12. Chống dò mật khẩu ở Phase 1

- Khoá mềm theo cặp **(tài khoản, IP)**: 5 lần sai đầu miễn phí, sau đó trễ 2^(n−5) giây, tối đa 15 phút; bộ đếm tăng
  nguyên tử ở CSDL (`INSERT … ON CONFLICT … RETURNING`, phép thử 6 lần sai song song). Kẻ dò từ IP khác **không** khoá được
  chủ tài khoản (phép thử `Parallel_wrong_passwords_are_all_counted`).
- Giới hạn theo IP: 30 lượt POST trang đăng nhập/phút (`RateLimiter`).
- Thời gian trả lời: mọi nhánh tốn đúng một lần PBKDF2 và có sàn 400 ms (`SignInService.MinimumDuration`), nên truy vấn
  phụ của nhánh "có tài khoản" không lộ ra; trang trả lời giống hệt nhau (phép thử so sánh HTML).
- Phase 3 bổ sung: phát hiện dò hàng loạt nhiều tài khoản từ một IP → thử thách thêm; giới hạn theo tài khoản trên mọi IP.

## D13. Enum, chỉ mục và dữ liệu mẫu

- Enum lưu dạng SNAKE_UPPER (`ACTIVE`, `LDAP_SYNC`) — cùng chữ với đặc tả mục 4 và API.
- Chỉ mục duy nhất đặt tên tường minh (`ux_…`) và luôn có `WHERE deleted_at IS NULL`; tên tự sinh của EF có thể vượt 63
  ký tự của PostgreSQL. `DirectoryWriter` đổi vi phạm duy nhất thành mã lỗi ổn định theo tên chỉ mục.
- Dữ liệu mẫu (`BID_SEED_SAMPLE_DATA=true`): tenant nền tảng (`admin@<BID_PLATFORM_DOMAIN>`, buộc đổi mật khẩu lần đầu),
  `bluemail.test` (en, 40 người) và `acme.test` (vi, 45 người), tên nhiều nước, phòng ban + quản lý, một người bị khoá;
  quản trị viên `admin@bluemail.test`, `admin@acme.test`.

## Bằng chứng Phase 1 (2026-11-25)

- `dotnet test BlueID.slnx`: 32 unit + 19 tích hợp (PostgreSQL 16 thật qua Testcontainers) xanh; `npx vitest run` 3 xanh.
- `python scripts/dev-smoke-login.py` (tiến trình dev) và `python scripts/dev-smoke-login.py https://localhost:58443`
  (image `blueid/server` + `deploy/docker-compose.yml` chạy thật, project `blueid-trial`): **PASS 11/11**, có HSTS, cookie
  `__Host-`. Ảnh chụp Playwright 1366×768 và 375×812: không cuộn ngang.

## D14. PKCE bắt buộc và bộ kiểm thử tuân thủ OpenID (quyết định trước Phase 2)

**Bối cảnh.** Đặc tả mục 0 (nguyên tắc 4) và mục 3: PKCE bắt buộc cho **mọi** máy khách, kể cả máy khách bí mật. Đặc tả
mục 7 và 10: phải **qua** bộ kiểm thử tuân thủ OpenID (Basic OP, Config OP, Form Post OP, RP-Initiated Logout,
Back-Channel Logout). Đọc mã nguồn bộ kiểm thử `release-v5.3.4` (`.cache/conformance-suite`): các bài OIDCC chuẩn
**không gửi** `code_challenge`; chỉ bài `oidcc-ensure-request-with-valid-pkce-succeeds` (`OIDCCEnsureRequestWithValidPkceSucceeds.java`)
gửi PKCE. Bắt PKCE với máy khách của bộ kiểm thử thì gần như mọi bài của hồ sơ Basic/Form Post trượt ở bước authorize.

**Quyết định.** PKCE `S256` vẫn bắt buộc cho mọi máy khách thật. Thêm một ngoại lệ hẹp, có canh:

- Ứng dụng có cờ `conformance_test_client = true` thì không bị bắt PKCE (nhưng gửi PKCE thì vẫn được kiểm đúng, và
  `plain` vẫn bị từ chối).
- Cờ này **chỉ tạo được** khi tiến trình chạy với `BID_CONFORMANCE_MODE=true` (chỉ có trong `deploy/.env.dev` và CI),
  chỉ cho ứng dụng thuộc tenant riêng `conformance` do kịch bản kiểm thử tạo; production không đặt biến này nên không có
  đường nào tạo ra cờ. Khi khởi động mà không có `BID_CONFORMANCE_MODE=true`, mọi ứng dụng mang cờ bị **tắt** (ghi log
  cảnh báo, ghi kiểm toán) — một bản sao CSDL dev lọt sang production cũng không mở được lỗ.
- Mọi phần còn lại của cấu hình khi chạy bộ kiểm thử giống hệt production (cùng image, cùng mã, cùng thời hạn thẻ).

**Bằng chứng phải có ở Phase 2.** (1) Bộ kiểm thử qua cả 5 hồ sơ; (2) phép thử âm: máy khách thường thiếu PKCE →
`invalid_request`, `plain` → `invalid_request` (kể cả với máy khách của bộ kiểm thử); (3) phép thử: khởi động không có
`BID_CONFORMANCE_MODE` thì ứng dụng mang cờ bị tắt; (4) phép thử: API quản trị không đặt được cờ.

**Hệ quả.** Chứng nhận/đối chứng là của đúng mã và cấu hình chạy thật, chỉ khác yêu cầu PKCE của riêng máy khách kiểm
thử — điều mà chính bộ kiểm thử OpenID coi là tuỳ chọn của OIDC. Ghi rõ trong `docs/07` cạnh kết quả chạy.

## D15. Lõi OAuth/OIDC trên OpenIddict 7.9 (Phase 2)

- **Chế độ passthrough**: OpenIddict kiểm giao thức (client, redirect URI khớp chính xác, PKCE, quyền theo grant/scope/
  resource của client, mã một lần); `OidcController` quyết định người dùng là ai, thẻ ghi gì (`TokenClaims` = hợp đồng
  docs/05 5.3) và có được cấp không (phiên còn sống, người dùng/tenant hoạt động, đồng ý, ứng dụng nhiều tenant).
- **Chỉ bật đúng thứ hợp đồng có**: code + refresh + client credentials; PKCE chỉ `S256` và bắt buộc theo từng client
  (`ft:pkce`, D14); bỏ `client_secret_jwt`, `fragment`; implicit/hybrid/password không bao giờ được bật.
- **Resource Indicators**: tài nguyên nằm trong `apps.resources` (thêm lúc chạy) nên tắt kiểm resource tĩnh của OpenIddict
  (`DisableResourceValidation`); `OidcController.ValidateTargetAsync` kiểm thay: tối đa một resource, resource phải có
  thật, phạm vi phải thuộc đúng resource; quyền `rsrc:` của client vẫn do OpenIddict kiểm.
- **Khoá ký** (`keys.signing_keys`): RSA 3072, khoá riêng mã hoá AES-256-GCM bằng khoá con HKDF của `BID_MASTER_KEY`.
  Vòng đời NEXT → ACTIVE (sau 90 ngày và khi NEXT đã công bố ≥ 48 giờ) → RETIRING (91 ngày, vẫn trong JWKS và vẫn được
  chấp nhận) → RETIRED (xoá khoá riêng). Mỗi nút nạp lại 30 giây/lần; tập khoá đổi thì change token của
  `IOptionsMonitor<OpenIddictServerOptions>` kích hoạt, thẻ mới ký bằng khoá mới ngay, không khởi động lại (bài học 5;
  phép thử `Key_rotation_reaches_tokens_and_jwks_without_a_restart`). Xoay chạy một nút mỗi lần (advisory lock).
  ES256: hợp đồng cho phép; từ Phase 6 chọn theo ứng dụng (D20).
- **Một lần là một lần** (bài học 1): `auth.used_tokens` (khoá chính `kind, value`) cho refresh token (`oi_tkn_id`) và
  `client_id:jti` của client assertion. OpenIddict không nguyên tử ở cả hai (BUG-010, BUG-011). Bên thua khi đổi refresh
  token bị coi là dùng lại: thu hồi cả authorization.
- **Trần 90 ngày** của refresh token tính từ lúc đăng nhập (OpenIddict chỉ có trượt 14 ngày).
- Thẻ người dùng gắn với **phiên BlueID**: mỗi lần đổi mã/làm mới hỏi lại `SessionService.ValidateAsync` (cũng gia hạn phiên),
  nên đăng xuất/khoá/đổi mật khẩu làm refresh token chết ngay.
- **Đăng xuất kênh sau**: `auth.session_clients` ghi ứng dụng nào đã nhận thẻ qua phiên nào; kết thúc phiên (mọi lối:
  đăng xuất, quản trị thu hồi, khoá, đổi mật khẩu) xếp `auth.logout_deliveries` trong cùng giao dịch; bộ gửi lấy hàng bằng
  `FOR UPDATE SKIP LOCKED`, thử lại 1 s → 10 phút trong 72 giờ; 4xx (trừ 408/429) dừng ngay; đổi/gỡ URI huỷ hàng chờ (BUG-017).
- **Đăng xuất do ứng dụng khởi tạo**: chỉ chuyển hướng tới `post_logout_redirect_uri` khi `id_token_hint` hợp lệ (BUG-016).
- **Trang lỗi OAuth**: lỗi mà OpenIddict không gửi về client được (redirect URI sai, thiếu `response_type`…) → trang
  `/oauth-error` có dịch, chỉ hiện mã lỗi; chỉ cho endpoint authorize và end-session (BUG-015). Request object (OIDC Core 6)
  không hỗ trợ: trả `request_not_supported` về client theo `response_mode` của yêu cầu (BUG-014).
- Khoá Data Protection (cookie phiên) mã hoá khi lưu bằng khoá chủ (`MasterKeyXmlEncryptor`).
- Giới hạn trang đăng nhập 300 POST/phút/IP (`BID_SIGNIN_IP_LIMIT_PER_MINUTE`, BUG-012); chống dò chính là khoá mềm theo
  tài khoản (D12).

**Đã bổ sung ở Phase 5 (D19):** dùng lại refresh token còn kết thúc phiên BlueID của chuỗi đó, nên phát
`user.sessions_revoked` (lý do `refresh_token_reuse`) và đăng xuất kênh sau; dùng lại tuần tự bắt bằng handler
`RefreshReuseEvents` chạy ngay trước `ValidateTokenEntry` của OpenIddict, dùng lại song song bắt trong `OidcController`. Chọn ES256 theo client và cổng loopback tuỳ ý của RFC 8252:
Phase 6.

## D16. `client_secret_post` theo từng ứng dụng, mặc định tắt

**Bối cảnh.** Hợp đồng 1.0 không có `client_secret_post`; hồ sơ chứng nhận Basic OP bắt buộc thử cả `client_secret_basic`
lẫn `client_secret_post` (`OIDCCBasicTestPlan.java`: "the certification profile requires that both basic and post are
tested"). **Quyết định.** Bật phương thức ở máy chủ, nhưng `ClientSecretPostGuard` chỉ chấp nhận từ ứng dụng có
`allow_client_secret_post = true` (mặc định `false`; mọi ứng dụng hiện có giữ nguyên hành vi, phép thử
`Client_secret_post_and_wrong_secrets_are_refused`). Bộ kiểm thử dùng máy khách riêng `conformance-post`.
**Hệ quả.** Hợp đồng 1.1 ghi đây là tuỳ chọn theo ứng dụng (chỉ thêm, không phá vỡ).

## D14 (bổ sung Phase 2)

Máy khách kiểm thử: `conformance-1/2` (mọi hồ sơ), `conformance-3/4` (có `backchannel_logout_uri`, chỉ cho hồ sơ
Back-Channel Logout), `conformance-post` (D16). Ở chế độ tuân thủ, HttpClient gửi logout token chấp nhận chứng chỉ tự ký
của bộ kiểm thử (chỉ khi `BID_CONFORMANCE_MODE=true`).

## Bằng chứng Phase 2 (2026-11-25)

Bộ kiểm thử tuân thủ OpenID `release-v5.3.4` chạy với BlueID dev (`sh scripts/conformance/run.sh`), kết quả chi tiết
và lý do từng cảnh báo: `docs/07-giao-thuc.md` mục "Bộ kiểm thử tuân thủ OpenID". `dotnet test`: xem docs/06 Phase 2.

## D17. Xác thực nhiều lớp, chính sách mật khẩu, chống dò (Phase 3)

**TOTP.** RFC 6238 trên HMAC của `System.Security.Cryptography`: SHA-1, 6 chữ số, 30 giây, lệch ±1 bước — đúng bộ tham số
mọi ứng dụng xác thực đọc được từ `otpauth://` (HMAC-SHA1 không bị ảnh hưởng bởi va chạm SHA-1). Bí mật 160 bit, mã hoá
AES-GCM bằng khoá con `mfa-totp` của khoá chủ. Mỗi mã dùng **một lần**: `last_used_step` chỉ tăng, cập nhật nguyên tử
(hai lần dùng song song: một bên thắng). Mã QR: SVG từ `Net.Codecrete.QrCodeGenerator` (MIT, không phụ thuộc; QRCoder bị
loại vì kéo `System.Drawing.Common`, chỉ chạy trên Windows).

**WebAuthn tự viết** (đặc tả 6.1): bộ đọc CBOR chặt (không tag, không float, không độ dài vô định, không khoá trùng, không
byte thừa, sâu ≤ 16), khoá COSE ES256 (P-256, kiểm điểm nằm trên đường cong) và RS256 (≥ 2048 bit). **EdDSA không bật**:
.NET 10 chưa có Ed25519 sẵn (đặc tả chỉ cho phép khi có). Kiểm đủ các bước của WebAuthn L2 7.1/7.2: `type`, challenge (so
thời gian cố định), **origin khớp chính xác** (kể cả cổng), cấm `crossOrigin`, băm RP ID, cờ UP/UV/BE/BS, dữ liệu credential,
attestation `none` và `packed` (tự chứng hoặc `x5c` kèm yêu cầu chứng chỉ 8.2.1, AAGUID khớp). RP ID = host của issuer.
Challenge nằm trong trạng thái ký + mã hoá (Data Protection, 5 phút), dùng một lần (`auth.used_tokens` loại `webauthn`).
Bộ đếm chữ ký chỉ tăng (cập nhật nguyên tử); lùi → từ chối (khoá bị nhân bản). Đăng ký luôn xin khoá **discoverable + UV**
nên mọi khoá đăng ký đều đăng nhập không mật khẩu được. Chính sách `PACKED` đòi attestation đầy đủ có `x5c` kiểm được;
**không** có kho gốc tin cậy (FIDO MDS cần mạng) — ghi rõ ở đây; danh sách AAGUID cho phép: D31.

**amr/acr** (hợp đồng 1.2 mục 5.3.1): mật khẩu `pwd`; TOTP, mã thư, mã khôi phục `otp`; khoá `hwk` (+`user` khi UV); `mfa`
khi có hai loại yếu tố hoặc khoá có UV. `acr`: `phr` khi có `hwk`+`mfa`, `mfa`, còn lại `1fa`. `acr_values` ở authorize:
phiên thấp hơn → đăng nhập lại ở mức đó; thẻ luôn mang `acr` thật (không vòng lặp, ứng dụng tự kiểm). "Nhớ thiết bị" cho
phiên `pwd`/`1fa` — trung thực; ứng dụng cần MFA dùng `acr_values`.

**Mã qua thư** chỉ khi chính sách tenant cho; gửi tới địa chỉ người dùng đăng ký (đã xác minh bằng mã), không phải mặc
định hộp thư chính — vì hộp thư chính thường nằm ở BlueMail, mà BlueMail đăng nhập bằng BlueID. Mã 6 số, HMAC-SHA256 (khoá
con `email-otp`, gắn `user_id`) khi lưu, 10 phút, tối đa 5 lần thử mỗi mã, gửi lại ≥ 30 giây, ≤ 5 mã/giờ. **Mã khôi phục**:
10 mã ~50 bit, HMAC khi lưu, dùng một lần (UPDATE nguyên tử); tạo tự động cùng phương thức thứ hai đầu tiên, xoá cùng
phương thức cuối cùng; không tính là "phương thức".

**Thử sai bước hai**: theo tài khoản trên mọi IP (`mfa:u:<id>`), 5 lần miễn phí rồi trễ như mật khẩu (D12). Người tới bước
này đã biết mật khẩu.

**Chống dò bổ sung (hoàn tất D12).** (1) Theo tài khoản trên mọi IP, **chỉ tính thiết bị lạ**: 20 lần sai miễn phí rồi trễ
2^(n−20) giây tới 15 phút; trình duyệt đã từng đăng nhập thành công (cookie thiết bị `__Host-bid_device`, 400 ngày, chỉ lưu
SHA-256) không bao giờ bị người lạ khoá. (2) IP sai trên ≥ 10 tài khoản khác nhau trong 15 phút là IP đáng ngờ: mật khẩu
đúng từ IP đó **không đủ** — người có MFA làm bước hai như thường (không được "nhớ thiết bị"), người chưa có MFA nhận **mã
qua thư chính** ("thử thách thêm" không cần JavaScript hay CAPTCHA bên ngoài).

**Chính sách mật khẩu** (`policy.password_policies`, thiếu dòng = mặc định): tối thiểu 12 (sàn 8), số loại ký tự (mặc
định 0 — NIST 800-63B), **danh sách mật khẩu phổ biến/đã lộ đóng gói** (NCSC 100k qua SecLists, MIT; ≥ 8 ký tự; cả dạng
"từ trong danh sách + số/ký hiệu"), không chứa tên đăng nhập/tên (phần ≥ 4 ký tự), lịch sử 5, tuổi tối đa (mặc định không).
Áp dụng ở mọi nơi đặt mật khẩu (tạo người, đổi, đặt lại). Mật khẩu quá tuổi → buộc đổi ở lần đăng nhập sau.
**Chính sách MFA** (`policy.mfa_policies`): bắt buộc (đăng ký ngay sau mật khẩu), cho phép mã thư, số ngày nhớ thiết bị
(0 = tắt, tắt là xoá mọi "nhớ" ngay — bài học 5), attestation `none|packed`. API `/admin/v1/policies/{password,mfa}`,
quyền mới `policies.read|write`.

**Quên mật khẩu.** Trả lời giống hệt, sàn 400 ms; liên kết 256 bit (chỉ lưu SHA-256), 30 phút, một lần, ≤ 3/giờ, tới địa
chỉ mã thư đã đăng ký hoặc địa chỉ chính. Người có TOTP/passkey phải qua thêm yếu tố đó (hoặc mã khôi phục): hộp thư một
mình không chiếm được tài khoản. Đặt xong: mọi phiên kết thúc (`ChangePasswordAsync`), xoá khoá mềm, không tự đăng nhập.

**Đổi phương thức cần đăng nhập gần đây** (30 phút, theo thời điểm tạo phiên): cookie bị đánh cắp không đủ để thêm
authenticator của kẻ trộm hay gỡ của chủ; portal đưa qua `/login?fresh=true`.

**Thư hệ thống.** `auth.mail_messages` (ghi trong giao dịch của thay đổi), nội dung mã hoá khoá con `mail-outbox`, xoá sau khi
gửi; `MailSender` (dịch vụ nền của Web, `FOR UPDATE SKIP LOCKED`, thử lại lùi dần: D164). SMTP bằng `System.Net.Mail`
(STARTTLS, SMTPUTF8) — **không dùng MailKit** vì kéo BouncyCastle (thư viện mật mã ngoài, trái nguyên tắc mục 1); cổng 465
(TLS ngầm) vì thế không hỗ trợ, dùng 587. Hangfire (đặc tả mục 1) chưa cần ở Phase 3; đã quyết ở D30 (không dùng: hàng đợi PostgreSQL của BlueID)
(Phase 5). Thông báo bảo mật: thiết bị mới (không gửi ở lần đăng nhập đầu tiên đời tài khoản), đổi mật khẩu, thêm/bớt
phương thức, dùng mã khôi phục — theo ngôn ngữ, múi giờ, 12/24 giờ của người nhận. "Vị trí mới": D32 (theo mạng, không GeoIP).

**Hệ quả.** Hợp đồng 1.2 (chỉ thêm). Sự kiện `user.credentials_changed` phát `mfa_added`/`mfa_removed`. Thiết lập mới:
`BID_SMTP_HOST`, `BID_SMTP_PORT`, `BID_SMTP_SECURITY` (`starttls`|`none` — `none` chỉ dev/test), `BID_SMTP_USER`,
`BID_SMTP_PASSWORD`, `BID_SMTP_FROM`, `BID_SMTP_FROM_NAME`.

## Bằng chứng Phase 3 (2026-11-28)

- `dotnet test BlueID.slnx`: unit (vector RFC 6238/4226, CBOR theo RFC 8949 phụ lục A + 12 dạng đầu vào lạ, WebAuthn đúng/sai
  từng bước, chính sách mật khẩu) và tích hợp (PostgreSQL thật) — số liệu ở docs/06 Phase 3.
- **Trình xác thực ảo của Chrome** (`python scripts/dev-webauthn-check.py`, Playwright + DevTools `WebAuthn.*`, qua Caddy
  `https://id.blue.test:54443`): đăng ký passkey trong portal, đăng nhập không tên/không mật khẩu (`amr` = hwk, user, mfa),
  bộ đếm tăng, passkey làm bước hai, thư thông báo tới Mailpit qua SMTP — **PASS 9/9**.
- Bộ kiểm thử tuân thủ OpenID chạy lại sau khi đổi luồng đăng nhập: docs/07.

## D18. Danh bạ (Phase 4)

- **Tên miền.** Chỉ tên miền **đã xác minh** là duy nhất toàn hệ thống (`ux_domains_domain` lọc `verified_at IS NOT NULL`);
  khai báo chưa xác minh chỉ duy nhất trong tenant — không ai "giữ chỗ" được tên miền của người khác. Xác minh bằng bản ghi
  TXT `blueid-verify=<32 hex>` ở đỉnh tên miền, tra DNS thật mỗi lần (DnsClient, không đệm; `BID_DNS_SERVERS` tuỳ chọn).
  Phép thử chạy CoreDNS thật. Tên miền mà nhãn trộn hệ chữ (Latin + Kirin…) cần `confirmMixedScript` (đặc tả 0.2).
- **Tên đồng hình** (đặc tả 0.2): "khung" kiểu UTS #39 nhưng **hẹp có chủ ý** — NFKC, chữ thường, chỉ gập chữ khác hệ trông
  như Latin (Kirin а→a, Hy Lạp ο→o…). Không bỏ dấu ("Lê" ≠ "Le" trong tiếng Việt), không gập l/I, rn/m: người thật không bao
  giờ đụng nhau. Tên đăng nhập so toàn hệ thống, tên hiển thị trong tenant; trùng nguyên văn không phải giả mạo.
- **Xoá mềm**: người dùng ẩn khỏi mọi nơi, phiên kết thúc, **địa chỉ vẫn giữ** tới khi xoá hẳn (không ai chiếm địa chỉ của
  người có thể được khôi phục); khôi phục về `ACTIVE`; sau 30 ngày `DeletedUserPurger` (Web, mỗi giờ) xoá hẳn mọi dữ liệu
  mang tên người đó, nhật ký kiểm toán chỉ còn mã. **Giữ pháp lý** (sản phẩm báo đang giữ): D19.
- **Nhóm lồng** tối đa 5 cấp, chống vòng; mọi thay đổi thành viên, giấy phép, nhóm động của một tenant nối tiếp nhau qua
  `pg_advisory_xact_lock` (hai quản trị viên lồng A↔B cùng lúc: đúng một bên thắng — phép thử song song).
- **Nhóm động** dùng ngôn ngữ lọc của API (một cây biểu thức chạy được cả trong SQL lẫn bộ nhớ): tính lại cho một người khi
  thuộc tính/trạng thái/quản lý/đơn vị của họ đổi, cho cả tenant khi luật đổi. Không sửa tay thành viên nhóm động.
- **Giấy phép** = gán trực tiếp + gán cho nhóm mà người đó là **thành viên trực tiếp** (như Entra; nhóm lồng không truyền
  giấy phép). Ghế = số người còn sống giữ SKU; mọi thao tác có thể làm tăng ghế (gán, thêm thành viên, nhóm động, khôi phục)
  kiểm trong khoá tenant và bị từ chối khi vượt (`license_seats_exhausted`) — không ai mất sản phẩm âm thầm, không vượt ghế.
  Giảm số ghế dưới số đang dùng bị từ chối. `user.license_changed` đi tới đúng tài nguyên sở hữu SKU.
- **Vai trò**: vai trò ứng dụng gán cho người, nhóm (bắc cầu) hoặc ứng dụng; claim `roles`/`lic`/`groups` chỉ của tài nguyên
  `aud`, đọc lại mỗi lần làm mới thẻ. "Vai trò quản trị do sản phẩm đăng ký" (MAIL_ADMIN…) thực hiện bằng vai trò ứng dụng của
  tài nguyên (`Mail.Admin`), BlueID không diễn giải quyền của sản phẩm. Vai trò quản trị BlueID gán theo tenant hoặc đơn vị tổ
  chức: theo đơn vị chỉ dùng cho quản trị **người dùng** của cây đơn vị đó (ngoài tầm → 404 như không tồn tại); nhóm, tên
  miền, giấy phép, vai trò cần phạm vi tenant. Tenant không bao giờ mất quản trị viên toàn cục cuối cùng.
- **API danh bạ** kiểm thẻ như một sản phẩm (docs/05 5.2) với khoá từ vòng khoá trong CSDL; thẻ uỷ quyền còn phải có phiên
  sống (thu hồi có tác dụng ngay, bài học 2). Delta không lưu trạng thái: token ký (Data Protection) mang `change_seq` và thời
  điểm, cận trên cố định khi bắt đầu một vòng.
- **Ảnh**: máy chủ không có thư viện ảnh (không giải mã ảnh người dùng gửi lên). Portal cắt vuông và thu nhỏ bằng canvas thành
  48/96/240; máy chủ chỉ đọc header PNG/JPEG để kiểm loại và kích thước thật, ≤ 256 KB mỗi ảnh.
- **CSV**: RFC 4180, `,` hoặc `;`, UTF-8 có BOM khi xuất, chống chèn công thức (ô bắt đầu `= + - @` thêm `'`); mỗi dòng một
  giao dịch, kết quả là danh sách dòng lỗi để sửa tại chỗ. Thao tác hàng loạt tối đa 500 người, kết quả theo từng người.

## Bằng chứng Phase 4 (2026-11-28)

- `dotnet test BlueID.slnx`: 113 unit + 84 tích hợp xanh (PostgreSQL 16 và CoreDNS thật qua Testcontainers); `npx vitest run` 4 xanh.
- Portal (Playwright qua Caddy, 1366×768 và 375×812): trang Người dùng, ngăn chi tiết, Nhóm, Tổ chức, Tài khoản — không cuộn
  ngang, **không còn vi phạm CSP** (BUG-020).
- Bộ kiểm thử tuân thủ OpenID chạy lại: docs/07.

## D19. Sự kiện, thách thức lại, mật khẩu ứng dụng, API nội bộ (Phase 5)

- **Hàng giao**: `events.deliveries` (một dòng cho mỗi sự kiện × tài nguyên nhận) được chèn **trong cùng giao dịch** với
  `events.outbox` (`DirectoryWriter.ChangeAsync`), nên không có khe hở số thứ tự giữa hai bảng và không cần bộ quét outbox.
  Tài nguyên nhận: bật sự kiện, có `eventTypes` khớp (rỗng = mọi loại), cùng tenant hoặc của tenant nền tảng (sản phẩm Blue
  nhận sự kiện của mọi tenant). `jti` cố định theo dòng giao: gửi lại vẫn cùng `jti`, bên nhận chống trùng được.
- **Bộ đẩy** (`EventPusher`, chỉ nút Web): nhịp 200 ms, lấy lô 50 bằng `FOR UPDATE SKIP LOCKED` và chỉ lấy dòng không có
  dòng `PENDING` nào **trước nó của cùng đối tượng** cho cùng tài nguyên → thứ tự trong từng đối tượng, song song giữa các
  đối tượng, nhiều nút chạy cùng lúc an toàn. 2xx = giao; 400/401/403/404 = bên nhận từ chối SET này, không gửi lại
  (`FAILED` ngay); còn lại thử lại 1 s → 10 phút, tôn trọng `Retry-After`, tới 72 giờ. `FAILED` không chặn sự kiện sau của
  đối tượng (đã báo là không giao được). Báo quản trị viên nền tảng qua thư `event_delivery_failing`, tối đa 1 thư/giờ/tài
  nguyên (`apps.resources.last_failure_notice_at`, đặt bằng UPDATE có điều kiện → một nút gửi).
- **Bearer của endpoint nhận** mã hoá bằng khoá chủ (mục đích `event-auth`), không bao giờ lưu rõ.
- **Kéo (RFC 8936)** ở Web (`/events/v1/poll`): xác thực bằng thẻ client credentials có `events.poll` của ứng dụng gắn tài
  nguyên (`apps.applications.resource_id`) — an toàn hơn để "phạm vi ngầm": ứng dụng phải được cấp rõ phạm vi. `ack` đóng
  dòng giao (đẩy sẽ không gửi lại), `setErrs` đánh `FAILED`.
- **Thách thức lại**: `claims.access_token.nbf.value` > thời điểm bắt đầu phiên → bắt đăng nhập lại (cùng nhánh với
  `max_age`); `xms_cc` chỉ phát khi máy khách khai `cp1`, giữ qua các lần làm mới (đọc từ principal đã lưu).
- **Mật khẩu ứng dụng**: 16 chữ cái thường ngẫu nhiên (~75 bit), lưu HMAC-SHA256 với khoá từ khoá chủ (mục đích
  `app-passwords`) gắn `user_id` — không cần PBKDF2 vì đủ entropy, và kiểm nhanh cho máy chủ thư; so bằng
  `FixedTimeEquals` trên mọi ứng viên. Gắn một tài nguyên; tối đa 20; đổi mật khẩu thu hồi hết. Chống dò: khoá mềm theo
  (tài khoản, IP) sau 5 lần sai và theo tài khoản sau 20 lần, dùng chung bảng `auth.lockouts` và thang chờ của đăng nhập web.
  Tài khoản/tenant không hoạt động → `invalid` (không lộ lý do); chính sách tắt → `disabled_by_policy` (chỉ khi mật khẩu
  đúng, để không thành kênh dò).
- **`/internal/v1`** (Api): người gọi phải là ứng dụng first-party gắn tài nguyên; câu trả lời chỉ liên quan tới tài nguyên
  đó (mật khẩu ứng dụng). Giới hạn 6000/phút mỗi `client_id` (khoá phân vùng đọc từ JWT chưa kiểm, chỉ để chia ngăn; thẻ được
  kiểm đầy đủ sau đó).
- **Giữ pháp lý**: `users.legal_hold_until`, do sản phẩm đặt qua `PUT /internal/v1/users/{sub}/legal-hold`. Xoá hẳn khi
  đang giữ: xoá mọi thứ xác thực và cá nhân, giữ dòng người dùng đã làm trống (`user.purged_minimal`), không khôi phục được;
  `DeletedUserPurger` xoá nốt khi hết hạn giữ.
- **`BlueID.AspNetCore`** không tham chiếu mã nào của BlueID (chỉ hợp đồng): kiểm thẻ theo 5.2 bằng JwtBearer + JWKS,
  `[RequireScope/Role/License]` và `RequireBlueId()` cho minimal API, bộ nhận SET (kiểm chữ ký/`typ`/`iss`/`aud`, một sự
  kiện, chống trùng `jti` 7 ngày, bỏ `bid_seq` cũ, xử lý tuần tự), đệm thu hồi theo 7.5 và lỗi 7.6, máy khách thẻ
  (`private_key_jwt`, đệm tới trước hạn 60 s), danh bạ có delta, kiểm mật khẩu ứng dụng, bộ kéo tuỳ chọn. Handler của sản
  phẩm lỗi → không đánh dấu đã xử lý → bên nhận trả lỗi, BlueID gửi lại. Mặc định lưu trong bộ nhớ (một nút); nhiều nút thì
  thay `IBlueIdRevocations`/`IBlueIdEventStore`.
- **`@blueid/client`** (`clients/js`, không phụ thuộc gói nào): PKCE S256, `state`/`nonce`/`iss` được kiểm, làm mới một
  lần cho nhiều lời gọi song song (BlueID xoay refresh token, hai lần làm mới song song là dùng lại → mất chuỗi), luôn khai
  `cp1`, `insufficient_claims` → đăng nhập lại với `claims` của API. Thẻ chỉ giữ trong bộ nhớ; chỉ dữ liệu của lượt đăng nhập
  đang dở (verifier, state, nonce) nằm trong `sessionStorage`.
- **Mẫu BFF** = `samples/SampleProduct` (máy chủ giữ thẻ, trình duyệt chỉ có cookie); hướng dẫn: `docs/11-huong-dan-tich-hop.md`.
- Discovery vẫn báo `claims_parameter_supported: false`: BlueID chỉ dùng `access_token.nbf` và `access_token.xms_cc` của
  tham số `claims` (docs/05 7.6), không trả claim theo yêu cầu kiểu OIDC Core 5.5; báo `true` sẽ hứa nhiều hơn điều làm được.
- Token Exchange (và `IBlueIdTokenExchange` của gói) theo kế hoạch ở Phase 6.

## Bằng chứng Phase 5 (2026-11-29)

- `dotnet test BlueID.slnx`: 117 unit + 96 tích hợp xanh; `cd web && npx vitest run` 4 xanh; `cd clients/js && npx vitest run` 7 xanh.
- `python scripts/dev-events-check.py` (Chromium qua Caddy, dev web/api/sample): đăng nhập ứng dụng mẫu → khoá tài khoản → phiên
  của mẫu kết thúc sau **2,42 s** (giới hạn 5 s). Lượt chạy này tìm ra BUG-024, BUG-025.
- Portal trang bảo mật (thẻ mật khẩu ứng dụng), 1366×768 và 375×812: không cuộn ngang, 0 vi phạm CSP.
- Bộ kiểm thử tuân thủ OpenID chạy lại sau thay đổi ở authorize (`claims`, trang `form_post`): 5 hồ sơ, **0 FAILED** (docs/07).

## D20. Giao thức Phase 6: Token Exchange, Device Authorization, PAR, ES256, loopback

- **Token Exchange** dùng luồng có sẵn của OpenIddict 7.9 (`AllowTokenExchangeFlow`) nhưng `OidcController` quyết định:
  chỉ ứng dụng bí mật gắn tài nguyên A; `subject_token` phải là thẻ người dùng có `aud = A`; luật `apps.exchange_rules`
  (A → B, phạm vi của B) do quản trị viên nền tảng đặt; kiểm lại phiên/người dùng/tenant như mọi lần đổi mã; thời hạn
  ≤ thẻ gốc; claim `act`. Handler `Exchange.ValidateAuthorizedParty` của OpenIddict (bắt thẻ phải thuộc chính client gọi)
  được **thay** bằng `AuthorizedParty`: giữ nguyên luật đó cho mã, refresh token, device code; bỏ cho subject token (theo
  định nghĩa RFC 8693 là thẻ của client khác). Kiểm người trình thẻ (presenter) của subject token cũng tắt chỉ cho trường hợp
  này. Không có `actor_token` (an toàn hơn: chỉ một kiểu uỷ quyền, dễ kiểm).
- **Device Authorization**: `/connect/device` (OpenIddict) + trang `/device` của BlueID. Luật `resource`/phạm vi kiểm ngay
  ở yêu cầu của thiết bị (`DeviceRequestTargets`), `resource` được chép vào principal lưu cùng mã (OpenIddict không giữ vì đã
  tắt kiểm resource của nó). Trang `/device` **luôn hỏi**, kể cả sản phẩm Blue, kèm cảnh báo không nhập mã người khác gửi
  (RFC 8628 §5.4); cho phép = đăng nhập principal của người đó như luồng mã (cùng `sid`, đăng xuất kênh sau ghi nhận).
- **PAR**: OpenIddict đã có; `require_par` theo ứng dụng ánh xạ sang yêu cầu PAR của OpenIddict (Phase 2), Phase 6 thêm phép
  thử. .NET 9+ tự dùng PAR khi discovery có endpoint (BUG-025).
- **ES256 theo ứng dụng**: vòng khoá có ACTIVE/NEXT/RETIRING **riêng cho từng thuật toán** (RS256, ES256 P-256; chỉ mục duy
  nhất theo thuật toán đã có từ Phase 2). Khoá RS256 ACTIVE đứng đầu nên vẫn là mặc định; `apps.applications.token_signing_algorithm`
  = `ES256` → handler `PerClientSigning` ký id_token và access token của ứng dụng đó bằng khoá ES256 ACTIVE. Logout token và
  SET vẫn RS256. Triển khai có sẵn được thêm khoá ES256 ở lần khởi động đầu (chưa có gì ký bằng nó nên không phải đợi 48 giờ).
- **Loopback (RFC 8252 §7.3)**: thay `OpenIddictApplicationManager` bằng `BlueIdApplicationManager`: khớp chính xác trước;
  nếu không, URI `http://127.0.0.1` hoặc `http://[::1]` đã đăng ký khớp mọi cổng, cùng đường dẫn và query. `localhost`
  không được ngoại lệ (RFC 8252 §8.3).

## D21. Khách mời và truy cập liên tenant (Phase 6)

- **Khách là người dùng của tổ chức mời** (như Entra): `account_type = GUEST`, `sub` riêng, sign-in name
  `local_domain#ext#@<tên miền mặc định của tổ chức mời>` (duy nhất toàn hệ thống), **không** chiếm địa chỉ thư (địa chỉ được
  mời vẫn là của chủ nó; `mail` của khách = địa chỉ được mời, duy nhất trong tổ chức qua `ux_users_guest_mail`). Một người là
  khách của một tổ chức nhiều nhất một lần (`ux_users_guest_home`).
- **Lời mời**: thư có liên kết dùng một lần (256 bit, chỉ lưu SHA-256, 30 ngày). Địa chỉ thuộc một tài khoản BlueID → phải
  đăng nhập đúng tài khoản đó để chấp nhận (khách "tài khoản"); địa chỉ khác → chứng minh bằng mã 6 số gửi tới địa chỉ đó
  (khách "mã email": 10 phút, 5 lần thử, 5 mã/giờ, so trong thời gian cố định, một lần dùng do UPDATE có điều kiện quyết định).
- **Phiên khách gắn phiên gốc** (`auth.sessions.parent_session_id`): khách tài khoản không có mật khẩu ở tổ chức mời; trang
  `/switch` mở phiên khách từ phiên gốc. Mọi lối kết thúc phiên gốc kết thúc phiên khách (thu hồi kèm sự kiện cho người dùng
  khách). Kiểm phiên (`SessionService`, API danh bạ) kiểm thêm: phiên gốc còn sống, `GuestAccess` (lời mời, hạn, tài khoản và
  tổ chức gốc, cài đặt hai phía). Về tổ chức gốc = dùng lại phiên gốc (không xác thực lại, vì chính nó là lần đăng nhập).
- **Cài đặt liên tenant** (`policy.cross_tenant`): một dòng mặc định (`partner_tenant_id` NULL, duy nhất nhờ `NULLS NOT
  DISTINCT`) và dòng riêng theo đối tác (thắng dòng mặc định). Vào được chỉ khi tổ chức mời cho vào **và** tổ chức gốc cho ra.
  Mặc định khi chưa cài: cho vào/ra (mời khách là mục đích của tính năng), **không tin MFA gốc** (an toàn hơn).
- **MFA của khách**: tin MFA gốc → phiên khách mang `amr` của phiên gốc; không tin → chỉ yếu tố thứ nhất, và nếu tổ chức mời bắt
  MFA thì bước thứ hai là mã gửi tới địa chỉ được mời (`otp` + `mfa`). Khách mã email chỉ có một yếu tố: tổ chức **bắt MFA không
  nhận** khách mã email (an toàn hơn; báo rõ cho người dùng và quản trị viên mời tài khoản BlueID thay thế).
- **Hết hạn và rà soát**: mỗi khách có `guest_expires_at` (1–730 ngày); hết hạn → mọi phiên và thẻ của khách thôi hiệu lực ngay
  ở lần kiểm sau; quản trị viên "rà soát" bằng cách gia hạn. Không có job riêng: kiểm lúc dùng.
- **Danh bạ**: thẻ uỷ quyền của khách chỉ đọc hồ sơ của chính khách (`guest_directory_limited`). An toàn hơn "giới hạn theo
  chính sách" của đặc tả: chính sách mở rộng có thể thêm sau mà không phá hợp đồng.
- **Không lộ ai được mời**: `/guest/signin` luôn trả lời "nếu địa chỉ này được mời, mã đang được gửi".

## Bằng chứng Phase 6 (2026-11-29)

- `dotnet test BlueID.slnx`: 131 unit + 106 tích hợp xanh; portal vitest 4, `@blueid/client` vitest 7 xanh.
- `scripts/dev-guests-check.py` (Chromium qua Caddy): trang Khách mời 1366/375 không cuộn ngang, mời → thư Mailpit → mã → vào
  portal, 0 vi phạm CSP. `scripts/dev-events-check.py` vẫn PASS (2,45 s).
- Bộ kiểm thử tuân thủ OpenID: 5 hồ sơ, 0 FAILED (docs/07; BUG-027 sửa trong phase).

## D22. Trang "Tài khoản của tôi", trang quản trị, thương hiệu, vận hành nền tảng (Phase 7)

- **Tài khoản của tôi** (`/me/v1`): hoạt động đăng nhập (của chính mình, theo `id` giảm dần), ứng dụng đã đồng ý (gỡ được),
  nhóm (bắc cầu), thiết bị (quên được: thiết bị thành "mới" lại và mất "nhớ thiết bị"), **tải dữ liệu của tôi**: một tệp JSON
  gồm hồ sơ, nhóm, phương thức đăng nhập, mật khẩu ứng dụng, ứng dụng, thiết bị, phiên, 200 lần đăng nhập và 1000 dòng kiểm
  toán gần nhất về người đó — **không** có băm, bí mật, khoá công khai WebAuthn hay dữ liệu của người khác; việc tải được ghi
  kiểm toán (`user.data_exported`).
- **Rút đồng ý** đi qua `IDirectoryWriter.RevokeConsentAsync` (sự kiện `app.consent_revoked` cùng giao dịch) rồi
  `ConsentTokens` thu hồi authorization và thẻ của OpenIddict cho ứng dụng đó và (những) người đó: một đồng ý đã rút mà vẫn
  chạy thì không phải đã rút (bài học 4). Access token đã cấp hết hạn sau tối đa 15 phút.
- **Ứng dụng của tenant**: quản trị viên đăng ký ứng dụng (bí mật hoặc công khai), `client_id` ngẫu nhiên `app-…`, bí mật 256
  bit chỉ hiện một lần, **có hạn** (1–730 ngày, `apps.applications.secret_expires_at`); bí mật hết hạn bị từ chối ở mọi endpoint
  xác thực máy khách (handler `ClientSecretExpiry`, cùng chỗ với D16). Báo cáo "bí mật sắp hết hạn" (30 ngày). Ứng dụng của
  tenant là bên thứ ba (hỏi đồng ý); quản trị viên có thể đồng ý thay cả tổ chức.
- **Nhật ký và báo cáo** chỉ đọc tenant của người quản trị; phân trang theo `id` (khoá duy nhất, bài học 9). Báo cáo: độ phủ
  MFA (thành viên đang hoạt động có phương thức thứ hai đã xác nhận, không tính mã khôi phục), tài khoản không hoạt động (tạo trước
  và không đăng nhập trong N ngày), đăng nhập lỗi nhiều (theo người, hoặc theo băm của tên đã gõ khi tên không tồn tại — không lưu
  tên), bí mật sắp hết hạn.
- **Quyền mới**: `apps.read`/`apps.write` (GLOBAL_ADMIN, APP_ADMIN; đọc: SECURITY_*), `tenant.settings.write` (GLOBAL_ADMIN),
  `platform.keys.write` (PLATFORM_ADMIN).
- **Thương hiệu**: tên hiển thị, lời nhắn, màu nhấn, logo PNG (16–1024 px, ≤ 256 KB, máy chủ chỉ đọc header). Trang đăng nhập
  mặc thương hiệu khi biết tổ chức: theo tên miền **đã xác minh** của tên đã gõ hoặc `login_hint` (không ai mượn được tên tổ chức
  khác). Màu nhấn phải có tương phản ≥ 4,5 với nền trắng (WCAG 1.4.3), chỉ áp ở giao diện sáng (giao diện tối giữ màu BlueID, đã
  biết tương phản); stylesheet riêng `/branding/{tenant}/theme.css` vì CSP không cho style nội tuyến.
- **Vận hành nền tảng**: danh sách sản phẩm, sức khoẻ gửi sự kiện (đang chờ, thất bại, đã giao 1 giờ, chờ lâu nhất, lỗi gần nhất),
  khoá ký. "Dùng ngay" khoá NEXT chỉ khi nó đã công bố đủ 48 giờ (PROMPT 7), bất kể tuổi khoá ACTIVE; ghi kiểm toán.
- **Chưa có trong Phase 7** (thuộc phase sau theo mục 13): truy cập có điều kiện và vị trí mạng (Phase 8), liên kết IdP (Phase 9),
  SCIM/Connect (Phase 10).

## Bằng chứng Phase 7 (2026-11-29)

- `dotnet test BlueID.slnx`: 131 unit + 112 tích hợp xanh; portal vitest 4 xanh.
- `scripts/dev-portal-check.py` (Chromium qua Caddy): 12 trang × 1366/375 không cuộn ngang, 0 lỗi console/CSP, trang đăng nhập mặc
  thương hiệu đúng tổ chức — 30 PASS (sau BUG-029, BUG-030).
- Bộ kiểm thử tuân thủ OpenID chạy lại (đổi xác thực máy khách và trang đăng nhập): 5 hồ sơ, 0 FAILED, Config OP PASSED.

## D23. Truy cập có điều kiện (Phase 8)

- **Một bộ đánh giá** (`Access/ConditionalAccess`) cho mọi lối (bài học 8): đăng nhập (`SignInService`: quyết định bước hai và
  chặn ở bước hoàn tất), authorize, làm mới thẻ và device code (`OidcController`), trang `/device`, kiểm mật khẩu ứng dụng. Kết
  quả từng chính sách ghi vào `auth.sign_in_logs.conditional_access` (cả chính sách chỉ báo cáo); lần bị chặn ngoài trang đăng nhập
  ghi dòng `BLOCKED` riêng.
- **Mô hình** (`policy.access_policies`): điều kiện người (mọi người hoặc người/nhóm bắc cầu/vai trò quản trị, "GUESTS" cho khách;
  loại trừ thắng), ứng dụng (`client_id`, `blueid` = trang của chính BlueID), vị trí mạng (`any`, `trusted`, mã vị trí; loại trừ
  thắng), loại máy khách (trình duyệt; ứng dụng di động/máy tính = máy khách công khai chuyển hướng ngoài https hoặc loopback, và
  device code; giao thức cũ = mật khẩu ứng dụng), rủi ro đăng nhập. Cấp quyền: chặn, bắt MFA, bắt chống lừa đảo; phiên: tần suất
  đăng nhập lại, không nhớ thiết bị. Nhiều chính sách: chặn thắng mọi thứ; yêu cầu cộng dồn (phr > mfa); tần suất lấy nhỏ nhất.
- **Thực thi bằng cơ chế sẵn có**: yêu cầu MFA/chống lừa đảo đi qua `acr` của trang đăng nhập (D17), không có luồng thứ hai. Sau
  khi đăng nhập lại mà vẫn thiếu → `access_denied` (không vòng lặp). Giao thức cũ không có bước hai: mọi yêu cầu MFA chặn chúng.
- **Rủi ro cơ bản**: cao khi tài khoản có ≥ 10 lần đăng nhập lỗi trong 1 giờ, trung bình khi ≥ 3, còn lại thấp. Không có nguồn
  danh tiếng IP hay GeoIP (offline) nên cố ý đơn giản; chỉ làm chặt hơn.
- **Chống tự khoá**: (1) bật (`ON`) chính sách có thể chặn/đòi thêm phải có ≥ 1 tài khoản khẩn cấp (1–5 quản trị viên toàn cục
  thành viên, bảng riêng có ràng buộc duy nhất); (2) tài khoản khẩn cấp **không bao giờ** trong phạm vi chính sách; (3) lưu chính
  sách sẽ chặn chính người lưu vào BlueID từ địa chỉ hiện tại bị từ chối (`policy_locks_you_out`). Chế độ chỉ báo cáo luôn lưu được.
- **Vị trí mạng**: dải CIDR IPv4/IPv6 (`System.Net.IPNetwork`), IP lấy từ proxy tin cậy (D7). Vị trí đang được chính sách nhắc tới
  không xoá được (`location_in_use`), để chính sách không âm thầm đổi nghĩa.
- **Báo lỗi trên trang đăng nhập**: bị chính sách chặn (mật khẩu đúng) thì nói rõ là do tổ chức; mọi lỗi khác vẫn chung chung.
- Token Exchange không đánh giá lại (thẻ gốc đã qua chính sách của sản phẩm A; phiên vẫn được kiểm). Thẻ đã cấp sống tới hạn.

## D24. Đăng nhập liên kết: SAML 2.0 SP, OIDC RP, tìm nơi đăng nhập theo tên miền, JIT (Phase 9)

- **Không thêm gói**: SAML trên `System.Security.Cryptography.Xml.SignedXml` (có sẵn trong shared framework của .NET 10 — tham
  chiếu gói riêng bị NU1510 từ chối); OIDC RP tự viết trên `JsonWebTokenHandler` (đã có qua OpenIddict).
- **Rào XML Signature Wrapping** (Somorovsky và cộng sự, 2012) — `SamlResponseValidator`: cấm DTD và resolver (XXE, bom thực thể);
  ID trong tài liệu phải duy nhất; đúng **một** `Assertion` và là con trực tiếp của `Response`; `Signature` chỉ được là con trực
  tiếp của `Response` hoặc `Assertion`, có **một** `Reference` với URI đúng bằng `#ID` của chính phần tử cha; biến đổi chỉ enveloped +
  exc-c14n; chỉ RSA-SHA256/512 (SHA-1 bị từ chối); khoá chỉ từ chứng chỉ đã cấu hình (bỏ qua `KeyInfo` trong thông điệp); dữ liệu
  chỉ đọc từ phần tử đã kiểm. Kiểm thêm: `Destination`, `Issuer`, `Status`, `InResponseTo` (cả ở `SubjectConfirmationData`),
  `Recipient`, `NotBefore`/`NotOnOrAfter` (lệch 2 phút), `Audience` = entity ID của BlueID. `EncryptedAssertion` bị từ chối (chưa
  cần; IdP gửi qua TLS). Chống phát lại: `auth.used_tokens` loại `saml`, khoá = IdP + ID assertion.
- **Trạng thái yêu cầu** (IdP, ReturnUrl, PKCE verifier, nonce, ID AuthnRequest) nằm trong cookie `bid_fed` được bảo vệ
  (Data Protection, 10 phút, `Path=/federation`); IdP chỉ mang về một mã ngẫu nhiên (OIDC `state`, SAML `RelayState`) phải khớp
  cookie (so bằng `FixedTimeEquals`): phản hồi khởi đầu ở trình duyệt khác hoặc phản hồi không được yêu cầu (login CSRF) bị từ chối.
  Cookie là `SameSite=None; Secure` vì SAML quay về bằng POST liên site.
- **OIDC RP**: mã uỷ quyền + PKCE S256, `client_secret_basic`, issuer của discovery phải trùng authority; id token kiểm chữ ký theo
  JWKS (RS256/PS256/ES256), `iss`, `aud`, `exp`, `nonce`. Bí mật máy khách mã hoá bằng khoá chủ, mục đích `federation`; API không
  bao giờ trả lại.
- **Danh tính**: (IdP, subject) đã liên kết → người đó. Chưa liên kết → tên đăng nhập do IdP nói (claim/thuộc tính `email`, `upn`,
  `preferred_username` hoặc theo ánh xạ) **phải** thuộc tên miền đã chuyển sang chính IdP đó trong cùng tenant (IdP không nói thay
  được cho tên miền khác); người đã có → liên kết một lần; chưa có → tạo `JIT` nếu IdP bật, không thì từ chối. Mọi ghi qua
  `IDirectoryWriter` (bảng `federation.identity_providers`, `federation.identities`, ràng buộc duy nhất (IdP, subject) và (IdP, người)).
- **Mức đảm bảo**: phiên có `amr` `fed`; thêm `mfa` chỉ khi tổ chức bật "tin MFA của IdP" **và** IdP báo nhiều yếu tố (OIDC `amr`
  có `mfa/otp/hwk/swk/sms`; SAML `AuthnContextClassRef` loại MultiFactor/TimeSyncToken). Còn lại đi qua đúng quyết định bước hai sau
  mật khẩu (chính sách tenant, truy cập có điều kiện, `acr`), rồi `SignInService.CompleteAsync` (cổng tài khoản, chính sách, nhật ký).
- **Tìm nơi đăng nhập** (home realm discovery) ở bước nhập tên: tên miền đã chuyển → trang "đang chuyển tới tổ chức của bạn" dùng
  meta refresh và liên kết (BUG-032), mang `login_hint`. Tên miền đã chuyển **không nhận mật khẩu BlueID** nữa (mã `federated_domain`
  trong nhật ký), kể cả khi gửi thẳng tới bước mật khẩu.
- URL của IdP phải là https; http chỉ cho môi trường không phải Production (Keycloak đối chứng chạy http trong dev).

## Bằng chứng Phase 8 (2026-11-29)

- `dotnet test BlueID.slnx`: 131 unit + 118 tích hợp xanh.
- `scripts/dev-portal-check.py` (Chromium qua Caddy, 13 trang × 1366/375): 32 PASS, không cuộn ngang, 0 lỗi console/CSP.
- Bộ kiểm thử tuân thủ OpenID chạy lại (authorize và làm mới thẻ có thêm đánh giá chính sách): 5 hồ sơ, 0 FAILED.

## D25. Nhận người dùng: SCIM 2.0 server, BlueID Connect, xác thực chuyển tiếp (Phase 10)

- **SCIM tự viết** (`Application/Scim`): bộ đọc filter RFC 7644 biên dịch thành cây biểu thức (EF dịch ra SQL, cùng giới hạn độ
  dài/độ sâu/số điều kiện như bộ lọc danh bạ); PATCH áp lên dạng JSON của tài nguyên rồi lưu như PUT — một bộ kiểm cho cả hai. Mọi ghi
  qua `IDirectoryWriter` (thêm `ChangeMembersAsync` theo lô: một transaction, một khoá tenant, cùng kiểm vòng/độ sâu/ghế như từng cái;
  `SetExternalIdAsync`). Chấp nhận kiểu Entra/Okta: `"Replace"`, `"False"`, value path, URN làm path.
- **Phạm vi theo nguồn**: client token quản lý `SCIM`, tác tử quản lý `LDAP_SYNC`; người tạo tay, khách mời, người JIT không tồn
  tại với client (tránh việc IdP tắt hay đổi tên người không phải của nó). Trùng tên với người ngoài phạm vi → 409.
- **Mật khẩu qua SCIM bị bỏ qua**: người được cấp phát đăng nhập qua IdP của tổ chức (D24), xác thực chuyển tiếp, hoặc đặt lại mật khẩu.
- **Xác thực client**: token `bidp_` + 32 byte ngẫu nhiên, chỉ lưu SHA-256 (chỉ mục duy nhất), so `FixedTimeEquals`. Tác tử ký **mỗi
  yêu cầu** bằng JWT gắn phương thức, đường dẫn, SHA-256 của thân, `jti` một lần (`auth.used_tokens` loại `agent`), sống ≤ 5 phút:
  bắt được một yêu cầu cũng không phát lại hay sửa được ("SCIM có chữ ký" của PROMPT 6.10). Bộ lọc `[RequireProvisioningClient]` thay
  cho `[RequirePermission]` (phép thử quét endpoint công nhận nó).
- **Đường dẫn**: `/scim/v2/{tenantId}` và `/agent/v1/{tenantId}` ở BlueID.Api (thêm `/agent/v1/*` vào Caddy dev và production);
  không dùng `/connect/*` vì đó là endpoint OAuth.
- **BlueID Connect** (`src/BlueID.Connect`, `blueid-connect keygen|sync|run`): không tham chiếu mã BlueID, chỉ hợp đồng. Đọc LDAP/AD
  bằng `System.DirectoryServices.Protocols` (tìm kiếm phân trang RFC 2696; ldaps/StartTLS, chỉ cho văn bản trần khi bật rõ cho thư mục
  thử). Khớp theo id bền của danh bạ (`entryUUID`/`objectGUID` → `externalId`), không theo tên: chạy lại không tạo trùng, đổi tên vẫn là
  một người. Không đổi thì không ghi. Lượt đầy đủ **tắt** (không xoá) người đã rời danh bạ; lượt thay đổi (`modifyTimestamp`/
  `whenChanged` ≥ lần trước − 5 phút) chạy theo chu kỳ, lượt đầy đủ mỗi 24 giờ. Nhóm sau người, thành viên bằng mã BlueID; ghi nhóm
  bằng PUT chỉ khi tên/thành viên khác. Báo cáo mỗi lượt gửi về BlueID (trang Cấp phát).
- **Xác thực chuyển tiếp**: BlueID không bao giờ mở kết nối vào mạng khách — tác tử long-poll ra ngoài. Mật khẩu là JWE (RSA-OAEP +
  A256CBC-HS512) tới khoá tác tử, gắn mã yêu cầu và người; bản mã bị xoá khi tác tử nhận việc (giao dịch `FOR UPDATE SKIP LOCKED`).
  Tác tử bind LDAP bằng DN tìm theo tên đăng nhập, kiểm `externalId` khớp, **từ chối mật khẩu rỗng** (bind rỗng là bind ẩn danh và
  "thành công", RFC 4513 5.1.2). Một khi tenant bật chuyển tiếp, người `LDAP_SYNC` **luôn** được kiểm ở danh bạ: tác tử vắng (không
  gọi trong 2 phút) hay không trả lời trong 12 giây → đăng nhập thất bại (`pass_through_unavailable` trong nhật ký), không quay về
  mật khẩu khác. Trang đăng nhập vẫn báo lỗi chung chung (báo "danh bạ không trả lời" là lộ tài khoản tồn tại). Khoá theo lần sai và
  giới hạn tốc độ vẫn áp dụng, nên BlueID không thành công cụ dò mật khẩu AD.
- **Khác biệt có chủ đích với máy khách SCIM độc lập** (`scim2-tester` 0.6.6, xem bằng chứng): `userName` phải là tên đăng nhập
  trong tên miền đã xác minh; `members[].value` phải là người/nhóm của chính client (mã lạ → 400, không bỏ qua — trừ khi `$ref` trỏ
  về một đối tượng BlueID của client); `name.formatted` suy ra từ `displayName` (không lưu riêng); `locale` và `preferredLanguage`
  là một trường; `displayName` và `active` luôn có (không xoá được); số điện thoại giữ một số `mobile` và một số `work`; giá trị BlueID
  không giữ được (múi giờ, ngôn ngữ, `manager.value` không phải mã) → 400 `invalidValue`, không lặng lẽ bỏ (BUG-035).
- Gói mới (docs/09): `System.DirectoryServices.Protocols` 10.0.15, `Microsoft.Extensions.Hosting` 10.0.15,
  `Microsoft.IdentityModel.JsonWebTokens` 8.19.2 (trước đã có gián tiếp).

## D26. Ứng dụng bên thứ ba: SAML IdP, gán, đẩy SCIM (Phase 11)

- **SAML 2.0 IdP** (`Application/Apps/SamlIdp.cs`, `Web/Controllers/SamlIdpController.cs`): AuthnRequest đọc như mọi XML từ ngoài
  (cấm DTD/resolver, giới hạn kích thước, inflate có trần); không đòi AuthnRequest ký (đa số SP không ký; đích phản hồi đã khoá bằng ACS
  đăng ký nên request giả không lấy được assertion cho ai). Phản hồi chỉ tới **ACS đã đăng ký**; request nêu ACS khác bị từ chối chứ
  không theo. Response và Assertion đều ký, chữ ký đặt ngay sau Issuer, tham chiếu đúng ID — đúng những gì bộ kiểm SP của chính BlueID
  (D24, chịu XSW) đòi: phép thử dùng bộ kiểm đó để đọc phản hồi của IdP. Trang tự-POST dùng cơ chế nới `form-action` một lần (BUG-024).
- **Chứng chỉ ký riêng mỗi tenant** (không dùng khoá `KeyRing`: khoá đó xoay mỗi 90 ngày, còn SP thường ghim chứng chỉ): RSA 3072, tự
  ký, 3 năm, PKCS#12 mã hoá bằng khoá chủ (mục đích `saml-signing`), tạo khi dùng lần đầu (ràng buộc duy nhất "một chứng chỉ đang dùng"
  chặn hai lần tạo song song). Xoay → ký bằng chứng chỉ mới ngay, chứng chỉ cũ còn trong metadata 30 ngày.
- **Cùng cổng với OIDC**: phiên hợp lệ (kiểm lại như authorize), cùng tenant, truy cập có điều kiện (ứng dụng = entity ID SP), `ForceAuthn`
  như `prompt=login` (chỉ phiên tạo sau yêu cầu mới tính, BUG-009). Trạng thái chờ đăng nhập trong tham số được bảo vệ 10 phút.
- **Gán ứng dụng** (`apps.assignments`): người hoặc nhóm (bắc cầu). Ứng dụng SAML mặc định "chỉ người được gán"; ứng dụng OIDC có cờ
  `AssignmentRequired` mặc định tắt (không đổi hành vi sản phẩm sẵn có) — bật thì kiểm ở authorize **và** ở làm mới thẻ.
- **Đẩy SCIM** (`OutboundScim`, dịch vụ nền của Web mỗi 5 phút): tập người được gán (đang hoạt động) so với `apps.provisioned_objects`.
  Người mới: tìm theo `userName` ở ứng dụng trước (nhận tài khoản sẵn có, không tạo trùng), không có thì POST; khác băm → PUT; mất quyền
  / bị tắt / bị xoá → `active=false` một lần, **không xoá** ở ứng dụng. Token của ứng dụng mã hoá bằng khoá chủ (`outbound-scim`), không
  bao giờ đọc lại qua API, không vào nhật ký kiểm toán.
- Danh sách "Ứng dụng của tôi" (`/me/v1/launch`) chỉ gồm ứng dụng SAML người đó được dùng, mở bằng IdP-initiated.
- Keycloak dev có thêm lối https qua Caddy để làm SP (BUG-037); lối http cũ vẫn dùng cho Phase 9.

## D27. Hoàn thiện: sẵn sàng cao, xoá dữ liệu cá nhân, sao lưu, đo hiệu năng (Phase 12)

- **Nhiều nút**: compose production chạy hai bản có tên của mỗi loại (`web-a`, `web-b`, `api-a`, `api-b`); Caddy liệt kê chúng
  (upstream tĩnh), hỏi `/health/ready` của từng bản mỗi giây và chỉ gửi tới bản sẵn sàng, đệm thân yêu cầu (≤ 1 MB) để thử bản khác
  được cả với POST. Bản đầu dùng `replicas` + `dynamic a` của Caddy: kiểm sức khoẻ chủ động không chạy với upstream động, nên một
  yêu cầu trên kết nối keep-alive tới bản đang dừng hỏng giữa chừng và kéo theo đánh dấu nhầm bản còn sống (BUG-038). Việc khởi động (migration, khoá ký,
  dữ liệu mẫu) bọc trong một khoá tư vấn phiên: một nút làm, nút khác đợi rồi thấy đã xong. Việc nền đã an toàn (SKIP LOCKED / khoá
  tư vấn) trừ đẩy SCIM — nay có khoá tư vấn theo từng cấu hình đẩy (phép thử chạy song song thật: một người chỉ tạo một lần).
- **Đóng êm**: SIGTERM → `/health/ready` báo không sẵn sàng (kiểm `shutdown`) → đợi `BID_SHUTDOWN_DRAIN_SECONDS` (mặc định 5) →
  máy chủ ngừng nhận và xử lý nốt (`ShutdownTimeout` 25 giây; `stop_grace_period` 30 giây). Trong lúc xả mọi phản hồi mang
  `Connection: close` để proxy không dùng lại kết nối tới bản sắp tắt.
- **Xoá vĩnh viễn** (`PurgeUserAsync`, sau hạn khôi phục): thêm các bảng của Phase 8–11 (liên kết IdP, yêu cầu chuyển tiếp, phép gán,
  đối tượng đã đẩy, tài khoản khẩn cấp); nhật ký đăng nhập giữ làm thống kê nhưng bỏ mã người, băm tên, IP, trình duyệt; payload các
  sự kiện cũ của người đó mất các trường cá nhân (`upn`, `mail`, `displayName`), giữ các trường khác (sản phẩm vẫn cần
  `restoreUntil`/`permanent` — test hợp đồng Phase 4 bắt được bản đầu làm rỗng cả payload). **Giữ lại có chủ đích**: chuỗi kiểm toán (chỉ ghi thêm, nối băm — sửa là phá toàn vẹn; cơ sở
  pháp lý: an ninh), và mã đối tượng trong luồng sự kiện/delta (sự kiện "đã xoá" cuối cùng phải tới được sản phẩm). Phép thử quét
  **mọi** cột uuid và mọi cột văn bản/jsonb của CSDL — bảng thêm sau này tự được kiểm.
- **Xuất dữ liệu của tôi**: thêm liên kết IdP và ứng dụng được gán.
- **Chống SSRF** (ASVS 5.2.6): HttpClient tới URL do quản trị viên tenant nhập (OIDC RP tới IdP khách, đẩy SCIM) phân giải tên và từ chối
  địa chỉ nội bộ ngay lúc kết nối (`OutboundGuard`); bản cài tại chỗ mở mạng nội bộ bằng `BID_OUTBOUND_ALLOWED_NETWORKS`. Đích do quản
  trị viên **nền tảng** đăng ký (đẩy sự kiện, đăng xuất kênh sau tới sản phẩm Blue) không bị chặn: sản phẩm thường ở mạng nội bộ.
- **Sao lưu**: `pg_dump` định dạng custom + `pg_restore --list` + SHA-256; phục hồi luôn vào CSDL mới; khoá chủ để riêng (`docs/03`).
- **Đo hiệu năng**: bản Release trên CSDL đo riêng (phục hồi từ bản sao lưu dev, tenant acme nhân lên 100 000 người bằng SQL — dữ liệu
  tải, không phải đường ghi của sản phẩm), k6 trong container (`tests/perf`). Máy đo là máy phát triển (không phải máy 8 nhân/16 GB
  chốt ở Phase 0): số đo là cận dưới, ghi kèm cấu hình máy.

## D28. Tạm ngừng / mở lại tenant (Phase 12, PROMPT 3.2)

- Người điều hành nền tảng (`platform.tenants.write`): `POST /admin/v1/platform/tenants/{id}/suspend` (`{ "reason"? }`, ≤ 200 ký tự,
  mặc định `admin_action`) và `…/resume`; portal trang Tenants. Tenant nền tảng không tạm ngừng được (`platform_tenant_not_suspendable`).
  Làm lại một lần nữa không đổi gì (không phát sự kiện thứ hai).
- Ghi qua `IDirectoryWriter.SetTenantSuspendedAsync` (một transaction): trạng thái, `change_log` + outbox `tenant.suspended` `{ reason }`
  hoặc `tenant.resumed` `{}` (docs/05 7.2 — sự kiện đã công bố từ 1.0, nay mới được phát), kiểm toán. Khi tạm ngừng mọi phiên của tenant
  kết thúc (`tenant_suspended`), kèm phiên khách mở ra từ chúng, và đăng xuất kênh sau; không phát `user.sessions_revoked` cho từng
  người (một tenant có thể có 100 000 người): `tenant.suspended` đã bảo sản phẩm từ chối mọi thẻ có `tid` đó.
- Bị từ chối khi tạm ngừng: đăng nhập (`tenant_inactive`, như trước), làm mới thẻ và mã (kiểm phiên), thẻ client credentials của ứng dụng
  thuộc tenant (`unauthorized_client`, mới), SCIM/agent của tenant (401 như mọi bên gọi bị từ chối, mới), mật khẩu ứng dụng (như trước).
- Mở lại → `ACTIVE`. Một tenant dùng thử bị tạm ngừng rồi mở lại không còn là dùng thử (không thêm cột chỉ để nhớ trạng thái cũ; người
  điều hành đặt lại nếu cần).

## D29. Valkey: giới hạn tốc độ dùng chung giữa các bản (Phase 12, PROMPT 1 và 9)

- Trước đây giới hạn theo địa chỉ (đăng nhập 300/phút, `/internal/v1` theo ứng dụng 6 000/phút) đếm trong bộ nhớ từng bản: với 2 bản
  web sau Caddy, một địa chỉ thực tế được gấp đôi. Nay mỗi cửa sổ cố định là một bộ đếm Valkey (`INCR`, hết hạn sau hai cửa sổ;
  `Infrastructure/RateLimiting/SharedRateLimits.cs`), khoá `bid:rl:{chính sách}:{phân vùng}:{số cửa sổ}`; mọi bản đếm chung.
- `BID_VALKEY` (cú pháp StackExchange.Redis) — compose production có dịch vụ `valkey` (8.1.12, có mật khẩu `BID_VALKEY_PASSWORD`,
  không lưu xuống đĩa: bộ đếm không cần giữ qua khởi động lại). Không đặt (dev, kiểm thử) → đếm trong bộ nhớ như cũ.
- Valkey không tới được → bản đó tự giới hạn bằng cửa sổ trong bộ nhớ của nó và ghi cảnh báo (tối đa mỗi phút một lần), **không** bỏ giới
  hạn và không chặn mọi đăng nhập: chống dò mật khẩu chính vẫn là khoá mềm theo tài khoản lưu trong PostgreSQL (D12), vốn đã dùng chung.
- Phiên và bộ đệm (PROMPT 1 "bộ đệm, giới hạn tốc độ, phiên"): phiên ở `auth.sessions` (PostgreSQL) — thu hồi, liệt kê, xoá vĩnh viễn và
  sao lưu cần nó bền và trong cùng transaction với thư mục; không có bộ đệm dữ liệu chung nào cần (đọc lại mỗi yêu cầu là quy tắc của bài
  học 5). Valkey chỉ giữ bộ đếm tốc độ.
- Đã thử thật (bản production 2 web + worker + Valkey, sau BUG-041): 400 `GET /login` từ một địa chỉ trong một cửa sổ → 300 được, 100
  nhận 429 (bộ đếm Valkey 400); worker chỉ trả `/health` (`GET /login` → 404); `dev-smoke-login.py` PASS.

## D30. Worker và việc nền (Phase 12, PROMPT 1, 2 và 9)

- **Container `worker`** (compose production) = cùng image, lệnh `worker` (`BID_ROLE=worker`): giao sự kiện bảo mật, đăng xuất kênh sau,
  thư hệ thống, đẩy SCIM, xoá hẳn người đã xoá quá hạn. Bản `web` (`BID_ROLE=web`, mặc định của lệnh `web`) chỉ phục vụ HTTP; `all`
  (mặc định khi chạy trực tiếp: dev, kiểm thử) làm cả hai. Mọi bản vẫn nạp lại khoá ký (`KeyRingRefresher`). Worker chỉ trả lời
  `/health` và `/health/ready`; mọi đường khác 404 trước mọi middleware (`HealthOnly`), kể cả các endpoint OpenIddict.
- Không phải một dự án riêng: worker cần đúng DI, cấu hình và HttpClient (chặn SSRF, máy nhận dev) của web; hai tiến trình dựng từ hai
  `Program` dễ lệch nhau. Kiến trúc trong đặc tả (BlueID.Worker) được giữ ở mức tiến trình/container.
- **Hangfire không dùng** (đặc tả mục 1 ghi Hangfire trên PostgreSQL). Các hàng đợi là bảng PostgreSQL của chính BlueID, nhận việc bằng
  `FOR UPDATE SKIP LOCKED` và khoá tư vấn: chúng giữ được điều đặc tả mục 2.4 đòi mà Hangfire không có sẵn — **đúng thứ tự trong từng
  đối tượng** (chỉ sự kiện sớm nhất còn chờ của một đối tượng được nhận), sự kiện được ghi **cùng transaction** với thay đổi thư mục
  (`IDirectoryWriter`), thử lại theo `Retry-After`/giãn dần, xem được bằng SQL. Hangfire sẽ thêm một bộ lưu thứ hai và vẫn phải tự giữ
  thứ tự. Đã thử thật: lô giao bị cắt giữa chừng (`pg_terminate_backend` phiên CSDL của nó — đúng như worker chết) không mất sự kiện, không
  đảo thứ tự (P12-14).

## D31. Danh sách loại khoá được phép (AAGUID) (Phase 12, PROMPT 3 "packed tuỳ chọn theo chính sách")

- Chính sách MFA có thêm `allowedAaguids` (tối đa 100, cột `policy.mfa_policies.allowed_aaguids uuid[]`, mặc định rỗng = mọi loại).
  **Chỉ lưu được khi attestation là `packed`** (`aaguid_allowlist_needs_packed`): AAGUID chỉ đáng tin khi câu lệnh attestation chứa nó
  đã được kiểm (D17: `packed` tự chứng hoặc `x5c` theo 8.2.1); với `none`, AAGUID là thứ trình xác thực tự khai.
- Đăng ký khoá có attestation hợp lệ nhưng AAGUID ngoài danh sách → `authenticator_not_allowed` (422) và người dùng được báo rõ — khác
  với lỗi kiểm (`passkey_invalid`, không nói lý do) vì họ cần dùng khoá khác. Khoá đã đăng ký trước đó không bị gỡ.
- Không có FIDO MDS (cần mạng, D17): quản trị viên tự nhập AAGUID của loại khoá công ty phát. Portal: trang Cài đặt (chọn attestation,
  danh sách AAGUID).

## D32. "Vị trí mới" không cần GeoIP (Phase 12, PROMPT 3)

- Không có nguồn GeoIP ngoại tuyến được phép đóng gói (cần giấy phép, cập nhật hằng tháng, và đặc tả cấm gọi dịch vụ ngoài): "vị trí" là
  **mạng** của lần đăng nhập — IPv4 /24, IPv6 /48 (địa chỉ IPv4 ánh xạ tính như IPv4). Thư "đăng nhập từ một mạng mới" khi không lần đăng
  nhập thành công nào trong 90 ngày (tối đa 500 dòng gần nhất của `auth.sign_in_logs`) đến từ mạng đó.
- Không gửi ở lần đăng nhập đầu tiên của tài khoản, và không gửi chồng lên thư "thiết bị mới" của cùng lần đó: một lần đăng nhập, tối đa
  một thư. Không bảng mới: nhật ký đăng nhập đã có địa chỉ (và được ẩn danh khi xoá vĩnh viễn, P12-01).
- Quốc gia/thành phố và rủi ro theo uy tín địa chỉ vẫn cần nguồn ngoài (D23): ngoài phạm vi.

## D33. Nhiều tài khoản trên một trình duyệt, trang chọn tài khoản (Phase 12, PROMPT 3)

- Cookie phiên giữ phiên đang dùng; cookie `bid_accounts` (`__Host-` ở production, Data Protection, HttpOnly, SameSite=Lax) giữ tối đa 5
  phiên khác: (người, phiên, security stamp). Khi một **người khác** đăng nhập trên trình duyệt (mọi lối: mật khẩu, passkey, liên kết…),
  sự kiện `OnSigningIn` của cookie đưa phiên đang dùng vào danh sách — một chỗ cho mọi lối vào. Phiên khách và phiên nhà của nó là một người
  (D21), không thành hai tài khoản.
- `/accounts`: liệt kê phiên đang dùng và các phiên trong danh sách **còn hợp lệ** (kiểm như cookie phiên: phiên sống, người và tenant hoạt
  động, cùng stamp); chọn → cookie phiên chuyển sang phiên đó (không hỏi lại mật khẩu: trình duyệt đã giữ phiên); "dùng tài khoản khác" →
  `/login?fresh=true`. OIDC `prompt=select_account` (OIDC Core 3.1.2.1) dẫn tới trang này một lần (dấu `bid_sa` chống vòng lặp, kể cả với PAR).
- **Đăng xuất BlueID đăng xuất mọi tài khoản của trình duyệt** (trang `/logout` và RP-Initiated Logout): an toàn hơn trên máy dùng chung.

## D34. TLS giữa Caddy và các bản web/api (Phase 12, ASVS 1.9.1–1.9.2)

- Khi các bản web/api nằm trên máy khác Caddy, đường Caddy → nút đi qua mạng thật: phải **mã hoá và xác thực hai chiều**. Chọn
  **mTLS bằng CA nội bộ riêng** (không dùng CA công cộng, không dùng kho tin cậy của máy): nút chỉ nhận kết nối có chứng chỉ máy khách
  do đúng CA đó ký (`clientAuth`, còn hạn, gốc chuỗi phải *chính là* CA đã cấu hình — cùng tên khác khoá bị từ chối); Caddy chỉ tin
  chứng chỉ nút do CA đó ký với tên `blueid-node` (`tls_server_name`, nên địa chỉ nút đổi không phải cấp lại chứng chỉ).
- Cấu hình (`Application/Web/InternalTls.cs`): `BID_INTERNAL_TLS_CERT`, `BID_INTERNAL_TLS_KEY` (PEM), `BID_INTERNAL_TLS_CLIENT_CA`,
  `BID_INTERNAL_TLS_PORT` (8443). Thiếu một trong ba tệp khi đã đặt chứng chỉ → **không khởi động** (không lặng lẽ chạy HTTP). Khi bật,
  Kestrel nghe HTTPS (TLS 1.2/1.3) trên mọi giao diện và HTTP **chỉ trên 127.0.0.1:8080** cho kiểm sức khoẻ của container.
- Triển khai: `scripts/ops/internal-tls.sh <thư mục>` (ECDSA P-256, CA 10 năm, chứng chỉ 825 ngày), lớp phủ
  `deploy/docker-compose.internal-tls.yml` (gắn tệp, `BID_UPSTREAM_PORT=8443`, `BID_UPSTREAM_TRANSPORT=tls` cho Caddy chọn
  `deploy/caddy/upstream-tls.caddy`). `ca.key` cất ngoài máy chạy. Không có CRL: thu hồi = thay CA và cấp lại (`docs/03`).
- Không cần ở compose một máy (mạng nội bộ Docker); bật cũng được. Không dùng cho worker (không nhận yêu cầu từ Caddy).
- PostgreSQL trên máy khác: `SSL Mode=VerifyFull` (đã có, `docs/04`). Valkey trên máy khác: `BID_VALKEY=…,ssl=true,sslHost=<tên>`
  (StackExchange.Redis); chỉ chứa bộ đếm giới hạn tốc độ.

## D35. Phát hành gói tích hợp (Phase 12, PROMPT "gói tích hợp")

- Nơi phát hành: **GitHub Packages** của kho này (NuGet và npm), workflow `release-packages.yml` chạy khi đẩy thẻ `v*`, chỉ dùng
  `GITHUB_TOKEN` của workflow (`packages: write`) — không có secret lưu trong kho (kho công khai).
- Phiên bản = thẻ bỏ `v`; `MAJOR.MINOR` **phải bằng** phiên bản hợp đồng ở đầu `docs/05`, không thì workflow dừng trước khi đóng gói
  (`scripts/release/package-version.sh`). `PATCH` cho sửa lỗi của riêng gói. Mã nguồn giữ cùng số (`BlueID.AspNetCore.csproj`,
  `clients/js/package.json`) để bản đóng gói cục bộ không lệch.
- npm trên GitHub Packages bắt buộc scope = chủ kho, nên `@blueid/client` được phát hành dưới tên `@<chủ kho>/blueid-client`
  (đổi tên chỉ lúc đóng gói); sản phẩm cài bằng bí danh npm `"@blueid/client": "npm:@<chủ kho>/blueid-client@^x"` nên mã của sản
  phẩm và tài liệu không đổi. Không chọn npmjs.org: cần tài khoản/secret riêng và gói nội bộ sẽ thành công khai.
- `nuget.config` mẫu dùng `packageSourceMapping` (`BlueID.*` chỉ từ GitHub Packages) chống nhầm gói cùng tên ở nguồn khác.
- CI thường (`ci.yml`) đóng gói thử cả hai (pack, `npm pack --dry-run`, test của `clients/js`) ở mọi lần đẩy.
- Phát hành lại (2026-11-30, BUG-120): một thẻ đã đẩy không bao giờ bị xoá hay gắn lại, kể cả khi lượt của nó hỏng trước khi đẩy gói —
  sửa nguyên nhân rồi phát hành bằng bản vá kế tiếp (`v1.18.0` hỏng → `v1.18.1`). Ai đã thấy thẻ không bao giờ thấy nó trỏ chỗ khác.

## D36. Ứng dụng first-party của sản phẩm: tệp của người vận hành (Phase 12)

- Trước đây chỉ ứng dụng mẫu có ứng dụng first-party (khối `BID_SAMPLE_URL` trong `OAuthSeeder`); `/admin/v1/applications` chỉ tạo
  ứng dụng **bên thứ ba** của một tenant (bí mật, không gắn tài nguyên, phải xin đồng ý). Sản phẩm Blue cần ứng dụng đa tenant,
  first-party, `private_key_jwt`, gắn với tài nguyên của mình (để gọi `/internal/v1`, `/events/v1/poll`) — không có lối nào ngoài
  sửa mã. Chọn **tệp JSON của người vận hành** `BID_PRODUCT_CLIENTS_FILE` (`Seeding/ProductClients.cs`), đọc khi khởi động như các
  biến `BID_RESOURCE_*`: cùng mức tin cậy với cấu hình máy chủ, không có API nào một tenant chạm tới được. Không làm API quản trị
  nền tảng cho việc này (thêm bề mặt tấn công cho việc vài lần trong đời một sản phẩm).
- Mỗi mục: `clientId`, `name`, `resource` (phải là một tài nguyên `BID_RESOURCE_*` đã bật), `redirectUris`,
  `postLogoutRedirectUris`, `backchannelLogoutUri`, `eventEndpoint` (+ `eventBearerToken`, `eventTypes`: tên loại hay mẫu `user.*`) — gắn vào tài nguyên của sản phẩm —, và
  đúng một trong `jwks` / `jwksFile` (chỉ khoá công khai; khoá riêng nằm ở sản phẩm). **Chỉ `private_key_jwt`**, không có bí mật
  chung. Quyền như ứng dụng mẫu: code, refresh, client credentials, token exchange; phạm vi OIDC + phạm vi của tài nguyên mình +
  `directory.*`, `events.poll`, `internal.*`.
- Tuỳ chọn `requirePar` (chỉ nhận yêu cầu đẩy, RFC 9126) và `tokenSigningAlgorithm` (`RS256` mặc định, `ES256`), như ứng dụng do tenant đăng ký.
- URI chỉ `https://`; `http://` chỉ khi môi trường không phải Production (Development/Testing), cùng quy tắc với liên kết IdP (Z3).
- Thời hạn thẻ của tài nguyên sản phẩm (`accessTokenMinutes`, `refreshTokenDays`, docs/05 5.4): chính sách tenant và tài nguyên
  cùng có giá trị thì **giá trị ngắn hơn** được dùng — mỗi bên chỉ làm ngắn đi điều bên kia cho phép (an toàn hơn "tài nguyên ghi đè").
- Tệp sai (trường lạ, thiếu trường, URI không tuyệt đối hoặc `http://` ở Production, khoá riêng trong JWKS, trùng `clientId` hay tài nguyên, tài nguyên chưa
  bật) → **không khởi động**, kèm lý do. Chạy lại là đồng bộ (idempotent); bỏ một mục khỏi tệp không xoá ứng dụng (xoá ở cổng quản
  trị, có nhật ký).

## Bằng chứng Phase 12 (2026-11-29)

- Phép thử: xoá vĩnh viễn không để lại dấu (quét toàn CSDL), xuất dữ liệu đủ, đẩy SCIM song song không tạo trùng.
- Sao lưu/phục hồi thật: `scripts/ops/backup-restore-check.py` 6/6 PASS (`docs/03` mục 6).
- k6 (Release, CSDL đo 100 055 người): API danh bạ p95 71 ms (mục tiêu < 200); trang đăng nhập p95 2,8 ms (< 300); chống dò đạt.
- **Chưa đạt**: refresh 219–277 lượt/giây, rồi **311** sau khi đọc ứng dụng của `client_id` một lần mỗi yêu cầu (`ClientLookup`:
  trước đó bốn chỗ trên đường cấp thẻ mỗi chỗ một truy vấn) — mục tiêu ≥ 500. Đã loại trừ (đo, không đổi): băm bí mật client
  (client công khai PKCE cũng 315/giây), ghi log Information của OpenIddict (302/giây khi tắt), pool kết nối (100 → 227/giây, tệ
  hơn 50). Ảnh SQL sạch một lượt: ~16 câu lệnh, 6 transaction, 3 dòng token ghi mới. Chi phí ~30 ms CPU web + ~23 ms CPU CSDL mỗi
  lượt ⇒ máy 8 nhân ≈ 150 lượt/giây; muốn 500 phải giảm ~3 lần — cần hồ sơ CPU (`dotnet-trace`) của tiến trình web để biết phần
  30 ms nằm ở đâu (máy đo dùng chung 16 luồng với các dự án khác, chưa đủ tách bạch). Hồ sơ `dotnet-trace` (lấy mẫu theo thời gian
  thực, có tải): phần việc CPU lớn nhất là ký JWT RSA (`AsymmetricSignatureProvider.Sign`, 3 chữ ký mỗi lượt: access, id, refresh —
  khoá RSA 3072 bit theo D15), kế đến là ghi dòng token (`CreateTokenEntry` → `SaveChangesAsync`); không có chờ đồng bộ trên đường xử lý
  yêu cầu. Không bỏ `id_token` khỏi phản hồi refresh (OIDC Core 12.2 cho phép, nhưng bỏ một trường là thay đổi phá vỡ theo mục 1
  của hợp đồng), không hạ cỡ khoá: hướng đạt mục tiêu là nhiều nút web (đã có) và CSDL trên máy riêng; đo lại khi có máy chuẩn. Lấy mẫu CPU khi chạy: PostgreSQL ~5 nhân, web ~7 nhân ở ~220 lượt/giây,
  tức ~23 ms CPU CSDL và ~30 ms CPU web mỗi lượt — giới hạn bởi CPU (không phải fsync); mỗi lượt ghi 3 dòng token, đổi trạng thái
  token cũ, đọc phiên/người dùng/chính sách/ứng dụng. Hướng làm: bỏ lưu id token, gom truy vấn ứng dụng/chính sách vào bộ nhớ đệm
  ngắn hạn có làm mất hiệu lực, đo lại trên máy riêng theo chuẩn Phase 0.
- **Đo lại trên bản production** (image Linux, 2 web sau Caddy, k6 trong mạng compose, 2026-11-29). Máy đo là Ryzen 7 7435HS
  **8 nhân / 16 luồng** — đúng cỡ máy của mục tiêu — nhưng cùng lúc chạy Windows, WSL, k6, Caddy TLS và container của dự án khác;
  CPU máy 96 % khi đo. Kết quả theo từng bước:
  - Lần đầu: 500 / "session no longer valid" giữa chừng — PostgreSQL production để `max_connections` mặc định 100 trong khi 4 bản
    × pool 50 = 200 (**BUG-039**). Sửa: `max_connections` = `BID_DB_MAX_CONNECTIONS` (250), `BID_DB_MAX_POOL` có trong compose.
    Sau đó 100 % đúng, **275 lượt/giây**.
  - Sự kiện chờ của CSDL toàn `WALWrite`/`WALSync` (sửa nhận định cũ "không phải fsync"): mỗi lượt 4,71 lần đồng bộ WAL. Gộp những
    gì OpenIddict ghi khi cấp thẻ ở token endpoint (đổi trạng thái thẻ cũ + thẻ mới) vào **một transaction**
    (`OAuth/TokenIssueTransaction.cs`: mở trước `RedeemTokenEntry`, commit khi bắt đầu ghi phản hồi) → 1,98 lần/lượt, và
    nguyên tử: thẻ cũ không bao giờ "đã dùng" mà thiếu thẻ kế tiếp. Cổng một-lần (`auth.used_tokens`) vẫn commit riêng, trước đó.
    Thông lượng gần như không đổi (265/giây): giới hạn là CPU, không phải đĩa.
  - **Id token không có dòng trong `oauth.tokens`** (`IdentityTokenWithoutEntry`): id token không gửi tới API, không thu hồi được,
    chỉ đọc lại làm `id_token_hint` (chữ ký, audience, hạn là đủ; test đăng xuất vẫn đạt). Phản hồi refresh vẫn có `id_token`
    (hợp đồng không đổi). Mỗi lượt còn 2 dòng mới thay vì 3 → **294 lượt/giây**, 53 041/53 041 đúng, p95 518 ms (100 VU).
  - **Thẻ chỉ BlueID đọc ký bằng HMAC-SHA256** (`OAuth/ServerOnlyTokenSigning.cs`: refresh token, mã cấp quyền, device/user code,
    request token; khoá 256 bit dẫn xuất từ khoá chủ, mục đích `openiddict-signing-internal`, không nằm trong `SigningCredentials` nên
    không vào JWKS và không bao giờ ký access/id token; khi kiểm chỉ thêm khoá này cho các loại thẻ đó; thẻ ký RSA cũ vẫn hợp lệ).
    Các thẻ này vốn đã được mã hoá bằng khoá dẫn xuất từ khoá chủ — chữ ký RSA bên trong không ai ngoài BlueID kiểm. Kết quả:
    **352 lượt/giây**, 60 000/60 000 đúng, p95 434 ms (100 VU).
  - Hồ sơ CPU thật của bản production (`dotnet-trace` từ một container SDK dùng chung không gian tiến trình với `web-a`, lấy mẫu theo
    thời gian luồng, 25 giây dưới tải): chữ ký RSA còn lại 6,8 %; `Monitor.Enter` 19,9 % là các luồng chờ khoá console của Serilog
    (18 % bao gồm trong `SafeAggregateSink.Emit`, ~4,6 dòng log mỗi lượt). Thử ghi console trên luồng riêng (`Serilog.Sinks.Async`), đo
    A/B trên CSDL mới, mỗi bản hai lần: bất đồng bộ 324 / 358, đồng bộ 352 / 332 lượt/giây — **không khác biệt đo được** (nhiễu của máy
    dùng chung ≈ ±10 %), nên không thêm package. Thời gian chờ khoá không phải thứ giới hạn thông lượng; giới hạn là CPU của máy.
  - **Dọn dòng thẻ** (BUG-040): mỗi giờ, `PruneAsync` của OpenIddict cho thẻ/uỷ quyền tạo trước 30 ngày (> 14 ngày sống của refresh
    token), cùng chỗ dọn `auth.used_tokens`. Trước đó bảng thẻ lớn mãi, và thông lượng đo trên cùng CSDL giảm dần qua các lần chạy.
  - Kiểm lại transaction bằng test: các dòng mang `xmin` khác nhau dù cùng một transaction — EF bọc mỗi `SaveChanges` trong
    transaction có sẵn bằng một `SAVEPOINT` (transaction con, mã riêng), thêm 2 lượt đi-về mỗi lần lưu. Tắt `AutoSavepointsEnabled` khi
    mở transaction cấp thẻ (lỗi nào cũng phải huỷ cả lần cấp): mọi dòng cùng một `xmin`, test kiểm đúng điều đó. Lượt refresh cũng bỏ
    câu đếm đăng nhập thất bại (mức rủi ro) khi tenant không có chính sách nào — ở đó không có gì dùng tới nó và nó không được ghi
    log. Đo lại (CSDL mới, hai lần): **374 / 351 lượt/giây**, 60 000/60 000 đúng, p95 453 ms.
  - **ES256 theo ứng dụng** (hợp đồng 1.5 — đã cho phép, sản phẩm phải nhận cả RS256 và ES256): cùng máy, cùng điều kiện, CSDL mới, hai
    lần liền nhau — ứng dụng RS256 **327**, ứng dụng ES256 **411 lượt/giây** (60 000/60 000 đúng, p95 455 ms). Chữ ký ECDSA P-256 rẻ hơn
    RSA-3072 nhiều; phần còn lại là CSDL và TLS. Đổi mặc định sang ES256 là đổi D15 (chưa làm, chờ chủ dự án).
  - **Quyết định** (theo chỉ thị 2026-11-25 "chọn phương án an toàn hơn"): **không** đổi cách ký access token (RS256, khoá 3072 bit —
    D15) và **không** bỏ trường nào khỏi phản hồi refresh để đạt 500/giây. Mục tiêu còn mở: 330–360 lượt/giây đo trên máy 8 nhân dùng
    chung (CPU 96 %, cùng k6 và Caddy TLS); phải đo lại trên máy 8 nhân riêng với bộ tạo tải ở máy khác trước khi kết luận.
  - Chi phí trước bước HMAC mỗi lượt ≈ 25 ms CPU web + 14 ms CPU CSDL (luồng logic). Một chữ ký RSA-3072 ≈ 2 ms (openssl speed), 2 chữ
    ký bất đối xứng mỗi lượt là bắt buộc (access token cho sản phẩm kiểm bằng JWKS, id token cho client). Hồ sơ CPU của tiến trình
    web trên bản Release chưa lấy được: lần chuẩn bị bị Claude Code dừng vì máy thiếu bộ nhớ (một tiến trình build Rust của dự án
    khác giữ 4,7 GB). **Mục tiêu 500/giây vẫn chưa đạt** (352 trên máy 8 nhân dùng chung, sau bước HMAC); bước kế: hồ sơ
    `dotnet-trace report topN` của web dưới tải, đo trên máy 8 nhân không chạy gì khác.
- **Nghiệm thu `docker compose up -d`** (image `blueid/server` build thật, project `blueid-trial`, dữ liệu mẫu): 6 container khoẻ, hai
  bản web khởi động cùng lúc không xung đột (khoá tư vấn), `dev-smoke-login.py` qua Caddy **PASS 10/10** (acme 45 người mẫu).
- **Sẵn sàng cao thật** (`scripts/ha-check.py`, 60 giây tải: đăng nhập, khám phá OIDC, API bằng phiên; dừng rồi bật `web-a`, rồi
  `api-a`): lần đầu 7/2 902 lỗi → sửa (BUG-038) → **4 298 thành công, 0 lỗi**; chạy lại **4 373 / 0**. Dòng Error duy nhất trong nhật ký
  là EF Core đọc bảng lịch sử migration lúc CSDL còn trống (lần migrate đầu, vô hại).

## Bằng chứng Phase 11 (2026-11-29)

- `scripts/dev-saml-idp-check.py` với Keycloak 26.4 thật làm SP (môi giới SAML về BlueID): 5 PASS — Keycloak nhận metadata của BlueID,
  người được gán đăng nhập vào Keycloak qua BlueID (tên, họ, email từ thuộc tính SAML), người chưa gán bị BlueID từ chối.
- `dotnet test BlueID.slnx`: 168 unit + 136 tích hợp xanh; bộ kiểm thử tuân thủ OpenID chạy lại (authorize/làm mới có kiểm gán): 5 hồ sơ,
  0 FAILED; `scripts/dev-portal-check.py` (16 trang × 1366/375): 38 PASS; `scripts/dev-federation-check.py` vẫn 13 PASS sau khi đổi Keycloak dev.
- Phép thử: phản hồi SP-initiated và IdP-initiated qua bộ kiểm SP chịu XSW của BlueID; ACS lạ, SP lạ, request hỏng bị từ chối; xoay chứng
  chỉ; OIDC "chỉ người được gán" ở authorize và làm mới; đẩy SCIM tới ứng dụng giả (tạo, nhận tài khoản sẵn có, không đổi, cập nhật, tắt).

## Bằng chứng Phase 10 (2026-11-29)

- **Nghiệm thu** (`scripts/dev-connect-check.py`, OpenLDAP dev 10 000 người / 8 nhóm, BlueID Connect qua Caddy, 13 PASS): lượt đầu
  tạo 10 000 người, 0 lỗi, 346 s; 8 nhóm giữ 10 000 thành viên; BlueID có đúng 10 000 người `LDAP_SYNC` với 10 000 `externalId` khác
  nhau; **chạy lại: 0 tạo, 0 sửa, 10 000 giữ nguyên, 4 s**, vẫn đúng 10 000 người; đổi chức danh trong LDAP → lượt thay đổi đọc 1, sửa 1;
  xác thực chuyển tiếp trong Chromium thật: mật khẩu LDAP vào được, mật khẩu sai bị từ chối, không còn bản mã nào trong BlueID, nhật ký
  tác tử không có mật khẩu.
- **Máy khách SCIM độc lập** (`scripts/dev-scim-conformance.py`, scim2-tester 0.6.6 của dự án python-scim qua Caddy): lượt đầu 87
  PASSED / 10 WARNING / 46 FAILED → sửa BUG-034, BUG-035, BUG-036 → **161 PASSED / 0 WARNING / 20 FAILED**; 20 FAILED còn lại đều thuộc
  các khác biệt có chủ đích ở D25 (members lạ 10, `name.formatted` 4, `locale`/`preferredLanguage` 3, xoá `displayName`/`active` 2,
  loại số điện thoại 2). Bộ sinh dữ liệu của công cụ chỉ được chỉnh theo ràng buộc đã công bố (tên đăng nhập, ngôn ngữ, múi giờ, loại số
  điện thoại, bỏ `manager`).
- `dotnet test BlueID.slnx`: 168 unit + 132 tích hợp xanh; bộ kiểm thử tuân thủ OpenID chạy lại (bước mật khẩu có chuyển tiếp):
  5 hồ sơ, 0 FAILED; `scripts/dev-portal-check.py` (15 trang × 1366/375): 36 PASS.
- Nội dung phép thử: SCIM kiểu Entra, phạm vi theo nguồn, chữ ký tác tử (thân, đường dẫn, phát lại, khoá lạ), chuyển tiếp (đúng,
  sai, tác tử vắng), `SyncEngine`/`PassThroughWorker` thật với danh bạ giả; `ScimTests` (bộ lọc, PATCH, 5 000 bộ lọc ngẫu nhiên).

## Bằng chứng Phase 9 (2026-11-29)

- `dotnet test BlueID.slnx`: 141 unit (có `SamlTests`: XSW1–8 và các lỗi cổ điển) + 123 tích hợp xanh.
- `scripts/dev-federation-check.py` với Keycloak 26.4 thật (Chromium qua Caddy): SAML (JIT) và OIDC (liên kết người có sẵn) toàn PASS.
- `scripts/dev-portal-check.py` (14 trang × 1366/375): 34 PASS.
- Bộ kiểm thử tuân thủ OpenID chạy lại (trang đăng nhập có bước tìm nơi đăng nhập): 5 hồ sơ, 0 FAILED.

## D37. Gói theo thời gian: dùng thử, hết hạn, gia hạn (Phase 12, yêu cầu quản trị tenant 2026-11-29)

- Một gói = một dòng (tenant, SKU) — `Seats`, `ValidTo`, `IsTrial` (dùng thử **bắt buộc** có `ValidTo`), `Status`. Thêm/sửa/gia hạn là
  `PUT /admin/v1/platform/tenants/{id}/subscriptions/{sku}` `{ seats, validTo, isTrial }`.
- **Giấy phép chỉ có hiệu lực khi gói của SKU đó đang sống** (ACTIVE, `ValidFrom ≤ bây giờ < ValidTo`): `Licensing.EffectiveAsync` lọc
  theo gói ở mọi nơi tính giấy phép (thẻ `lic`, API danh bạ). Trước đây giấy phép đã gán còn hiệu lực mãi dù gói đã hết — lỗ hổng
  thật. Việc gán **được giữ**: gia hạn là có lại, không ai phải gán lại.
- Thẻ thôi mang SKU ngay lúc `ValidTo` qua (tính theo giờ, không chờ việc nền). `SubscriptionMonitor` (mỗi phút, chỉ tiến trình chạy
  việc nền — D30) chuyển gói sang `EXPIRED` và phát `user.license_changed` (`removed`) cho mọi người đang giữ SKU, để sản phẩm có
  đệm biết; gia hạn phát `added`. Nhiều nút: mỗi gói kiểm lại dưới khoá tenant.
- Cảnh báo: gói còn ≤ 14 ngày → một thư (mẫu `subscription_expiring` / `trial_expiring`) cho quản trị viên toàn cục của tenant và người
  điều hành nền tảng, đúng một lần cho mỗi `ValidTo` (dấu `ExpiryWarnedAt`, giành bằng một `UPDATE`); đổi `ValidTo` thì cảnh báo lại
  được. Cổng hiển thị "sắp hết hạn"/"dùng thử" cho cả hai phía.

## D38. Trình hướng dẫn tạo tenant, tên miền ban đầu, vùng dữ liệu (Phase 12)

- `POST /admin/v1/platform/tenants` nhận thêm (không bỏ gì): `adminContactEmail`, `dataRegion`, `domainVerified` (mặc định `true` như trước).
  Trình hướng dẫn gửi `domainVerified = false`: tên miền chính chờ bản ghi TXT (`txtName` = tên miền, `txtValue` = `blueid-verify=…`,
  trả về trong `domainVerification`); quản trị viên tenant tự xác minh ở Tổ chức → Tên miền.
- **Tên miền ban đầu** `{slug}.{BID_PLATFORM_DOMAIN}`, đã xác minh sẵn (nền tảng sở hữu tên miền cha — cùng ý với `*.onmicrosoft.com`):
  người dùng phải thuộc tên miền đã xác minh, nên quản trị viên đầu tiên đăng nhập bằng tên ở tên miền này cho tới khi tên miền chính
  được chứng minh, rồi đổi tên đăng nhập nếu muốn.
- Quản trị viên đầu tiên **không có mật khẩu do người điều hành đặt**: thư mời (mẫu `tenant_admin_invite`) tới `adminContactEmail` (hộp
  thư ở tên miền mới thường chưa có) với liên kết đặt mật khẩu dùng một lần, 7 ngày, cùng trang và cùng chính sách với đặt lại mật khẩu.
  Tenant, người, liên kết được tạo trong **một transaction**. `adminPassword` vẫn nhận (người gọi cũ, buộc đổi khi đăng nhập).
- Vùng dữ liệu: bản triển khai phục vụ các vùng `BID_DATA_REGIONS` (mặc định `default`); vùng khác → 400 `data_region_unsupported`.
  Một bản triển khai = một (hoặc vài) vùng có CSDL riêng; dữ liệu một tenant không rời vùng của nó. `dataRegion` hiện trong danh sách,
  chi tiết tenant và gói xuất dữ liệu.

- Slug dành riêng (BUG-071): vì tên miền ban đầu `{slug}.{BID_PLATFORM_DOMAIN}` được xác minh sẵn, slug không được trùng tên máy của
  chính dịch vụ: nhãn của issuer dưới tên miền nền tảng (`id` cho `id.<miền>`) và danh sách cố định (`www`, `api`, `mail`, `chat`, `drive`,
  `site`, `admin`, `portal`, `auth`, `sso`, `autodiscover`, `mta-sts`, …) → 400 `slug_reserved`.

## D39. Trang tenant và tình trạng ở từng sản phẩm (Phase 12)

- `GET /admin/v1/platform/tenants/{id}`: tên miền (kèm bản ghi TXT), số người (thành viên, khách, đang tắt), gói (ghế đã dùng/đã mua,
  dùng thử, sắp hết hạn), lịch sử tạm ngừng và 50 dòng kiểm toán gần nhất của tenant, ngày xoá nếu đã lên lịch.
- Tình trạng ở sản phẩm là endpoint **chuẩn của hợp đồng** (docs/05 7.7), không phải API riêng của từng sản phẩm: BlueID hỏi mọi tài
  nguyên của nền tảng song song, mỗi nơi 5 giây, bằng một JWT 2 phút do chính BlueID ký (`typ blueid-status+jwt`, `aud` = tài nguyên,
  `tid`) — không cấp thẻ OAuth nào, sản phẩm kiểm bằng JWKS như SET. Trả lời sai dạng, lỗi, quá giờ, không có endpoint → "không báo";
  trang không bao giờ hỏng vì một sản phẩm. Gọi từ tiến trình Api (client `blueid-product-status`, ánh xạ host dev như sự kiện).

## D40. Kết thúc tenant: xuất, xoá theo lịch, `tenant.deleted` (Phase 12)

- Xuất: `GET …/{id}/export` — JSON (dạng `blueid-tenant-export/1`) gồm **mọi bảng có `tenant_id`**, mọi dòng của tenant, đọc từ danh
  mục của PostgreSQL (bảng mới tự có mặt), ghi theo luồng. Bỏ mọi cột có tên chứa hash, secret, key, token, password, private,
  ciphertext, encrypted, nonce, salt: vô dụng ngoài bản triển khai này và nguy hiểm trong một tệp xuất. Ghi kiểm toán `tenant.exported`.
- Xoá: `POST …/{id}/deletion` cần gõ lại slug, lý do, thời gian chờ 7–90 ngày. Tenant **bị tạm ngừng ngay** (`tenant.suspended`,
  `reason = deletion_scheduled`: phiên kết thúc, sản phẩm từ chối thẻ); huỷ được tới hạn (`DELETE …/deletion` → mở lại). Có người
  đang bị giữ pháp lý → từ chối lên lịch (409), không phá vỡ việc giữ.
- Đến hạn (`TenantPurger`, 10 phút một lần, vai trò chạy việc nền): **một transaction** — `tenant.deleted` vào outbox (sản phẩm xoá dữ
  liệu của mình), thẻ/uỷ quyền OAuth của người trong tenant và ứng dụng của tenant, phạm vi của tài nguyên của tenant, thiết lập liên
  tenant trỏ tới nó, rồi **mọi bảng có `tenant_id`** (đọc danh mục; thứ tự khoá ngoại tự tìm bằng savepoint). Giữ lại: dòng tenant (trạng
  thái DELETED, làm bia), luồng sự kiện (mang `tenant.deleted`; payload cũ mất trường cá nhân như 7.5a), chuỗi kiểm toán (chỉ ghi thêm).
  Không gửi `user.deleted` cho từng người: một `tenant.deleted` là đủ và không làm ngập sản phẩm. Slug và tên miền dùng lại được.

## D41. Đăng nhập hộ có thời hạn cho hỗ trợ khách (Phase 12)

- `POST …/{id}/support-sessions { userId, reason (≥ 10 ký tự), minutes 5–120 }` → URL `/support/start?ticket=…`: vé 256 bit, chỉ lưu
  SHA-256, **một lần**, 2 phút, chỉ mở được trong trình duyệt đang đăng nhập bằng **chính người điều hành** đã xin (vé lộ ra cũng vô
  dụng với người khác). Ghi kiểm toán ở tenant và ở nền tảng; thư cho mọi quản trị viên toàn cục của tenant và cho chính người được
  hỗ trợ (ai, cho ai, lý do, tới bao giờ).
- Phiên hỗ trợ: `amr = ["support"]`, hạn cố định theo vé (không trượt, cookie không gia hạn), phiên của người điều hành vẫn ở danh sách
  tài khoản của trình duyệt (D33) để chuyển về. Mọi thao tác ghi kiểm toán với tên `support: <người điều hành>`. Thẻ cấp trong phiên
  mang `act { sub: người điều hành, bid_support: true }` (RFC 8693 §4.1, docs/05 5.3).
- Không sửa được tài khoản của người được hỗ trợ: mọi thao tác ghi trên `/me/v1` (mật khẩu, MFA, passkey, mật khẩu ứng dụng, cài đặt)
  → 403 `support_session_read_only`. Đánh giá lại truy cập có điều kiện cho trang BlueID bỏ qua phiên hỗ trợ (hạn đã cố định, người
  điều hành đã tự xác thực ở tenant nền tảng); **ứng dụng** của sản phẩm vẫn theo chính sách của tenant (một chính sách đòi MFA sẽ chặn
  phiên hỗ trợ ở ứng dụng đó — an toàn hơn).
- Bổ sung sau rà soát bảo mật 2026-11-30 (BUG-065): phiên hỗ trợ là **chỉ đọc ở mọi nơi của BlueID** — cả `/admin/v1` (người được
  hỗ trợ là quản trị viên thì người điều hành vẫn chỉ xem: không đặt mật khẩu, gán vai trò, đăng ký ứng dụng có bí mật — những thứ sống
  quá hạn vé) và trang đồng ý (không để lại đồng ý dưới tên người dùng). Dấu "phiên hỗ trợ" lấy từ **dòng phiên** (`support_grant_id`)
  ở mỗi lần kiểm cookie, không tin cookie (chuyển tài khoản/về tenant nhà dựng lại cookie). Phiên hỗ trợ không mở phiên khách sang
  tenant khác (tenant đó không cấp gì). Token Exchange từ phiên hỗ trợ giữ người điều hành ở `act.act` (RFC 8693 §4.1).
- Rà soát lần hai (BUG-068, BUG-069): mọi POST của trang Razor bị từ chối trong phiên hỗ trợ, trừ các trang bắt đầu/kết thúc một lần
  đăng nhập (`SupportPageFilter`; trang mới phải được xếp loại — phép thử quét). Phiên hỗ trợ chỉ hợp lệ khi quyền hỗ trợ còn và **người
  điều hành còn đứng đó**: tài khoản ở tenant nền tảng còn hoạt động và còn vai trò có `platform.tenants.write` — khoá, xoá hoặc gỡ vai trò
  người điều hành là phiên hỗ trợ của họ hết ngay ở yêu cầu kế tiếp; xoá hẳn người điều hành (quyền bị xoá theo) cũng vậy, không lỗi.

## D42. SAML IdP và SCIM ra sau rà soát bảo mật (Phase 12, 2026-11-30)

- **Phiên hỗ trợ không đăng nhập vào ứng dụng SAML** (BUG-074): assertion không có chỗ nói "người điều hành đang thao tác" như `act`
  của OIDC, và phiên của ứng dụng sống quá hạn vé → `/oauth-error?error=saml_support_session`. Ứng dụng OIDC vẫn được (thẻ mang `act`).
- **Đăng nhập lại cho SAML** (BUG-075): ForceAuthn, tần suất đăng nhập, nâng mức xác thực đưa người đã đăng nhập tới
  `/login?fresh=true` (như `/device`), không vòng lặp `/continue` ↔ `/login`.
- **Xoá hẳn người dùng chờ ứng dụng** (BUG-076): còn tài khoản đang hoạt động ở ứng dụng có cấp phát SCIM bật → 409
  `user_still_provisioned`; lượt chạy kế tiếp (≤ 5 phút) tắt tài khoản đó vì người đã bị xoá, rồi mới xoá hẳn (việc xoá tự động thử lại
  ở lượt sau). Cấp phát đã tắt/xoá thì không chặn (không lượt nào tắt được nữa — quyết định của quản trị viên).
- **Token SCIM theo địa chỉ** (BUG-077): đổi `targetUrl` mà không nhập lại token → 400 `outbound_token_required_for_new_url`.
- **Chấp nhận rủi ro**: AuthnRequest không ký, và đăng nhập do IdP khởi xướng (`/saml/{t}/apps/{id}/start`) là GET — một trang khác
  có thể khiến trình duyệt đã đăng nhập đăng nhập vào ứng dụng (login CSRF). Assertion chỉ bao giờ tới ACS đã đăng ký (so khớp chính
  xác), ứng dụng phải được gán; đó cũng là hành vi chuẩn của IdP-initiated SSO. Ứng dụng cần chặn điều này thì dùng luồng do SP khởi
  xướng và kiểm `InResponseTo`.
- **Cấp phát vào (rà soát cùng ngày, BUG-078..082)**: không xoá/khoá được quản trị viên toàn cục **còn hoạt động** cuối cùng, dù ai yêu
  cầu (quản trị viên, SCIM, Connect) → 409 `last_global_admin`; SCIM PUT không có `active` giữ nguyên trạng thái (khoá do quản trị viên
  không bị PUT bật lại — muốn bật thì nguồn gửi `active: true`, nguồn cấp phát vẫn là nơi quyết định); chờ tác tử xác thực chuyển tiếp
  kết thúc bằng cách nào cũng xoá bản mã mật khẩu, dọn hằng giờ quét các yêu cầu quá hạn; JWT tác tử bị từ chối khi `iat`/`exp` ở tương
  lai quá 30 giây so với hiện tại; SCIM chỉ thấy và chỉ gỡ thành viên nhóm thuộc nguồn của mình.
- **Thời gian trả lời với xác thực chuyển tiếp (BUG-118, thay cho rủi ro đã chấp nhận trước đó)**: BlueID ghi thời gian tác tử của mỗi
  tenant thường trả lời (trung bình trượt trên từng nút); một lần đăng nhập vào tên miền của tenant đó mà không chờ tác tử (tên không có,
  người cục bộ, đang bị khoá) được trả lời sau khoảng thời gian ấy (±10 %, tối đa hạn chờ 12 giây) — thời gian không còn cho biết ai là
  người đồng bộ. Phần còn lại (các nút vừa khởi động chưa có số đo) che bằng giới hạn tốc độ và thử thách dò hàng loạt (D12).
- **Liên kết đăng nhập vào (rà soát cùng ngày, BUG-083..085)**: tên miền đã giao cho IdP của tổ chức không đăng nhập bằng **bất kỳ**
  thông tin xác thực nào của BlueID — mật khẩu, passkey, mật khẩu ứng dụng (kiểm mật khẩu ứng dụng trả `federated_domain`, hợp đồng
  1.18): tổ chức khoá người ở IdP và tin vào điều đó; ứng dụng thư của họ dùng OAuth. Một danh tính đã liên kết chỉ đăng nhập được khi
  tên miền **hiện tại** của người đó vẫn giao cho đúng IdP ấy. Tên mặc định từ OIDC: `email` chỉ khi `email_verified` là true, rồi
  `upn`; không bao giờ `preferred_username` (nhiều IdP cho người dùng tự đặt). Quản trị viên tin IdP của mình thì ánh xạ rõ claim
  khác (`attributeMapping.userPrincipalName`, ví dụ Entra ID: `preferred_username` hoặc `upn`).
- **Khách, Token Exchange, thiết bị (rà soát cùng ngày, BUG-086..090)**: mã một lần của khách được tính lượt **trước** khi so (chỉ khi
  còn dưới 5 lượt) — đoán song song không vượt 5 lượt; phiên khách phải đạt đủ chính sách của tenant tài nguyên (MFA, phishing-resistant),
  không chỉ "không bị chặn" — trang khách không có bước nâng mức nên thiếu là từ chối; duyệt mã thiết bị là đồng ý: ứng dụng bên thứ ba
  chỉ nhận phạm vi đã được đồng ý, tenant cấm tự đồng ý thì chỉ đồng ý của quản trị viên mở được, được phép thì việc duyệt ghi đồng ý như
  `/consent`; trang thiết bị hiện nhà phát hành; Token Exchange đánh giá truy cập có điều kiện cho sản phẩm gọi **và** các ứng dụng của
  sản phẩm được gọi (như ở refresh: không tương tác, thiếu là `invalid_grant`).
- **Khôi phục và MFA (rà soát cùng ngày, BUG-091..093)**: vé giữa các bước đăng nhập ghi bước nó được cấp (`mfa` | `enrol`); trang
  ghi danh chỉ nhận vé `enrol` và chỉ cho người **chưa có** yếu tố nào, kiểm ở mọi handler — mật khẩu không bao giờ tự thêm được yếu tố
  mới cho người đã có TOTP/passkey (kể cả khi `acr_values=phr`: người đã có yếu tố mà chưa có passkey thêm passkey ở portal sau khi qua
  yếu tố hiện có). Mỗi lần thử mã (TOTP, thư, mã khôi phục, xác nhận TOTP) được giữ chỗ **trước** khi so — đếm và khoá trong cùng một
  câu lệnh, chỉ khi chưa bị khoá. Người có mật khẩu ở nơi khác (tên miền liên kết, LDAP_SYNC có xác thực chuyển tiếp) không nhận thư đặt
  lại mật khẩu, liên kết cũ cũng không dùng được.
- **Rủi ro còn lại (chấp nhận)**: (a) lần ghi danh yếu tố **đầu tiên** khi chính sách bắt buộc MFA chỉ dựa vào mật khẩu — mã qua thư
  không giải được vì với người dùng BlueMail hộp thư nằm sau chính lần đăng nhập này; che bằng: thư báo yếu tố mới tới địa chỉ liên hệ,
  quản trị viên đặt lại MFA, nhật ký đăng nhập. Tổ chức cần chặt hơn thì cấp tài khoản kèm passkey/TOTP do quản trị viên ghi danh trước.
  (b) Vé giữa các bước là chuỗi mang trong URL (10 phút, gắn security stamp, mã hoá); không gắn với cookie thiết bị. (c) Thu hồi mật khẩu
  ứng dụng và đổi phương thức mặc định không đòi đăng nhập gần đây (thu hồi chỉ bớt quyền; phương thức mặc định không thêm yếu tố).
- **Phân quyền quản trị (rà soát cùng ngày, BUG-094..097)**: tài khoản của **một quản trị viên** (bất kỳ vai trò nào) chỉ quản trị viên
  toàn cục mới đổi được — mật khẩu, MFA, tên đăng nhập, hồ sơ, khoá, xoá, xoá hẳn, nhập CSV → 403 `target_is_administrator`. **Nhóm
  đặc quyền** = nhóm (hoặc nhóm cha ở mọi độ sâu) giữ vai trò sản phẩm, hoặc được nêu trong chính sách truy cập có điều kiện: thêm/gỡ
  thành viên, chủ sở hữu, sửa (cả luật động), xoá chỉ quản trị viên toàn cục → 403 `group_is_privileged` (portal và `/directory/v1`
  thay mặt người; ứng dụng tự hành động đã được quản trị viên toàn cục chấp thuận). Khách không thuộc đơn vị nào: danh sách và gia hạn
  chỉ cho quyền toàn tenant. `/directory/v1` thay mặt một người cho thấy đúng những gì người đó được thấy — tên phạm vi `.all` không mở
  nhóm riêng tư; delta chỉ cho ứng dụng hoặc người đọc được toàn tenant. Người quản lý gán cho ai đó phải nằm trong phạm vi.
- **Rủi ro còn lại (chấp nhận)**: nhóm **động** đặc quyền nhận người theo thuộc tính; quản trị viên người dùng đổi thuộc tính (phòng ban…)
  của một người thường có thể đưa người đó vào nhóm. Khuyến nghị trong docs/02: nhóm mang quyền nên là nhóm gán tay.
- **Sự kiện, API nội bộ, gói sản phẩm (rà soát cùng ngày, BUG-098..102)**: giới hạn `/internal/v1` tính theo ứng dụng **đã xác thực**
  (token kiểm trước bộ giới hạn); token không hợp lệ tính theo địa chỉ — `client_id` giả không làm cạn hạn mức của sản phẩm thật.
  Giữ dữ liệu vì pháp lý lưu **theo từng sản phẩm** (`directory.legal_holds`); `users.legal_hold_until` là mốc muộn nhất còn hiệu lực —
  một sản phẩm chỉ gỡ được của mình; giữ cũ (trước bảng mới) thành "sản phẩm không rõ", tự hết theo ngày. Kéo sự kiện: SET bên nhận đã
  từ chối (`setErrs`) không trả lại nữa. Gói `BlueID.AspNetCore` coi `tenant.deleted` như tạm ngừng vĩnh viễn. Kiểm mật khẩu ứng dụng:
  tên không tồn tại đi cùng đường, cùng đếm và cùng khoá như tên có thật.
- **Lõi OIDC (rà soát cùng ngày, BUG-103..109)**: phạm vi tài nguyên đánh dấu "cần quản trị viên đồng ý" chỉ được cấp bởi đồng ý của
  quản trị viên (cả authorize, trang đồng ý, duyệt thiết bị) — thiếu là `access_denied`, không mở trang đồng ý cho người dùng; ứng dụng
  tenant tự đăng ký không xin được `internal.*`, `events.poll` (`scope_product_only`). Refresh bị từ chối (chính sách, gỡ gán, hạn 90
  ngày, lỗi) trả lại chỗ đã giữ của refresh token — lần thử lại không bị coi là dùng lại. Chuỗi thẻ của device flow mang loại
  `mobileDesktop`. Assertion `private_key_jwt` một lần ở **mọi** endpoint. `/connect/logout` không có `id_token_hint` hợp lệ không kết
  thúc gì — trang BlueID hỏi và đăng xuất bằng POST (chuẩn RP-Initiated Logout: "SHOULD ask"). Introspection báo `active: false` khi
  phiên của thẻ không còn. Phiên khách mở bằng `/switch` mang thời điểm xác thực của phiên nhà (`auth_time`, `max_age`, `prompt=login`).
- **BlueID Connect và portal (rà soát cùng ngày, BUG-110..114)**: đồng bộ đầy đủ không tắt quá 20 % tài khoản đang hoạt động trong một
  lượt (luôn cho phép tới 10) và không tắt gì khi đọc rỗng — đọc thiếu (mất quyền đọc, thuộc tính không còn thấy) không giống người nghỉ
  việc; `Sync:MaxDisablePercent` nâng ngưỡng cho đợt nghỉ việc lớn thật. Tìm kiếm LDAP kết thúc khác `Success` (referral…) là lỗi đọc.
  `keygen` tạo khoá chỉ chủ sở hữu đọc được (0600 / ACL chủ sở hữu) và không ghi đè khoá có sẵn. Hai vòng lặp (đồng bộ, xác thực chuyển
  tiếp) sống qua mọi lỗi. JWE chỉ nhận RSA-OAEP + A256CBC-HS512. Xuất dữ liệu quản trị (GET) cần header `X-BlueID-CSRF` như mọi lệnh
  ghi: điều hướng từ trang khác không ghi kiểm toán giả.
- **Trang đăng nhập (rà soát cùng ngày, BUG-115..117)**: vé đổi mật khẩu bắt buộc đi bằng cookie ngắn hạn (`__Host-bid_pwchange`,
  HttpOnly, SameSite=Strict, 10 phút), không bao giờ trong URL — lịch sử trình duyệt của máy dùng chung không còn chứa nó; đổi xong là
  xoá. Trang đăng nhập khách trả lời giống nhau (và cùng thời gian tối thiểu) dù địa chỉ có được mời hay không, kể cả khi chạm giới hạn
  gửi lại; trang có bộ giới hạn đăng nhập. Dò mật khẩu tính theo địa chỉ IPv4 hoặc **dải IPv6 /64** (`GuessingKeyOf`): giới hạn
  300/phút, khoá theo (tài khoản, địa chỉ), phát hiện dò hàng loạt, mật khẩu ứng dụng.


## D43. Máy khách công khai của sản phẩm (hợp đồng 1.19, 2026-11-30)

- **Cùng tệp `BID_PRODUCT_CLIENTS_FILE`, thêm `"type": "public"`** (mặc định `"confidential"`): ứng dụng desktop và di động của sản
  phẩm là cấu hình của người vận hành như ứng dụng bí mật (D36), không phải dữ liệu tenant sửa được. Mỗi sản phẩm **đúng một** ứng
  dụng bí mật (nó mang cấu hình của tài nguyên: sự kiện, thời hạn thẻ), máy khách công khai thì bao nhiêu cũng được.
- **Đăng ký chặt nhất RFC 8252 cho phép**: redirect loopback chỉ IP (`127.0.0.1`, `[::1]`, không `localhost` — §8.3), cổng tuỳ ý
  (§7.3, `LoopbackRedirects` sẵn có); scheme riêng phải có dấu chấm (tên miền đảo, §7.1); `https`; http tới máy khác chỉ ở
  Development. Máy khách công khai **không được khai** khoá, bí mật, `eventEndpoint`, `backchannelLogoutUri`, thời hạn: sai → không
  khởi động (không nửa chừng).
- **Chỉ mã + refresh, chỉ tài nguyên của sản phẩm**: không client credentials, Token Exchange, thiết bị; không `{issuer}/directory`
  (nên không `internal.*`, `events.poll`, `directory.*`). Thêm chốt ở `/internal/v1` và `/events/v1/poll`: người gọi phải là ứng
  dụng **bí mật** của sản phẩm — máy khách công khai gắn cùng tài nguyên không bao giờ "là sản phẩm", kể cả khi cấu hình sau này lỡ cấp
  phạm vi.
- **Thời hạn refresh riêng** `publicClientRefreshTokenDays` (1–90) khai trên ứng dụng bí mật của sản phẩm (là cấu hình của tài
  nguyên), thay `refreshTokenDays` của tài nguyên cho máy khách công khai; tenant vẫn rút ngắn được (luật "ngắn hơn thắng" của 5.4),
  mốc 90 ngày từ đăng nhập giữ nguyên. Thu hồi theo phiên như mọi máy khách.

## D44. Tài khoản tài nguyên (hợp đồng 1.19, 2026-11-30)

- **Là người dùng** (`AccountType.Resource`, `ResourceKind` SHARED_MAILBOX | ROOM | EQUIPMENT, `capacity`, `location`), không phải
  bảng riêng: địa chỉ và bí danh dùng chung `user_addresses` (một không gian địa chỉ duy nhất với người và nhóm, ràng buộc CSDL sẵn
  có), danh bạ, delta, sự kiện, xoá mềm/khôi phục/xoá hẳn đều có sẵn. Ràng buộc kiểm CSDL: có `resource_kind` khi và chỉ khi là
  RESOURCE; `capacity` chỉ cho ROOM (1–100 000); `location` chỉ cho RESOURCE.
- **Không đăng nhập, nhiều lớp**: `AccountGate` (hoàn tất đăng nhập, mật khẩu ứng dụng, đặt lại mật khẩu) trả `resource_account`;
  `SessionService.CreateAsync` ném lỗi (mọi đường vào kết thúc ở đây) và phiên của tài khoản tài nguyên không bao giờ hợp lệ (phòng
  khi có dòng phiên lọt vào); liên kết IdP không trả về/không tạo liên kết với tài khoản tài nguyên (`federated_user_not_found`, không
  lộ loại tài khoản); không đặt được mật khẩu, MFA, vai trò quản trị, liên kết IdP (422 `resource_account_no_sign_in`). Đăng nhập bằng
  mật khẩu không cần nhánh riêng: không có mật khẩu → luôn `bad_password` qua băm giả, như tên sai mật khẩu.
- **Không giấy phép, không tính ghế** (cách hiểu chặt nhất của "không tính ghế", giống hộp thư dùng chung của Microsoft 365): gán trực
  tiếp bị từ chối; giấy phép của nhóm bỏ qua tài khoản tài nguyên ở `EffectiveAsync`, `HoldersAsync`, `SeatsUsedAsync`. Sản phẩm biết
  một hộp thư dùng chung tồn tại qua danh bạ/sự kiện, không qua giấy phép.
- **Chủ sở hữu = `managerId`** (không thêm cột): một người của tenant; tài khoản tài nguyên không làm quản lý của ai
  (`manager_not_a_person`).
- **Không cho chọn `id`** khi tạo (kể cả để chuyển dữ liệu): `sub` ổn định và không bao giờ dùng lại; sản phẩm ánh xạ khoá của mình
  sang `sub` BlueID cấp (hợp đồng 13).
- **Ứng dụng bí mật của sản phẩm có thêm phạm vi uỷ quyền `directory.readwrite`**: để sản phẩm tự chạy bước chuyển hộp thư dùng
  chung/phòng (hợp đồng 13) với thẻ của một quản trị viên tenant; thẻ chỉ ghi được trong vai trò quản trị của chính người đó (3.3), nên
  sản phẩm không có thêm quyền của riêng nó (không cấp `directory.readwrite.all`).
- Tạo ở cổng (**Tài khoản tài nguyên**) và `POST /admin/v1/resource-accounts` chỉ cho quản trị viên `directory.users.write` toàn tenant
  (tài khoản tài nguyên không thuộc đơn vị tổ chức nào lúc tạo).

## D45. Yêu cầu của BlueDrive và BlueMail gộp vào hợp đồng 1.19 (2026-11-30)

- **BlueDrive + BlueSite = một tài nguyên** (quyết định của chủ sản phẩm): `https://api.drive.<domain>` mang phạm vi, giấy phép, vai trò
  của cả hai. `BID_RESOURCE_SITE` không còn là sản phẩm (`OAuthSeeder.MergedProducts`); tài nguyên cũ (giá trị cũ của biến, hoặc tên
  "BlueSite" ở tenant nền tảng) được gộp lúc khởi động bằng `ApplicationRegistry.MergeResourceAsync` — một giao dịch, idempotent, dời
  mọi thứ trỏ vào id tài nguyên cũ có ý nghĩa lâu dài (gán vai trò ứng dụng, giữ pháp lý — ngày muộn hơn thắng, mật khẩu ứng dụng, luật
  đổi thẻ, ứng dụng gắn tài nguyên) và chủ của scope OpenIddict. Không dời: lịch sử outbox/giao sự kiện (lịch sử, không phải trạng thái).
  Hợp đồng gọi đây là thay đổi MINOR vì chưa sản phẩm nào phát hành dùng `api.site` (BlueSite chưa tích hợp BlueID; BlueDrive xin gộp trong khi chuyển).
- **Sản phẩm của nền tảng đọc danh bạ theo tenant**: chọn `tenant=<tid>` ở client credentials (thay vì delta toàn nền tảng) — mọi API
  danh bạ có sẵn (lọc, delta, ETag) dùng nguyên vẹn, phạm vi của thẻ là một tenant. Điều kiện "sản phẩm phục vụ tenant" = tenant hoạt
  động/dùng thử + gói còn hiệu lực của một SKU của tài nguyên (`ProductTenants`), kiểm lúc cấp thẻ **và** mỗi lời gọi danh bạ (gói hết
  là dừng ngay). Chỉ đọc (`directory.read.all`, `directory.delta`); ghi danh bạ của khách vẫn cần quản trị viên của khách.
- **Sự kiện gói** `tenant.subscription_changed` thay cho `tenant.created`: tenant chưa có gói chưa dùng sản phẩm nào; sự kiện chỉ tới sản
  phẩm sở hữu SKU.
- **Cây đơn vị**: danh sách + sự kiện, không delta (cây nhỏ, đọc lại cả cây là đủ).
- **Hạn mức dung lượng** không vào BlueID: gói của BlueID giữ ghế và thời hạn; thông số riêng của sản phẩm (dung lượng) sản phẩm tự suy
  từ SKU.
- **Giấy phép bằng API**: `POST|DELETE /directory/v1/users/{id}/licenses`, cùng luật với cổng; vai trò (mang quyền) chỉ qua cổng/`/admin/v1`.
  Giấy phép mẫu ở dev theo công tắc riêng `BID_SEED_SAMPLE_LICENSES` (bộ phép thử không bật để các phép thử đếm ghế giữ nguyên), mỗi lần
  khởi động chỉ điền phần còn thiếu (CSDL dev đã có gói do người phát triển tạo vẫn nhận phần còn lại; gói đã có không bị sửa): gói mọi SKU (1000 ghế, không hết hạn), giấy phép `*.standard` gán **trực tiếp** cho quản trị viên và 10 người
  đầu theo tên đăng nhập (người tạo cục bộ ở tên miền mặc định — không chọn người đồng bộ LDAP hay khách); chạy lúc khởi động nên CSDL dev
  đang có cũng nhận, không cần `down -v`.
- **`response_mode=query` trên Chrome (BUG-122)**: thay vì nới `form-action` của mọi trang đăng nhập theo `redirect_uri` (phải đoán ứng
  dụng nào sẽ được trả về từ mọi trang, kể cả MFA/đồng ý/đổi mật khẩu), POST của trang Razor kết thúc bằng chuyển hướng vào giao thức
  (`/connect/`, `/saml/`) trả trang meta refresh (`ProtocolContinuationFilter`, một chỗ cho mọi trang). CSP giữ nguyên `form-action 'self'`.

## D46. Chữ ký ES256 mặc định cho ứng dụng của sản phẩm Blue (2026-11-30, chủ dự án)

- Ứng dụng của sản phẩm Blue — ứng dụng bí mật và máy khách công khai trong `BID_PRODUCT_CLIENTS_FILE`, ứng dụng mẫu — ký access
  token và id token bằng **ES256** khi không khai `tokenSigningAlgorithm` (khai `"RS256"` thì giữ RS256). ECDSA P-256 rẻ hơn RSA-3072
  nhiều (đo D42/P12-08b: 411 so với 327 lượt/giây cùng điều kiện), và gần hết lượt cấp thẻ là của sản phẩm.
- Không phá vỡ: từ hợp đồng 1.5 sản phẩm phải nhận cả RS256 và ES256 (JWKS luôn có khoá RSA và EC); `BlueID.AspNetCore` và
  `@blueid/client` đã kiểm ES256 (phép thử Phase 6).
- **Ứng dụng do tenant đăng ký vẫn mặc định RS256**: OIDC Core 3.1.3.7 — id token mặc định RS256 khi máy khách không khai
  `id_token_signed_response_alg`; ứng dụng bên thứ ba có thể dựa vào đó. Chúng chọn ES256 được (từ 1.5). Logout token, SET vẫn RS256.
  Bộ kiểm thử tuân thủ OpenID dùng ứng dụng RS256 như trước.

## D47. Bỏ chỉ tiêu "refresh ≥ 500 lượt/giây" khỏi đặc tả (2026-11-30, chủ dự án)

- Chủ dự án bỏ chỉ tiêu này (PROMPT mục 7): không có máy 8 nhân riêng để đo; mọi lần đo đều trên máy dùng chung với k6 và các phiên phát
  triển khác (219–411 lượt/giây, CPU bão hoà). P12-08, P12-08b chuyển sang ⏭️ (bỏ qua có lý do); số đo và `tests/perf/` giữ lại để đo khi có
  máy riêng (`tests/perf/dedicated-refresh.sh`). Hai chỉ tiêu hiệu năng còn lại (trang đăng nhập p95 < 300 ms, danh bạ p95 < 200 ms) giữ.

## D48. Khoá chủ trong Vault/OpenBao; delta cây đơn vị và hạn mức theo SKU (hợp đồng 1.20, 2026-11-30, chủ dự án)

- **Khoá chủ** (ASVS 6.4, trước đây ◐ "HSM/KMS ngoài phạm vi"): chủ dự án chọn HashiCorp Vault. Cách **bọc khoá** (envelope) với Transit,
  không gọi Vault cho mỗi lần mã hoá: BlueID mã hoá dữ liệu ở mọi yêu cầu (khoá ký, TOTP, cookie) — đi qua mạng mỗi lần sẽ đặt Vault
  vào đường cấp thẻ; khoá chủ chỉ ở trong bộ nhớ như trước, nhưng không còn ở đĩa/biến môi trường. AppRole chỉ có quyền `decrypt`
  trên đúng khoá đó (bọc là việc của người vận hành), token tối đa 3 lượt dùng, 5 phút, tự thu hồi sau khi gỡ. Một nguồn khoá duy nhất
  (đặt cả hai → không khởi động). `https` bắt buộc trừ loopback; CA riêng qua `BID_VAULT_CA_FILE`. Vault sealed/chưa chạy: chờ có hạn
  rồi dừng (không treo); bị từ chối: dừng ngay. Đọc không thêm gói nào (HTTP của .NET). OpenBao dùng được (cùng API, giấy phép MPL).
- **Delta cây đơn vị**: dùng cùng cơ chế delta theo `change_seq` (đơn vị ghi change log từ 1.19); trước đó (1.19) đã chọn không làm
  vì cây nhỏ — chủ dự án muốn có để BlueDrive đồng bộ như người và nhóm.
- **Hạn mức theo SKU**: con số có tên do sản phẩm đặt và hiểu (BlueID không diễn giải, không nhân ghế); mặc định khai với sản phẩm (cấu
  hình người vận hành, cùng tệp sản phẩm), ghi đè theo gói của tenant bởi người điều hành nền tảng. Trước đó (1.19) đã chọn không làm vì
  "là việc của sản phẩm" — chủ dự án muốn hạn mức đi cùng gói, nơi người điều hành bán gói.

## D49. Tài liệu tham chiếu của gói `BlueID.AspNetCore` là hợp đồng hành vi (1.20, 2026-11-30, chủ dự án)

- Sản phẩm không được phải dịch ngược gói (BlueDrive đã phải làm): chú thích XML đi kèm gói (thiếu → build hỏng, CS1591 với
  `TreatWarningsAsErrors`), docs/11 mục 7 ghi đảm bảo / điều không được dựa vào / nhiều máy chủ cho từng interface; điều không ghi là
  chi tiết bên trong. Mỗi đảm bảo có phép thử chạy gói thật với SET thật; interface công khai mới phải có mục ở docs/11 (phép thử quét).
- Mẫu bộ lưu dùng chung (PostgreSQL, Valkey) nằm trong `samples/SharedStores`, được bộ thử biên dịch và chạy cùng luật với bản trong bộ
  nhớ — tài liệu không chứa mã không chạy.
- Viết tài liệu làm lộ ba chỗ thiếu, sửa luôn (bổ sung, không phá API): `IBlueIdTenants` (R5 của 1.19 không dùng được qua gói),
  `DeltaRound.IsFullSync` (token hết hạn → đồng bộ lại mà sản phẩm không biết phải xoá đối tượng đã mất), bộ nhận đẩy tự trả 500 khi handler
  lỗi (trước đó tuỳ middleware của sản phẩm).
- R13 (khoá phân tán / nhận-giữ nguyên tử): không thêm — thêm thành viên vào `IBlueIdEventStore` phá bản cài của sản phẩm, và giao lại sau
  lỗi/quá giờ vẫn có thể tới hai nút; handler idempotent là đảm bảo duy nhất, ghi rõ.

## D50. BlueID Connect tự cài thành Windows service / unit systemd (2026-12-05, chủ dự án)

- `blueid-connect install [--name N] [--user U]` / `uninstall [--name N]`; `run` chạy dưới host của .NET nên nhận vòng đời của SCM
  (Windows) hoặc systemd (`Type=notify`, báo READY) khi được chúng khởi động, Ctrl+C khi chạy tay. Vòng chạy chết (không phải lệnh dừng)
  → thoát mã 1 để trình quản lý dịch vụ khởi động lại (không bao giờ "tiến trình còn sống mà không đồng bộ", BUG-112).
- **Windows**: tài khoản ảo `NT SERVICE\<tên>` (không LocalSystem: tác tử chỉ cần đọc khoá và ra mạng), khởi động tự động trễ, khởi động lại
  sau 1 phút ×2 rồi 5 phút. Quyền cấp đúng hai chỗ: đọc tệp khoá (ACL riêng chủ sở hữu do `keygen` đặt vẫn giữ), sửa thư mục trạng thái
  `%ProgramData%\BlueID Connect\<tên>`; không quyền nào trên thư mục chương trình. Nguồn Event Log đăng ký lúc cài (tài khoản dịch vụ
  không có quyền tạo).
- **systemd**: người dùng hệ thống riêng (tạo nếu chưa có, không shell), khoá chuyển chủ sang người đó và giữ 0600, `appsettings.json`
  0640 nhóm dịch vụ (có thể chứa mật khẩu bind), bí mật nên để ở `/etc/blueid-connect/<tên>.env` (systemd đọc bằng root). Hộp cát:
  `ProtectSystem=strict`, không capability, `NoNewPrivileges`, `StateDirectory` 0700 là chỗ ghi duy nhất. `MemoryDenyWriteExecute` không bật
  (JIT của .NET cần). Điểm `systemd-analyze security` 3.3.
- Thư mục làm việc của dịch vụ là thư mục chương trình (Windows: đặt lại khi chạy dưới SCM): `BlueId:KeyFile` tương đối được đọc từ đó;
  `install` từ chối nếu khoá không có ở đó (dịch vụ sẽ hỏng lúc khởi động). Trạng thái delta mặc định đổi chỗ khi chạy như dịch vụ
  (`StateDirectory` / ProgramData); lần chạy đầu sau khi chuyển là một lượt đầy đủ — vô hại.
- Lệnh dịch vụ luôn mang `run --name <tên>`: nguồn Event Log và thư mục trạng thái theo tên, đã được chuẩn bị cho đúng tên đó (thiếu thì
  dịch vụ tên khác ghi nhật ký vào nguồn chưa đăng ký và mất quyền ghi trạng thái — bài kiểm thật trên Windows bắt được).
- Không hỗ trợ trình quản lý khác (launchd, OpenRC…): `install` từ chối, chạy `blueid-connect run` dưới trình giám sát riêng.
- Kiểm thật: `python scripts/dev-connect-service-check.py` (systemd làm PID 1 trong container), `scripts/dev-connect-service-check.ps1`
  (chạy với quyền quản trị, Windows service thật dưới "Program Files").

## D51. SAML: đăng xuất một lần, yêu cầu có ký, assertion mã hoá (2026-12-06, chủ dự án)

- **Đăng xuất một lần (SLO)** cả hai chiều, HTTP-Redirect và HTTP-POST nhận vào; BlueID gửi đi bằng HTTP-Redirect (một liên kết, không
  cần trang tự gửi form — CSP `script-src 'self'`). Chuỗi đăng xuất đi qua trình duyệt: từng bên một, chờ LogoutResponse có `InResponseTo`
  khớp yêu cầu BlueID đã gửi (so bằng thời gian hằng), trạng thái còn lại nằm trong cookie bảo vệ `bid_slo` (10 phút, SameSite=None khi
  https vì phản hồi có thể về bằng POST chéo site). Bên không trả lời → người dùng dừng ở đó; **phiên BlueID đã kết thúc trước khi chuỗi
  bắt đầu**, nên không có gì còn đăng nhập ở BlueID. Bên trả lỗi → phản hồi cuối là `PartialLogout`.
- Đăng xuất do BlueID khởi đầu (`/logout` POST, `/connect/logout`): bắt đầu chuỗi sau khi kết thúc phiên; từ form POST đi bằng trang
  meta refresh tới `/saml-logout/next` (như BUG-122: Chrome áp `form-action` lên chuyển hướng sau form). `/connect/logout` kết thúc ở
  `post_logout_redirect_uri` (đã được OpenIddict kiểm) kèm `state`.
- **LogoutRequest nhận vào luôn phải ký**: ứng dụng SAML không đăng ký chứng chỉ ký thì không yêu cầu đăng xuất được (một yêu cầu không
  ký có thể do bất kỳ trang nào tạo — đăng xuất cưỡng bức); IdP luôn có chứng chỉ ký. Kèm: `Destination` đúng địa chỉ, `NotOnOrAfter`
  (lệch 2 phút), dùng một lần (`auth.used_tokens` loại `saml-logout`, 15 phút). LogoutResponse nhận vào: nếu có chữ ký thì phải đúng;
  không ký vẫn được — nó chỉ đẩy tiếp chuỗi của chính trình duyệt này, và phải khớp yêu cầu đang chờ.
- Phiên nào: bảng `apps.saml_sessions` (phiên × ứng dụng, NameID đã phát) và `auth.federated_sessions` (phiên ← IdP: NameID, Format,
  NameQualifier, SPNameQualifier, SessionIndex — đúng những gì phải gửi lại trong LogoutRequest). `SessionIndex` BlueID phát là
  `_` + mã phiên. Bản ghi xoá cùng phiên (dọn phiên cũ, xoá vĩnh viễn người dùng, xoá tenant theo `tenant_id`). LogoutRequest của IdP
  có SessionIndex chỉ kết thúc phiên có SessionIndex đó — trừ phiên mà lúc đăng nhập IdP không gửi SessionIndex (assertion không có
  `AuthnStatement`, Keycloak làm thế): không phân biệt được, nên phiên ấy cũng kết thúc (BUG-124).
- **Yêu cầu có ký (BlueID là IdP)**: ứng dụng đăng ký chứng chỉ ký → mọi AuthnRequest phải ký (Redirect: chữ ký trên chuỗi truy vấn
  **gốc** như đã nhận, không mã hoá lại; POST: chữ ký enveloped ở phần tử gốc, quy tắc XSW của D24). Chỉ RSA-SHA256/512 (SHA-1 từ chối).
  Không đăng ký → như trước (ACS đã đăng ký là hàng rào chính).
- **BlueID là SP**: một khoá SP cho cả hệ thống (`apps.saml_certificates` `use = SP` của tenant nền tảng, RSA 3072, khoá riêng mã bằng
  khoá chủ), trong metadata SP với cả `signing` và `encryption`. Ký AuthnRequest khi IdP muốn (`WantAuthnRequestsSigned` hoặc đặt tay);
  LogoutRequest gửi IdP luôn ký. Cột `use` thêm vào `saml_certificates`; khoá "một chứng chỉ đang dùng" thành (tenant, use).
- **Assertion mã hoá**: gửi đi AES-256-GCM mặc định (CBC chọn được cho SP cũ), khoá bọc RSA-OAEP-MGF1P. Nhận vào: chỉ giải mã khi
  Response **đã có chữ ký hợp lệ** của IdP — CBC không xác thực, giải mã trước khi kiểm chữ ký mở ra padding oracle; mọi lỗi giải mã
  cùng một mã. Chỉ RSA-OAEP (`rsa-oaep-mgf1p`, `xmlenc11#rsa-oaep` với MGF SHA-1/SHA-256), không `rsa-1_5`; tối đa 4 khoá bọc; bản rõ
  phải là đúng **một** phần tử `Assertion` (không DTD); sau khi thay vào, kiểm lại ID trùng và chữ ký riêng của Assertion nếu có.
- Kiểm thật: `python scripts/dev-saml-slo-check.py` — Keycloak thật cả hai vai (BlueID là SP: Keycloak đòi yêu cầu có ký, mã hoá
  assertion, đăng xuất front-channel; BlueID là IdP: Keycloak môi giới tới BlueID với yêu cầu có ký, assertion mã hoá, SLO), đăng xuất
  khởi đầu ở mỗi bên.
- Không làm: SOAP back-channel SLO (cần kết nối máy chủ → máy chủ tới từng SP, ít SP hỗ trợ), `NameID` mã hoá (`EncryptedID`), mã hoá
  phía IdP cho LogoutRequest.

## D52. SCIM: phiên bản (ETag) và sắp xếp (2026-12-06, chủ dự án)

Bối cảnh: D25 để ngỏ `etag` và `sort`. Chủ dự án yêu cầu làm (mục để ngỏ của Phase 10). Hợp đồng 1.21 (thêm, không đổi gì sẵn có).

- **Phiên bản = ETag yếu** `W/"<20 hex>"` (SHA-256 cắt ngắn) trên mọi thứ tài nguyên hiển thị: thời điểm sửa của dòng, thời điểm sửa
  mới nhất và số dòng thành viên còn sống (dòng bị gỡ là xoá mềm nên vẫn giữ thời điểm → gỡ thành viên cũng đổi phiên bản), và thời
  điểm sửa của các đối tượng mà tài nguyên hiện tên (nhóm của người, thành viên của nhóm). Không dựa vào `updated_at` của nhóm một
  mình vì đổi thành viên không chạm dòng nhóm. Phiên bản có thể đổi khi thứ không hiện ra với client đổi (vd. nhóm của nguồn khác):
  chấp nhận — chỉ làm client đọc lại, không bao giờ để lọt ghi đè.
- Có trong `meta.version` (danh sách, GET, POST, PUT, PATCH) và tiêu đề `ETag`; PATCH nhóm (204) chỉ gửi `ETag`.
- **GET + `If-None-Match`** khớp → 304 (kèm `ETag`). **PUT/PATCH/DELETE + `If-Match`** lệch → 412 (khuôn lỗi SCIM, không `scimType`),
  không đổi gì. `*` khớp mọi phiên bản; dạng mạnh và yếu của cùng thẻ coi như nhau; danh sách thẻ cách dấu phẩy.
- **Không bắt buộc `If-Match`** (khác `/directory/v1`, nơi 412 `if_match_required`): Entra ID, Okta và đa số client SCIM không gửi; bắt
  buộc sẽ làm hỏng tích hợp sẵn có. Có `If-Match` thì kiểm **nguyên tử**: một giao dịch giữ khoá tư vấn thư mục của tenant (khoá
  dùng cho mọi thay đổi thành viên từ Phase 4) + `FOR UPDATE` trên dòng, so phiên bản bên trong rồi mới ghi — hai yêu cầu cùng thẻ chạy
  song song: đúng một qua, còn lại 412 (phép thử song song thật).
- **Sắp xếp** `sortBy`/`sortOrder` (`ascending` mặc định, `descending`) trên `GET /Users|/Groups` và `.search` (kể cả `/.search` gốc:
  sắp trong từng loại; thuộc tính một loại không có → loại đó bị bỏ như bộ lọc không áp được). Thuộc tính: người — `id`, `userName`
  (`emails`, `emails.value` = `userName`), `displayName`, `name.givenName/familyName`, `externalId`, `title`, Enterprise
  `department`/`employeeNumber`, `meta.created/lastModified`; nhóm — `id`, `displayName`, `externalId`, `meta.created/lastModified`.
  `id` luôn là khoá phụ nên trang không chồng/lọt. Thuộc tính khác hoặc `sortOrder` lạ → 400 `invalidValue` (an toàn hơn bỏ qua:
  client tưởng đã sắp). Thứ tự chuỗi theo collation của cơ sở dữ liệu.
- `ServiceProviderConfig`: `etag.supported` và `sort.supported` = `true`. Vẫn không làm: `bulk`, `changePassword` (D25).

## D53. Tên miền mang dịch vụ nào: `supportedServices` (2026-12-06, chủ dự án)

Bối cảnh: yêu cầu R9 của BlueMail — `/directory/v1/domains` chỉ có `verified`, `isDefault`, `federated`, BlueMail không phân biệt được
tên miền mà thư ở nơi khác (tổ chức xác minh tên miền ở BlueID để làm tên đăng nhập nhưng thư ở máy chủ riêng; ở dev: `doitac.test`
của Acme là tên miền đối tác, có Postfix riêng). Hợp đồng 1.21 (thêm).

- Mỗi tên miền có `supportedServices` (giống `supportedServices` của Microsoft Graph): danh sách dịch vụ tên miền mang. Hiện chỉ định
  nghĩa `"email"` = thư của tên miền do các sản phẩm Blue lưu giữ. Danh sách rỗng = tên miền chỉ dùng cho định danh (tên đăng nhập,
  liên kết), thư ở nơi khác. Sản phẩm **PHẢI** bỏ qua giá trị chưa biết (thêm giá trị sau này là thay đổi MINOR).
- Tên miền có trước 1.21 và tên miền thêm không nói gì: `["email"]` (đúng hành vi cũ, BlueMail không đổi gì). Cột `text[]` mặc định
  `'{email}'`.
- Quản trị viên đặt khi thêm (`POST /admin/v1/domains` `supportedServices`) hoặc đổi (`PATCH /admin/v1/domains/{id}`), cổng: công tắc
  **Thư** ở Tổ chức → Tên miền. Giá trị lạ → 400 `domain_service_invalid`; chuẩn hoá chữ thường, bỏ trùng, sắp thứ tự.
- Sự kiện: `tenant.domain_verified` thêm `supportedServices`; mới `tenant.domain_updated` `{ domain, supportedServices }` khi tên miền
  **đã xác minh** đổi giá trị (không đổi thì không phát; tên miền chưa xác minh đổi lặng lẽ — sản phẩm chưa từng thấy nó).
- BlueID chỉ nói ý của quản trị viên; BlueID không kiểm MX. Sản phẩm thư vẫn tự quyết cách định tuyến (BlueMail: `mail_routing` do
  quản trị viên của nó chọn); trường này là giá trị mặc định khi tên miền tới.
- Dev: các script kiểm thật thêm `doitac.test` vào Acme (`dev-federation-check.py`, `dev-connect-check.py`, `dev-saml-slo-check.py`) đặt
  nó `[]`; tên miền này không có trong dữ liệu mẫu của seeder (chỉ các script thêm nó), nên giữ lại và đánh dấu thay vì xoá.

## D54. Đổi tên miền (issuer) của một bản cài đặt có dữ liệu (2026-12-06, BlueDrive B10)

Bối cảnh: BlueDrive chuyển BlueID trên máy thử từ `id.14-225-83-93.sslip.io` sang `id.bluestar.com.vn`; `web` dừng lúc khởi động
(`scope_taken`, BUG-125) vì tài nguyên danh bạ mang tên theo issuer (`{issuer}/directory`) và các phạm vi `directory.*` vẫn thuộc tên cũ.

- Lúc khởi động, tài nguyên do BlueID tự gieo (danh bạ, tài nguyên sản phẩm từ `BID_RESOURCE_*`) mà định danh đã đổi được **đổi tên tại
  chỗ**: tài nguyên của tenant nền tảng đang giữ phạm vi của định nghĩa chuyển sang định danh mới (`ApplicationRegistry.RenameSeededAsync`,
  dùng chung `MergeResourceAsync` của 1.19). Giữ nguyên mã tài nguyên nên vai trò ứng dụng, giữ dữ liệu pháp lý, mật khẩu ứng dụng,
  luật đổi thẻ đi theo; quyền `rst:` của mọi ứng dụng được phép hỏi tên cũ chuyển sang tên mới (cả ứng dụng quản trị viên tenant tự tạo).
- Tên cũ không còn được nhận (không giữ bí danh): thẻ cấp cho tên cũ đã hỏng theo issuer cũ; giữ hai tên làm `aud` mơ hồ. Chọn phía chặt.
- Những thứ gắn với tên miền mà BlueID **không** đổi hộ được (ghi ở `docs/04` mục 4a): passkey (RP ID = tên máy của issuer), metadata
  SAML/OIDC ở IdP liên kết và ứng dụng SAML, cấu hình issuer/tài nguyên của các sản phẩm, cookie và phiên đang mở.

## D55. BlueAdmin: tài nguyên riêng và claim `bid_admin_roles` (2026-12-06, chủ dự án — yêu cầu B-01, B-05 của BlueAdmin)

- BlueAdmin (trung tâm quản trị chung, như admin.microsoft.com) đăng ký như mọi sản phẩm Blue: tài nguyên `BID_RESOURCE_ADMIN`
  (phạm vi `admin.center`, không SKU, không vai trò ứng dụng) và ứng dụng bí mật `blueadmin` trong `BID_PRODUCT_CLIENTS_FILE`.
  Nó làm việc bằng thẻ uỷ quyền `{issuer}/directory` của chính quản trị viên — BlueID vẫn kiểm vai trò của người đó ở mỗi lời gọi.
- Claim `bid_admin_roles` (hợp đồng 1.22, mục 5.3): mã vai trò quản trị **toàn tenant** của người dùng trong ID token và access token
  **mọi** tài nguyên, để sản phẩm và BlueAdmin biết ai là quản trị viên toàn cục mà không phải gán `Mail.Admin`… riêng. Chỉ phạm vi
  tenant: vai trò theo đơn vị tổ chức cần danh sách người được quản lý, sản phẩm không có, nên không đưa vào thẻ (chọn phía chặt).
  Là thông tin để hiển thị/điều hướng; quyền thật vẫn kiểm ở máy chủ giữ dữ liệu.
- Các yêu cầu khác của BlueAdmin (`/admin/v1` cho thẻ uỷ quyền B-02/B-03, thẻ tài nguyên sản phẩm B-04, thẻ ứng dụng B-06): làm ở D56.

## D56. BlueAdmin gọi `/admin/v1` và các sản phẩm thay quản trị viên (hợp đồng 1.23, 2026-12-06, chủ dự án — B-02…B-16)

- **`/admin/v1` nhận thẻ** (B-02): `AdminBearerMiddleware` biến thẻ uỷ quyền `{issuer}/directory` của ứng dụng BlueAdmin thành **cùng một
  người** như cookie của cổng (sub, tid, sid), rồi mọi `[RequirePermission]` chạy như cũ. Thẻ không thêm quyền: chỉ thu hẹp (`admin.read` chỉ
  đọc). Kiểm ở **mỗi** lời gọi: phiên còn sống, người còn hoạt động và không phải khách, ứng dụng còn first-party và bật, tenant không tạm
  ngừng — như cookie. Thẻ ứng dụng (`idtyp = app`) không bao giờ vào `/admin/v1` (không có người để kiểm vai trò). Phiên hỗ trợ vẫn chỉ
  đọc. Kiểm toán ghi `via: <client_id>`. Không cần chống CSRF với thẻ (trình duyệt không tự gửi). `admin.read`/`admin.readwrite` chỉ ứng
  dụng gắn với `BID_RESOURCE_ADMIN` xin được (cấp ở `OAuthSeeder`; tenant không đăng ký được, `scope_product_only`).
- **`/admin/v1` vào hợp đồng** (B-03) bằng OpenAPI sinh từ mã (Swashbuckle, tài liệu `v1` chỉ gồm `/admin/v1/*`, tên schema đọc được và không
  trùng), phát ở `/admin/v1/openapi.json` và chép vào `docs/openapi/admin-v1.json`; `AdminOpenApiTests` so hai bản (JSON đã phân tích), nên
  mọi thay đổi `/admin/v1` hiện ra trong diff và phải qua mục 14 của docs/05. Không viết tay lại tài liệu dài: dễ lệch.
- **Phạm vi quản trị trên sản phẩm** (B-04): `mail.admin`, `chat.admin`, `drive.admin` (uỷ quyền) và vai trò ứng dụng `AdminCenter.Read`
  (thẻ ứng dụng theo tenant, B-06) — chỉ BlueAdmin: ứng dụng của chính sản phẩm không xin được (sản phẩm không tự cấp quyền quản trị cho
  mình), tenant không đăng ký được, Token Exchange không chuyển được, `AdminCenter.Read` không gán được (`app_role_reserved`). Sản phẩm tự
  quyết nghĩa, luôn cùng vai trò của người.
- **Thẻ ứng dụng của BlueAdmin theo tenant** (B-06): danh bạ và tài nguyên sản phẩm của **mọi tenant đang hoạt động/dùng thử** (BlueAdmin
  không bán theo SKU, nên luật "có gói còn hiệu lực" của D42 không áp được); thẻ tài nguyên sản phẩm không phạm vi, chỉ `roles =
  ["AdminCenter.Read"]`. `/internal/v1/tenants` trả mọi tenant đó với mọi gói. Sản phẩm khác giữ nguyên luật cũ.
- **Vai trò quản trị BlueID chỉ gán cho người** (B-10, chọn phía chặt): gán cho nhóm làm quyền quản trị thay đổi theo thành viên nhóm (kể
  cả nhóm động, đồng bộ từ LDAP/SCIM) — một đường leo thang khó thấy; `PermissionService`, `bid_admin_roles`, `AdminReach` đều chỉ đọc gán
  trực tiếp. Vai trò của sản phẩm (`Drive.Admin`…) đã gán được cho nhóm và vẫn thế. `GET /admin/v1/admin-roles` nói rõ `assignableTo`.
- **Mật khẩu sinh bởi BlueID** (B-03, B-15): `reset-password` không kèm mật khẩu → CSPRNG, ≥ 20 ký tự (hoặc độ dài tối thiểu của tenant nếu
  lớn hơn), đủ 4 loại ký tự; trả **một lần** trong trả lời, không lưu dạng đọc được, không ghi nhật ký. BlueID **không gửi mật khẩu qua
  thư** (thư không phải kênh bí mật; người dùng đặt mật khẩu qua liên kết đặt lại là đường đã có).
- **Tình trạng công khai** (B-09): `/health/status` mới, chỉ tên + trạng thái hai thành phần (đăng nhập, cơ sở dữ liệu), `no-store`, 503 khi
  hỏng. `/health` và `/health/ready` không đổi (proxy và điều phối dùng chúng; không đưa vào hợp đồng).
- **Hồ sơ tổ chức** (B-03): `tenant.tenants.profile` jsonb (địa chỉ, quốc gia ISO 3166-1 alpha-2, điện thoại, người liên hệ kỹ thuật); gửi
  cả khối, kiểm độ dài/định dạng, trường trống = xoá. Không có tính năng nào của BlueID đọc nó: chỉ để hiển thị.
- Đã có sẵn, chỉ ghi vào hợp đồng: giấy phép theo nhóm (B-12), nhật ký với `before` (B-13), nhóm và luật động (B-14), `prompt=login`/`max_age`
  (B-08; thêm phép thử `max_age=0`). B-16 (khởi tạo dữ liệu ở sản phẩm khi tenant mới) là việc của sản phẩm: BlueID đã phát
  `tenant.subscription_changed`; không thêm gì.

## D57. Người nghỉ việc thành hộp thư dùng chung (hợp đồng 1.24, 2026-12-07, BlueMail R10)

Bước nghỉ việc `convertToShared` của trung tâm quản trị: hộp thư dùng chung của BlueMail là tài khoản tài nguyên `SHARED_MAILBOX` của
BlueID (1.19), nên chỉ BlueID đổi được. Quyết định (chọn phía an toàn khi có lựa chọn):

- **Một API, một chiều**: `POST /admin/v1/users/{id}/convert-to-shared-mailbox` `{ managerId? }`. Chỉ `SHARED_MAILBOX` (người thành phòng
  hay thiết bị không có nghĩa). Không có chiều ngược: tài khoản tài nguyên đã mất mọi thông tin đăng nhập; muốn có lại người thì tạo mới.
- **Giữ**: `sub`, sign-in name, bí danh, tên, nhóm (danh sách phân phối vẫn đúng), đơn vị tổ chức, trạng thái (đã khoá thì vẫn khoá —
  BlueID không tự mở). **Mất, cùng giao dịch**: phiên (+ thu hồi kênh sau), mật khẩu, yếu tố thứ hai, mã khôi phục, "nhớ thiết bị",
  liên kết đặt lại đang chờ, mật khẩu ứng dụng, liên kết IdP, vai trò quản trị, vai trò sản phẩm gán trực tiếp, giấy phép trực tiếp (giấy
  phép theo nhóm tự thôi áp vì `Licensing` bỏ qua tài khoản tài nguyên). Đồng ý đã cấp cho ứng dụng giữ nguyên: không còn phiên nào dùng.
- **Sự kiện**: `user.converted` (loại mới, chỉ thêm) **và** các sự kiện thu hồi sẵn có (`user.sessions_revoked` lý do `user_converted`,
  `user.credentials_changed`, `role.assignment_changed`, `user.license_changed`) — sản phẩm chưa biết loại mới vẫn ngắt ngay.
- **Từ chối thay vì tự sửa**: người còn quản lý người khác hay sở hữu tài khoản tài nguyên (`user_has_direct_reports` — tài khoản tài
  nguyên không làm quản lý/chủ của ai, 1.19; giao lại là quyết định của quản trị viên); người do SCIM/LDAP đồng bộ (`user_source_managed`
  — nguồn sẽ đẩy lại là người hoặc xoá luôn cả hộp thư); tài khoản truy cập khẩn cấp; quản trị viên toàn cục cuối cùng; chính mình; khách.
- **Ai được làm**: `directory.users.write` toàn tenant — như tạo tài khoản tài nguyên (nó không thuộc đơn vị tổ chức nào).

## D58. Người điều hành nền tảng cho chạy thử tự động ở dev (2026-12-07, BlueAdmin B-21)

Tài khoản điều hành duy nhất của dev (`admin@blue.test`) bắt đổi mật khẩu lần đầu và dùng chung giữa các nhóm: một bài kiểm tra tự động
đổi nó thì hỏng tài liệu và việc của người khác. Quyết định:

- Biến `BID_SEED_DEV_OPERATOR=<upn>` (dev: `e2e-operator@blue.test` trong `deploy/.env.dev`): lúc khởi động, nếu chưa có thì tạo người đó
  trong tenant nền tảng với vai trò `PLATFORM_ADMIN`, mật khẩu = `BID_SEED_USER_PASSWORD`, **không** bắt đổi. Đã có (kể cả đã đổi mật
  khẩu) thì để yên — BlueID không đặt lại mật khẩu ở mỗi lần khởi động.
- **Chỉ ở `ASPNETCORE_ENVIRONMENT=Development`**: ở môi trường khác biến bị bỏ qua (ghi cảnh báo), kể cả bản thử nghiệm/đào tạo có dữ liệu
  mẫu — một người điều hành có mật khẩu công khai trong kho mã là quyền cao nhất của hệ thống. Compose sản xuất không truyền biến này.
- Tên đăng nhập phải ở tên miền đã xác minh của tenant nền tảng (như mọi người dùng). Phép thử: `DevOperatorSeedTests`.

## D59. Nhóm đã xoá khôi phục được 30 ngày (hợp đồng 1.25, 2026-12-07, BlueAdmin B-19)

- Mọi đường xoá nhóm đặt `groups.restore_until = xoá + 30 ngày` (như người, `RestoreWindow`). Những gì đi theo nhóm (địa chỉ, thành viên,
  chủ sở hữu, lồng nhau hai chiều, giấy phép, vai trò sản phẩm) mang **đúng thời điểm xoá** của nó; khôi phục chỉ trả lại các dòng đó —
  liên kết đã gỡ trước đó không quay lại. Không cần bảng mới.
- **Địa chỉ không giữ chỗ** trong 30 ngày (khác người): trước 1.25 địa chỉ của nhóm đã xoá dùng lại được ngay; giữ chỗ sẽ đổi nghĩa cái đã
  có. Đổi lại: địa chỉ đã bị lấy thì khôi phục bị từ chối cả gói (`group_mail_taken`), không khôi phục nửa vời.
- Lồng nhau kiểm lại như khi thêm (vòng, độ sâu D18); liên kết không hợp lệ nữa thì **bỏ qua và báo** (`skippedNestings`) thay vì từ chối
  cả việc khôi phục — người quản trị thấy rõ và tự xử.
- Đặc quyền (BUG-095): trả lại vai trò sản phẩm, chỗ trong nhóm đặc quyền hay chính sách truy cập là trao lại quyền → chỉ quản trị viên toàn
  cục (`roles.write`). Nhóm SCIM/LDAP không khôi phục ở BlueID (nguồn sẽ xoá lại).
- Xoá hẳn = `restore_until` về null + `group.deleted` `permanent = true` (tác vụ dọn người đã xoá làm luôn việc này); dòng nhóm vẫn ở lại
  như trước 1.25 (nhóm không chứa dữ liệu cá nhân). Nhóm xoá trước 1.25 không có `restore_until`: coi như đã xoá hẳn.

## D60. Chính sách tự đặt lại mật khẩu của tenant (hợp đồng 1.25, 2026-12-07, BlueAdmin B-20)

- Bảng `policy.self_service_reset_policies` (một dòng mỗi tenant). **Không có dòng = hành vi trước 1.25** (bật cho mọi người, thư phụ rồi
  địa chỉ chính, yếu tố thứ hai nếu có) — không tenant nào đổi hành vi khi nâng cấp.
- Đối tượng: mọi người hoặc thành viên (mọi cấp) của ≤ 20 nhóm. Cách nhận liên kết: thư phụ (phương thức mã qua thư đã đăng ký) và/hoặc
  địa chỉ chính. Yếu tố thứ hai: `IF_REGISTERED` (như cũ) hoặc `REQUIRED` (người không có ứng dụng xác thực/passkey không tự đặt lại được;
  hộp thư một mình không đủ lấy tài khoản). Không có SMS/câu hỏi bảo mật: BlueID không có các phương thức đó.
- Lưu chính sách **huỷ mọi liên kết đang chờ** của tenant; mở liên kết còn kiểm lại chính sách (người đã ra khỏi nhóm). Trang quên mật khẩu
  vẫn trả lời như nhau (không lộ ai được phép).
- Thư mời quản trị viên đầu tiên (D38) không phải tự đặt lại: mục đích thẻ riêng `ADMIN_SETUP`, không theo chính sách (tắt tự đặt lại không
  được khoá tenant mới khỏi người quản trị đầu tiên).

## D61. Mời khách từ sản phẩm (hợp đồng 1.26, 2026-12-07, BlueChat R1)

- Lời mời từ sản phẩm luôn **thay mặt một người** (phạm vi uỷ quyền `directory.guests.invite`), không có phạm vi ứng dụng `…invite.all`: chính
  sách "ai được mời" chỉ kiểm được khi biết người mời, và lời mời là thư gửi tới địa chỉ ai đó gõ vào — phải có người chịu trách nhiệm.
- Sản phẩm lấy thẻ đó bằng Token Exchange thẻ của người dùng cho sản phẩm, **không cần luật** của nền tảng: phạm vi chỉ mở đúng việc chính sách
  của tenant đã cho người đó làm, nên luật thêm không bảo vệ gì. Chỉ ứng dụng first-party; `act.client_id` ghi sản phẩm.
- Bảng `policy.guest_invitation_policies` (một dòng mỗi tenant): `whoMayInvite` `NOBODY | ADMINS | MEMBERS`, tên miền `ALL | ALLOW | BLOCK`
  (≤ 500, gồm tên miền con). **Không có dòng = `ADMINS`, `ALL`** = hành vi trước 1.26 (thành viên thường không mời được tới khi quản trị viên
  mở). Khách không bao giờ mời được (API danh bạ của khách chỉ đọc hồ sơ của mình). `NOBODY` và luật tên miền áp cả cho API quản trị.
- Lời mời từ sản phẩm kiểm cài đặt liên tenant của **cả hai** tổ chức ngay khi mời (API quản trị vẫn như cũ: kiểm khi khách đăng nhập) — không
  để sản phẩm thêm vào nhóm một người không bao giờ vào được.
- Địa chỉ đã là khách → trả khách đó (200, `existing`), không thư thứ hai; hai lời mời cùng lúc → cả hai nhận cùng khách (đụng chỉ mục duy nhất
  thì đọc lại). Giới hạn 200 lời mời/giờ mỗi tenant (chống dùng sản phẩm để gửi thư rác).

## D62. API của ứng dụng tab và sản phẩm được uỷ quyền trước (hợp đồng 1.26, 2026-12-07, BlueChat R2)

- Ứng dụng do tenant đăng ký bật được **một** API: định danh cố định `api://{clientId}` (duy nhất theo cách dựng, không phải chứng minh sở hữu
  URL), **một** phạm vi cố định `access_as_user`. Không cho tenant tự đặt phạm vi: tên phạm vi trong BlueID là duy nhất toàn hệ thống
  (`ApplicationRegistry`), và tab chỉ cần "người này, qua sản phẩm này".
- Uỷ quyền trước theo **tài nguyên sản phẩm Blue** (không theo `client_id` web/desktop như yêu cầu nêu): thẻ luôn do máy chủ sản phẩm xin, từ
  thẻ của người dùng cho sản phẩm do bất kỳ máy khách nào của sản phẩm lấy — khai `bluechat-web` hay ứng dụng desktop không thêm gì mà phải sửa
  mỗi khi sản phẩm có máy khách mới. Chỉ sản phẩm Blue (`BID_RESOURCE_*`, trừ BlueAdmin): ứng dụng của tenant khác không được tự cho mình quyền
  xin thẻ thay người.
- Cách xin: Token Exchange (mục 9 của docs/05), không phải refresh token với `resource` khác — giữ nguyên luật BUG-126 (refresh token chỉ cho tài
  nguyên của nó). Bộ kiểm quyền tài nguyên của OpenIddict (`Exchange.ValidateResourcePermissions`) được thay bằng bản giống hệt trừ yêu cầu đổi
  thẻ tới `api://…` (`TabApis.ResourcePermissions`), OidcController kiểm uỷ quyền trước thay nó. Không gửi `scope` (tên phạm vi không nằm trong
  danh mục phạm vi của OpenIddict).
- Không refresh token, tối đa 15 phút: không có gì phải thu hồi ngoài việc từ chối lần đổi kế tiếp. Kiểm như mọi lần vào ứng dụng: tổ chức dùng
  ứng dụng, gán, truy cập có điều kiện cho cả ứng dụng tab và sản phẩm. Sự kiện `app.preauthorization_changed` cho sản phẩm bỏ thẻ sớm.
- Uỷ quyền trước là đồng ý của quản trị viên cho cả tổ chức; người dùng không rút riêng được (như Entra).

## D63. Truy cập bên ngoài và kết nối trực tiếp (hợp đồng 1.26, 2026-12-07, BlueChat R6)

- Bốn giá trị mới nằm trong cài đặt liên tenant sẵn có (`policy.cross_tenant`, jsonb `inbound`/`outbound`: `externalAccess`, `directConnect`),
  không bảng mới: một chỗ cho mọi quan hệ với một tổ chức, cùng cách đặt theo đối tác (`partnerDomain` 1.14). Dòng đối tác không đặt → theo dòng
  mặc định (khác cài đặt khách, vốn luôn đủ trên mỗi dòng) — nhờ đó có cả ba kiểu: cho tất cả, danh sách cho phép, danh sách chặn.
- **Mặc định tắt** (an toàn hơn; Teams mặc định mở truy cập bên ngoài nhưng ở BlueID chưa tổ chức nào chọn): không tenant nào tự dưng nói chuyện
  được với tổ chức khác khi nâng cấp.
- Hai bên phải cùng cho (ra của bên này và vào của bên kia). Sản phẩm đọc kết quả đã tính cho một cặp (không đọc cài đặt thô của tenant khác).
- Tra người tổ chức khác chỉ khi cặp đã được phép, từ chối trước khi tìm (không dò được ai có tài khoản ở đâu); chỉ thành viên đang hoạt động.
  Tên miền → tenant chỉ lộ những gì home realm discovery đã lộ.
- Sự kiện `tenant.cross_tenant_changed` một cái ở tenant đổi cài đặt, kèm đối tác (hoặc `null` = mặc định): sản phẩm nền tảng nhận sự kiện của
  mọi tenant nên tự đọc lại các cặp liên quan.

## D64. Tài nguyên BlueOffice (hợp đồng 1.26, 2026-12-07, BlueOffice R-OFFICE-01)

- `BID_RESOURCE_OFFICE`, tên "BlueOffice" (BlueDoc, BlueSheet, BlueSlide một máy chủ, một tài nguyên — như BlueDrive + BlueSite). Phạm vi
  `office.read`, `office.write`, `office.admin` (chỉ BlueAdmin, D56); vai trò `Office.Admin`, `AdminCenter.Read`; nhóm trong thẻ `SECURITY`.
- **Một SKU** `office.standard`: chưa ai định nghĩa hạng cao hơn khác gì; thêm `office.premium` sau là thay đổi MINOR, không phá gì. Dev cấp sẵn
  gói và giấy phép như mọi SKU `*.standard` (`SampleDataSeeder`).
- Luật Token Exchange BlueOffice → BlueDrive (R-OFFICE-02, nếu cần) là cấu hình của nền tảng (`/admin/v1/platform/exchange-rules`), không phải
  thay đổi hợp đồng.

## D65. Phạm vi và vai trò ứng dụng của BlueChat cho Bot API (hợp đồng 1.26, 2026-12-07, BlueChat R4)

- Nhận nguyên danh sách của BlueChat (tên do sản phẩm đặt, đối chiếu quyền Microsoft Graph): chín phạm vi uỷ quyền, trong đó `channel.messages.read`,
  `team.manage`, `meetings.artifacts.read` cần quản trị viên đồng ý (đọc nội dung người khác viết, đổi tổ chức nhóm); tám vai trò ứng dụng.
- Không có phạm vi "đăng ký nhận thay đổi": quyền đăng ký đi theo quyền đọc (như Graph), BlueChat tự kiểm.
- Vai trò ứng dụng (cả `Chat.Bot`) cấp bằng cơ chế sẵn có: quản trị viên tenant gán vai trò cho ứng dụng — đó là đồng ý của quản trị viên, một lần;
  chúng nằm trong `ApplicationOnlyRoles` (không hiện như vai trò của người). BlueID không giữ chuyện bot cài ở nhóm nào (RSC): việc của BlueChat.
- Giới hạn ghi rõ trong hợp đồng: thẻ client credentials của ứng dụng nhiều tenant chỉ mang tenant của nhà phát hành; thẻ cho tenant đã thêm ứng dụng
  là thay đổi sau (chưa ai yêu cầu).

## D66. Vai trò quản trị sản phẩm (hợp đồng 1.27, 2026-12-07, BlueOffice R-OFFICE-03)

- `MAIL_ADMIN`, `CHAT_ADMIN`, `DRIVE_ADMIN`, `OFFICE_ADMIN` là vai trò quản trị BlueID **cố định** (bảng `AdminRoles.BuiltIn`, quyền rỗng), không
  phải danh sách mỗi tài nguyên tự khai lúc chạy như ví dụ `adminRoles` cũ ở docs/05 3.1: bốn sản phẩm đã biết, tên cố định giữ được hợp đồng
  ổn định, và không mở đường cho tài nguyên do tenant đăng ký tự đặt mã vào `bid_admin_roles`.
- Không quyền BlueID nào: người có `OFFICE_ADMIN` không đọc danh bạ hay đổi gì ở `/admin/v1`; cần thì gán thêm vai trò BlueID. Sản phẩm
  và BlueAdmin quyết định phần quản trị của sản phẩm.
- Chỉ toàn tenant (không có quyền nào để thu hẹp theo đơn vị), chỉ cho người (D56). Luôn liệt kê và gán được, kể cả khi bản cài đặt
  chưa bật sản phẩm đó (mã vô hại; danh mục khỏi phụ thuộc cấu hình).
- Người có chúng tính là quản trị viên ở mọi chỗ BlueID hỏi "có vai trò quản trị không" (BUG-094: chỉ quản trị viên toàn cục đổi được tài
  khoản đó; bộ lọc `isAdmin`) — hướng an toàn: một quản trị viên hỗ trợ không chiếm được tài khoản quản trị sản phẩm.

## D67. Chính sách nhóm: đặt tên và hạn dùng (hợp đồng 1.28, 2026-12-07, BlueAdmin B-22)

- Một bảng `policy.group_policies` mỗi tenant (không có hàng = mặc định: không đặt tên, hạn dùng tắt — hành vi trước 1.28). Kiểm tên ở
  **một chỗ**: `DirectoryWriter.CreateGroupAsync`/`UpdateGroupAsync` (mọi đường tạo/đổi tên nhóm đều đi qua đó).
- Tiền tố/hậu tố được **BlueID thêm vào** thay vì bắt người gõ: cổng, BlueAdmin, sản phẩm khỏi phải tự ghép; thêm hai lần không đổi gì
  (đã có thì không thêm). Chỉ chữ cố định — biến kiểu phòng ban sẽ làm tên đổi theo thuộc tính người tạo, khó đoán và khó kiểm thử.
- Từ chặn so **trọn từ** (chuỗi chữ/số), không phân biệt hoa thường, cụm nhiều từ phải liền nhau: so chuỗi con sẽ chặn nhầm ("ceo" trong
  "ceosoft"). Kiểm trên tên người gửi, trước khi thêm tiền tố/hậu tố.
- Nhóm do SCIM/LDAP đồng bộ **không** theo đặt tên và hạn dùng (khác đề xuất "cả SCIM"): tên và vòng đời do hệ thống nguồn giữ; thêm
  tiền tố làm máy khách SCIM thấy tên lệch và gửi lại mãi, từ chối tên làm hỏng đồng bộ, tự xoá nhóm đồng bộ thì vòng sau tạo lại. Giống
  B-19 (khôi phục nhóm đồng bộ → `group_source_managed`).
- Nhóm **đặc quyền** (BUG-095: giữ vai trò sản phẩm, có trong chính sách truy cập có điều kiện) không tự hết hạn: xoá nhóm có trong
  điều kiện "bao gồm" của chính sách sẽ thu hẹp nơi chính sách áp — hướng kém an toàn; thay đổi chúng vốn cần quản trị viên toàn cục.
- Ngày hết hạn **tính lúc đọc** (lần gia hạn cuối hoặc lúc tạo + `days`, không sớm hơn `since` + 30 ngày), không lưu từng nhóm: đổi chính
  sách không cần cập nhật hàng loạt. `since` đặt lại khi đổi phần hạn dùng, nên bật chính sách không xoá ngay nhóm cũ. Mỗi nhóm chỉ lưu
  `renewed_at` và mốc nhắc đã gửi (`expiry_notice_for`, `expiry_notices`) — mốc gắn với một ngày hết hạn, đổi ngày thì nhắc lại từ đầu.
- Nhắc 30, 15, 1 ngày trước (như Entra); chủ sở hữu nhận thư, không có chủ sở hữu thì quản trị viên toàn cục — nhóm vẫn hết hạn (nhóm vô
  chủ là thứ chính sách này muốn dọn). Hết hạn = xoá mềm như B-19 (khôi phục 30 ngày); khôi phục = gia hạn, nếu không vòng sau xoá lại.
- Gia hạn không đổi quyền ai nên không cần quản trị viên toàn cục cho nhóm đặc quyền; nhóm không thuộc diện vẫn gia hạn được (không lỗi):
  phạm vi chính sách có thể đổi sau.
- `ETag`/`If-Match` chỉ ở `policies/groups` (BlueAdmin đề xuất; danh sách từ chặn dài dễ ghi đè nhau), `If-Match` tuỳ chọn để giữ khuôn
  các chính sách khác; kiểm dưới khoá tenant nên hai lần ghi cùng thẻ không cùng qua.
- Việc chạy: `GroupExpiryMonitor` (nút có việc nền, mỗi giờ), chỉ tenant đang hoạt động có bật hạn dùng. Nhiều nút: nút nào dời được mốc
  nhắc (`UPDATE … WHERE` mốc cũ) thì gửi, nên mỗi mốc một thư; xoá trùng thì nút sau gặp `group_not_found` và bỏ qua.

## D68. Tự cấp giấy phép, lỗi đọc thân yêu cầu theo trường (hợp đồng 1.29, 2026-12-07, BlueAdmin B-23)

- Gán **lúc cấp thẻ**, ở `DirectoryClaims.ForUserAsync` (mọi đường cấp thẻ người dùng cho một tài nguyên đi qua đó: mã, refresh, đổi thẻ,
  thiết bị) — thẻ đầu tiên đã mang SKU, sản phẩm khỏi phải bắt người dùng đăng nhập lại. Gán bằng chính `AssignLicenseAsync` (khoá tenant,
  kiểm ghế, sự kiện, kiểm toán) nên không có đường gán thứ hai. Hai thẻ cùng lúc: một bên gặp `license_already_assigned`, coi như đã có.
- Chỉ người thuộc tenant (`member`): khách và tài khoản tài nguyên không giữ ghế của tenant (D44; khách là người ngoài, mỗi ghế là tiền).
- Một SKU mỗi tài nguyên: một sản phẩm nhiều hạng (vd. `mail.standard`, `mail.premium`) thì tự cấp hạng nào phải do quản trị viên chọn rõ,
  không đoán. Lưu chỉ danh sách SKU (`policy.license_auto_claim_policies.skus`): tài nguyên suy ra từ SKU, khỏi lưu hai thứ có thể lệch nhau.
- **Mỗi người mỗi SKU một lần**, xét theo mọi hàng `license_assignments` trực tiếp của người đó (kể cả đã xoá mềm): quản trị viên gỡ giấy phép
  thì người đó không tự nhận lại ở thẻ sau — hướng an toàn cho chi phí và cho ý định của quản trị viên. Muốn cấp lại thì gán tay.
- Hết ghế, gói hết hạn: thẻ vẫn cấp, không có SKU; không báo lỗi cho người dùng ở bước đăng nhập (sản phẩm đã xử lý `lic` rỗng).
- Lỗi đọc thân yêu cầu: giữ mã `bad_request` (máy khách cũ đọc `errors[0].code` không đổi), thêm `field` từ đường dẫn JSON của ModelState
  (`$.naming.prefix` → `naming.prefix`). Không thêm mã mới: nghĩa không đổi, chỉ thêm chỗ.

## D69. Danh xưng, cách đọc tên; liên hệ hỗ trợ của tổ chức (hợp đồng 1.30, 2026-12-07, BlueAdmin B-24, B-25)

- `pronouns`, `namePronunciation` là cột của `directory.users`, ghi qua `UpdateUserAsync` như mọi trường hồ sơ (sự kiện, kiểm toán, ETag
  của người dùng). Chính sách bật/tắt riêng (`policy.profile_field_policies`), mặc định tắt: đây là dữ liệu cá nhân, tổ chức chủ động bật.
- Tắt thì trường **không trả, không nhận** (như đề xuất) và **xoá giá trị đã lưu** của mọi người (thêm so với đề xuất): giữ dữ liệu cá nhân
  mà tổ chức đã quyết không dùng là trái nguyên tắc tối thiểu dữ liệu; bật lại bắt đầu từ trống. Mỗi người bị xoá nhận `user.updated`
  để sản phẩm bỏ bản sao. Xoá người (giữ tối thiểu vì lưu giữ pháp lý) cũng xoá hai trường này.
- Người dùng tự sửa ở `/me/v1/settings` (cùng chỗ ngôn ngữ, múi giờ); quản trị viên ở `PATCH users/{id}`. Không qua SCIM/LDAP: không có
  thuộc tính chuẩn tương ứng.
- `profile.helpdesk` lưu trong jsonb `tenants.profile` như các trường hồ sơ khác, nhưng vắng trong `PATCH` thì **giữ nguyên**: các trường
  khác theo luật "gửi cả `profile`" của 1.23, áp luật đó cho trường mới sẽ làm máy khách 1.23–1.29 (không biết `helpdesk`) xoá nhầm liên hệ
  mỗi lần lưu địa chỉ. `{}` xoá. `url` chỉ `https` (sản phẩm hiện nó thành liên kết cho mọi người trong tổ chức).
- Sản phẩm đọc `helpdesk` ở `GET /directory/v1/tenant` (đã có, `directory.read`); không thêm sự kiện — liên hệ hiếm đổi, sản phẩm đọc lại
  khi cần. `dataRegion` ở `GET /admin/v1/tenant` chỉ đọc (đổi vùng là việc của người điều hành, có di chuyển dữ liệu).

## D70. Script gọi BlueAdmin: device code và đổi thẻ dựng sẵn (hợp đồng 1.31, 2026-12-07, BlueAdmin B-26)

- Máy khách dòng lệnh là máy khách công khai của sản phẩm (1.19) với cờ `deviceCode`, không phải loại máy khách mới: cùng luật (không bí
  mật, chỉ tài nguyên của sản phẩm, refresh xoay vòng, thu hồi theo phiên). Không có redirect thì không có luồng mã — một CLI không mở
  cổng loopback được thì không cần mở rộng bề mặt.
- Phạm vi: dùng `admin.center` có sẵn của tài nguyên BlueAdmin thay vì tên `blueadmin.admin` BlueAdmin đề xuất — cùng nghĩa ("dùng trung
  tâm quản trị"), đổi tên là thay đổi phá vỡ cho thẻ web đang lưu hành.
- Đổi thẻ: các phạm vi `admin.*`/`<sp>.admin` bị cấm trong bảng luật từ 1.23 (không sản phẩm nào lấy được quyền quản trị bằng thẻ của
  người dùng). Ngoại lệ dựng sẵn hẹp nhất có thể thay vì mở bảng luật: người gọi là ứng dụng bí mật của BlueAdmin **và** thẻ gốc do một
  ứng dụng first-party của chính tài nguyên BlueAdmin cấp (`client_id` của thẻ) với `aud` = BlueAdmin. Thẻ đã đổi từ sản phẩm khác
  (client_id = sản phẩm đó) không đi tiếp được. Vai trò của người dùng vẫn quyết định ở `/admin/v1` và ở sản phẩm.
- Truy cập có điều kiện chạy ở cả đăng nhập thiết bị (loại `mobile_desktop`) và lúc đổi thẻ (ứng dụng BlueAdmin và ứng dụng của tài nguyên
  đích), như mọi đổi thẻ (BUG-089). Không giữ refresh token lâu dài nào ở BlueAdmin: script giữ refresh token của chính nó.

## D71. Luật đổi thẻ của dev dùng chung qua seed (2026-12-07, BlueMail)

- BlueMail cần luật nền tảng `https://api.mail.blue.test` → `https://api.drive.blue.test` (`drive.write`, lưu tệp đính kèm vào BlueDrive)
  trên dev, và luật phải còn sau khi làm lại dev. Chủ dự án đồng ý (thay đổi cấu hình nền tảng trên dev dùng chung).
- Cách làm: `BID_SEED_DEV_EXCHANGE_RULES` (`from>to=scope scope;…`), **chỉ Development** như `BID_SEED_DEV_OPERATOR` (D58); bản cài
  khác bỏ qua và ghi cảnh báo. Đi qua `ExchangeRules.SetAsync` (cùng kiểm tra phạm vi, cấm `admin.*`, có nhật ký kiểm toán, người làm là
  hệ thống). Giá trị sai thì dừng khởi động với dạng đúng.
- Mỗi cặp chỉ tạo **một lần**: cặp đã từng có luật (còn hay đã gỡ) thì để nguyên — người điều hành sửa hoặc gỡ trên dev không bị khởi động
  lại ghi đè. Muốn seed lại thì làm lại CSDL dev. Luật của môi trường thật vẫn chỉ đặt qua `PUT /admin/v1/platform/exchange-rules`.

## D72. Script của BlueAdmin gọi `/directory/v1` (hợp đồng 1.32, 2026-12-08, BlueAdmin B-27)

- Đổi thẻ dựng sẵn của D70 cấp thêm `directory.read` / `directory.readwrite` cho `{issuer}/directory`, cùng giới hạn: người gọi là ứng
  dụng bí mật của BlueAdmin, thẻ gốc do ứng dụng first-party của chính tài nguyên BlueAdmin cấp. Không mở bảng luật (luật cấm `admin.*`,
  còn `directory.*` qua luật sẽ mở cho mọi cặp sản phẩm).
- Chỉ phạm vi **uỷ quyền**: `/directory/v1` đã áp vai trò của người đó cho mỗi lần ghi (`EnsureCanWriteAsync`), người không có vai trò
  nhận 403. Không cấp `directory.read.all` / `directory.readwrite.all` (ứng dụng tự thân, cả tenant, không có người để kiểm vai trò).
- Hai phạm vi này không vào danh sách dành riêng (`AdminCenter.Reserved`): ứng dụng của tenant vẫn xin chúng với sự đồng ý như trước.

## D73. Yêu cầu đồng ý của quản trị viên (hợp đồng 1.33, 2026-12-08, BlueAdmin B-28)

- Trang yêu cầu ở BlueID: chính trang đồng ý, chế độ yêu cầu, khi người đó không được tự đồng ý (tenant tắt, hoặc phạm vi cần quản trị
  viên). Không thêm trang mới, người dùng ở đúng chỗ họ bị chặn; trang không bao giờ ghi đồng ý trong chế độ này (POST `allow` bị từ chối).
  Phiên hỗ trợ không gửi được yêu cầu nhân danh người dùng (D41).
- `prompt=none` giữ lỗi cũ (không có trang để hiện). Đăng nhập thiết bị không có lối gửi yêu cầu (trang thiết bị chỉ xác nhận mã);
  vẫn `access_denied` (BUG-088).
- Lý do bắt buộc (≤ 500): người duyệt cần biết vì sao. Phạm vi lấy từ yêu cầu authorize, bỏ phạm vi không tồn tại.
- Quyết định theo ứng dụng (như Entra): duyệt = đồng ý cho cả tổ chức, gộp vào đồng ý sẵn có (không bao giờ bớt quyền đã cấp), và đóng
  mọi yêu cầu đang chờ đã được phủ; từ chối đóng mọi yêu cầu đang chờ của ứng dụng. Hai quản trị viên quyết cùng lúc: khoá dòng, người sau
  nhận 409 `consent_request_decided`.
- Thông báo: thư (không phải sự kiện) cho quản trị viên toàn cục và quản trị viên ứng dụng khi có yêu cầu mới (gửi lại không gửi thư lần
  nữa), và cho người gửi khi có quyết định. Sản phẩm không cần biết.
- Xoá hẳn người dùng: yêu cầu của họ bị xoá, quyết định họ đã đưa giữ lại nhưng không còn tên (`decided_by` = null).

## D74. Chặn ứng dụng trong tổ chức (hợp đồng 1.34, 2026-12-08, BlueAdmin B-29)

- Bảng riêng `apps.blocked_applications` (một dòng sống mỗi tenant và ứng dụng, ràng buộc unique có lọc `deleted_at IS NULL`), không phải
  cờ trên ứng dụng: ứng dụng nhiều tổ chức thuộc nhà phát hành, mỗi tổ chức chặn riêng. Bỏ chặn = xoá mềm dòng (giữ lịch sử).
- Kiểm tra ở **mọi** đường cấp thẻ trong tổ chức (`OAuth/BlockedApps.IsBlockedAsync`): authorize, đổi mã, làm mới, device code (cả lúc
  duyệt ở trang thiết bị, trước khi ghi đồng ý), client credentials (tổ chức của ứng dụng hoặc tổ chức sản phẩm phục vụ), Token Exchange
  (ứng dụng gọi, API tab đích). Đường cấp thẻ mới phải hỏi nó. Ghi nhật ký đăng nhập với lý do `app_blocked`.
  Ở đổi mã/làm mới, cờ chặn đọc cùng câu lệnh nạp phiên (`SessionService.LoadValidAsync(..., applicationId)`): làm mới không tốn
  thêm lệnh SQL nào (ngân sách P12-08 giữ 12).
- Lỗi cho ứng dụng là `access_denied` kèm mô tả cố định, kể cả ở endpoint token (đã thống nhất với BlueAdmin): ứng dụng biết dừng hẳn, không
  thử đăng nhập lại như với `invalid_grant`. Mã `app_blocked` không ra ngoài `/admin/v1` và nhật ký (không lộ quyết định nội bộ cho
  nhà phát hành).
- Khi chặn, thu hồi refresh token và authorization của ứng dụng cho mọi người của tổ chức (`ConsentTokens.RevokeTenantAsync`), sau khi
  dòng chặn đã ghi: lần làm mới chạy song song bị chính dòng chặn từ chối. Thẻ truy cập hết hạn tự nhiên (≤ 15 phút).
- Không đụng đồng ý, gán, yêu cầu đồng ý: bỏ chặn là trở lại như cũ (an toàn hơn xoá rồi bắt quản trị viên làm lại từ đầu và có thể cấp
  sai). Trong khi chặn không ghi đồng ý mới (trang đồng ý, trang thiết bị) và không nhận yêu cầu đồng ý (409 `app_blocked`).
- First-party không chặn được (422 `app_not_blockable`): chặn sản phẩm Blue hay BlueAdmin có thể khoá cả tổ chức khỏi trung tâm quản trị;
  sản phẩm Blue tắt bằng giấy phép. Ứng dụng SAML ngoài phạm vi (đã có `enabled`).
- Xoá hẳn người dùng: dòng chặn họ đặt giữ lại, `blocked_by` = null.

## D75. Danh mục ứng dụng (hợp đồng 1.35, 2026-12-08, BlueAdmin B-30)

- Người vận hành nền tảng duyệt **trước khi** tổ chức khác thấy (BlueAdmin đề xuất để sau; chọn phía chặt): một danh mục chung giữa các
  tổ chức là đường lừa đồng ý quen thuộc (ứng dụng giả danh tên tin được). Duyệt kèm redirect URI và phạm vi để nhận ra ứng dụng giả.
- Danh mục hiện **ảnh chụp đã duyệt** (`apps.catalog_listings.approved`, JSON chuẩn hoá dạng text): tên, nhà phát hành, mục, phạm vi,
  redirect URI. Thay đổi phát hiện bằng so ảnh chụp hiện tại với ảnh đã duyệt lúc đọc (`Apps/AppCatalog.EffectiveStatus`), không phải nhớ
  ở từng đường ghi: đổi tên/phạm vi/redirect của ứng dụng bằng bất kỳ đường nào cũng về `PENDING_REVIEW`. Cột text (không jsonb) để so
  nguyên chuỗi.
- Đang chờ duyệt lại: bản đã duyệt vẫn hiện (như đã thống nhất). Bị từ chối: **ẩn** khỏi danh mục cho tới khi có bản mới được duyệt —
  ứng dụng đã đổi mà người vận hành không chấp nhận thì không giữ dấu "đã duyệt" trên nó.
- `verifiedPublisher` chỉ khi tên miền mặc định đã xác minh **và** không phải tên miền khởi tạo `{slug}.{BID_PLATFORM_DOMAIN}` (mọi tổ chức
  đều có, không chứng minh gì). Logo lấy từ thương hiệu của nhà phát hành (ứng dụng chưa có logo riêng).
- Danh mục lọc và phân trang trong bộ nhớ trên các mục đang hiện (số mục được duyệt tay, nhỏ); con trỏ là (tên, id). Khi lớn lên mới cần
  cột tìm kiếm riêng.
- Ứng dụng bị tổ chức chặn (D74) vẫn hiện với `blocked: true`, không thêm được (409 `app_blocked` ở `applications/external`, mọi đường thêm).
- Xoá hẳn người dùng: quyết định duyệt của người vận hành giữ lại, `reviewed_by` = null.

## D76. Ứng dụng của tổ chức tự lấy thẻ ứng dụng (hợp đồng 1.36, 2026-12-13, BlueChat R7)

- Ứng dụng **bí mật** do tổ chức đăng ký được grant `client_credentials` (như Entra: ứng dụng nào cũng có thể có thẻ của chính nó). Ứng dụng
  đăng ký trước 1.36 được thêm grant một lần lúc khởi động (`ApplicationRegistry.GrantClientCredentialsToTenantAppsAsync`, idempotent).
  Ứng dụng công khai không bao giờ.
- Chọn phía chặt: thẻ **chỉ** cho tài nguyên mà chính tổ chức đó đã gán ít nhất một vai trò ứng dụng cho ứng dụng (không có → `unauthorized_client`),
  **không phạm vi** (`invalid_scope` — thẻ ứng dụng không mang quyền uỷ quyền của ai), **chỉ trong tổ chức của nó** (`tenant` → `invalid_request`;
  ứng dụng nhiều tổ chức không tự lấy thẻ ở tổ chức khác). `roles` = vai trò tổ chức đó gán (vai trò do tổ chức khác gán cho ứng dụng nhiều
  tổ chức không tính). Quyền tài nguyên ghi lúc đăng ký không quyết định đường này (vai trò gán sau mới quyết định) — handler
  `TabApis.ResourcePermissions` để OidcController quyết.
- Vai trò chưa có "loại thành viên được phép" (`allowedMemberTypes`): vai trò nào gán cho ứng dụng cũng vào thẻ; sản phẩm phân biệt thẻ ứng dụng
  bằng `idtyp = app` (hợp đồng 5.3) và tự quyết vai trò người như `Chat.Admin` có nghĩa gì với ứng dụng.
- Chặn ứng dụng (D74), tổ chức tạm ngưng, đời thẻ theo chính sách tổ chức áp như mọi thẻ ứng dụng.

## D77. Quản trị nền tảng của sản phẩm không là vai trò ứng dụng (trả lời R8 của BlueMail, 2026-12-13)

- BlueMail R8 xin vai trò ứng dụng `Mail.PlatformAdmin` chỉ gán được cho người của tenant nền tảng. Không thêm: vai trò ứng dụng gán được cho
  nhóm, cho ứng dụng (D76) và qua `/admin/v1` của tenant — muốn giữ điều kiện "chỉ tenant nền tảng" phải thêm luật riêng vào mọi đường gán, dễ sót.
- Chọn phía chặt: đã có `PLATFORM_ADMIN` trong `bid_admin_roles` (1.22), chỉ gán lúc seed người điều hành của tenant nền tảng, không API, không cổng
  (`AssignAdminRoleAsync` từ chối). Sản phẩm cần hẹp hơn thì đòi thêm `MAIL_ADMIN` (vai trò quản trị sản phẩm 1.27, chỉ người, toàn tenant)
  trong cùng thẻ. Không đổi hợp đồng; ghi ở docs/05 mục 13.12.

## D78. Tên ứng dụng trong thẻ ứng dụng (hợp đồng 1.37, 2026-12-13, BlueChat R8)

- Thẻ `idtyp = app` thêm `app_displayname` = `Name` của ứng dụng lúc cấp thẻ (đổi tên → thẻ sau mang tên mới; thẻ đã cấp giữ tên cũ tới hết hạn).
  Sản phẩm không có API đọc tên ứng dụng ngoài `/admin/v1`, nên không có claim thì nhật ký của sản phẩm chỉ hiện `app-…`.
- Chỉ là nhãn: tên do tổ chức đăng ký tự đặt, có thể giả tên sản phẩm khác. Hợp đồng ghi rõ sản phẩm không nhận diện hay phân quyền theo
  nó (luôn `sub`/`client_id`, `roles`). Thẻ người dùng không thêm (đã có `azp`/`client_id`; tránh thêm dữ liệu do tổ chức đặt vào mọi thẻ).

## D79. Ô ứng dụng tuỳ chỉnh: `launcher.read` qua đổi thẻ dựng sẵn (hợp đồng 1.38, 2026-12-13, BlueAdmin B-31)

- BlueAdmin lưu ô ứng dụng tuỳ chỉnh của tổ chức, trình chuyển ứng dụng nằm ở giao diện từng sản phẩm. Tài nguyên BlueAdmin thêm phạm vi
  uỷ quyền `launcher.read`; BlueAdmin trả ô của `tid` trong thẻ.
- Cách lấy: Token Exchange bằng ứng dụng bí mật first-party của sản phẩm, không luật của nền tảng, không đồng ý (như mời khách ở 1.26). Không
  cho xin thẳng lúc đăng nhập: một thẻ chỉ có một `aud`, sản phẩm đã đăng nhập cho tài nguyên của mình; đổi thẻ dùng được cho mọi máy khách của
  sản phẩm (web, desktop, di động) qua máy chủ sản phẩm, như thẻ ứng dụng tab (1.26).
- Phạm vi dành riêng (`AdminCenter.Reserved`): luật đổi thẻ, ứng dụng của tổ chức và máy khách của BlueAdmin đều không xin được — chỉ lối dựng
  sẵn cấp nó, và lối này không cấp gì khác của BlueAdmin (`admin.center` → `invalid_scope`).
- Khách bị từ chối (`invalid_grant`): ô là của tổ chức cho người của nó; BlueAdmin nói khách không cần. Chọn từ chối thay vì cấp để thẻ không
  mở cho khách thứ BlueAdmin không định phục vụ.

## D80. Tiếng Anh là mặc định; chỉ lựa chọn của chính người dùng mới đổi ngôn ngữ (2026-12-14)

- Yêu cầu của chủ dự án cho mọi app Blue: giao diện, thư hệ thống và thông báo lỗi mặc định là tiếng Anh khi người dùng chưa chọn; tiếng Việt
  vẫn là một lựa chọn (giữ bản dịch `vi`).
- Thứ tự mới của trang (thay PROMPT 0.2): `ui_locales` → ngôn ngữ chọn trên trang (cookie) → cài đặt của chính người dùng → tiếng Anh.
  `Accept-Language` của trình duyệt và ngôn ngữ mặc định của tenant không còn quyết định thay người dùng (`SessionCultureProvider`, Web
  `Program.cs`). Portal theo cùng quy tắc (`pickLanguage`) và gửi ngôn ngữ của nó trong `Accept-Language` khi gọi API.
- Cookie đó là `bid_lang` (`LanguageCookie`, thêm 2026-12-27, BUG-215): ghi mỗi khi `ui_locales` quyết định ngôn ngữ của một trang, dù do người
  dùng bấm hay do ứng dụng gửi, để cả lượt đăng nhập cùng một ngôn ngữ. Hết khi đóng trình duyệt; chọn ngôn ngữ trong cài đặt tài khoản thì xoá nó.
- API giữ `Accept-Language` (docs/05 mục 7: `message` dịch theo nó) vì đó là lựa chọn của bên gọi, không phải đoán; thiếu thì tiếng Anh.
  Không đổi hợp đồng.
- Thư: ngôn ngữ của người nhận, không có thì tiếng Anh (cả thư mời khách và mã của khách, trước đây theo tenant).
- `defaultLocale` của tenant vẫn lưu và vẫn trả cho sản phẩm (hợp đồng), nhưng chỉ là thông tin; trình hướng dẫn tạo tenant mặc định `en`.
- Người mẫu (`SampleDataSeeder`) không còn được gán sẵn ngôn ngữ. Dữ liệu đã có (dev, bản thật) giữ nguyên `locale` đã lưu: không xoá lựa
  chọn có thể là của người dùng.

## D81. Chứng chỉ của ứng dụng do tổ chức đăng ký (hợp đồng 1.39, 2026-12-14, rà đặc tả)

- Đặc tả 4 (`credentials`: chứng chỉ/khoá công khai, bí mật đã băm, hạn dùng) và 6.5 (bí mật **và chứng chỉ** có hạn dùng): trước 1.39 ứng
  dụng của tổ chức chỉ có bí mật; `private_key_jwt` chỉ có cho ứng dụng sản phẩm qua tệp của người vận hành (D36). Rà đặc tả 2026-12-14 thấy
  thiếu (BUG-139).
- Bảng `apps.app_certificates` (tenant, ứng dụng, thumbprint SHA-1 hex, chứng chỉ DER base64, `not_after`, xoá mềm); duy nhất
  `(application_id, thumbprint)` khi chưa xoá; tối đa 3 mỗi ứng dụng (một đang dùng, một đang thay, một dự phòng). Chỉ giữ **phần công**
  **khai**: dán kèm khoá riêng bị từ chối, không bao giờ lưu.
- Chỉ ứng dụng **bí mật** không phải first-party; RSA ≥ 2048 hoặc ECDSA P-256/P-384; chưa hết hạn khi thêm.
- Bộ khoá OpenIddict của ứng dụng (`JsonWebKeySet`) = các chứng chỉ còn trong bảng, mỗi chứng chỉ hai bản cùng khoá: `kid` = x5t
  (base64url của SHA-1 thumbprint, RFC 7515) và `kid` = thumbprint hex (thư viện dùng chứng chỉ đặt như vậy). SHA-1 ở đây chỉ là **tên**.
- `ClientCertificateCheck` (mọi endpoint xác thực máy khách): ứng dụng có chứng chỉ thì assertion phải gọi tên một chứng chỉ (`kid` hoặc
  `x5t#S256`; không gọi tên thì OpenIddict sẽ thử mọi khoá, kể cả khoá đã hết hạn) và chứng chỉ đó còn hạn — nếu không `invalid_client`.
  Không cần việc nền gỡ khoá hết hạn. Ứng dụng không có chứng chỉ (kể cả ứng dụng sản phẩm) giữ nguyên hành vi.
- Bí mật vẫn dùng song song (chuyển dần); bỏ hẳn bí mật của một ứng dụng là việc riêng khi có người cần.
- Báo cáo hết hạn có loại `client_certificate`. Gỡ ứng dụng thì chứng chỉ của nó bị xoá mềm; xoá tenant đã quét mọi bảng có `tenant_id`.

## D82. Những chỗ khác đặc tả có chủ đích, ghi lại sau đợt rà đặc tả (2026-12-14)

Đợt rà đặc tả từng mục (BUG-134…BUG-140) gặp vài chỗ mã làm khác chữ của đặc tả mà chưa có quyết định nào ghi lại. Quyết định (giữ
nguyên, ghi rõ lý do):

- **Cột kiểm toán ở bảng nhật ký và hàng đợi** (đặc tả 4 "mọi bảng: … created_by, updated_at, updated_by, deleted_at"): các bảng chỉ ghi
  thêm (`audit.audit_logs`, `directory.change_log`, `audit.sign_in_logs`, `events.outbox`, `events.deliveries`, `auth.logout_deliveries`,
  `auth.mail_messages`, `auth.used_tokens`, `auth.lockouts`, `auth.session_clients`, `directory.sequences`, khoá Data Protection) và bảng của
  OpenIddict (`oauth.*`, khuôn của thư viện) **không** có `created_by/updated_by/deleted_at`: dòng của chúng không bao giờ sửa hay xoá mềm
  (nhật ký kiểm toán còn nối chuỗi băm `prev_hash`, sửa là lộ); ai làm gì đã nằm trong chính dòng. `keys.signing_keys` và `policy.admin_roles` giữ
  khuôn hiện có: khoá ký có vòng đời riêng (`status`, `activated_at`, `retire_at`), vai trò quản trị là danh mục cố định của mã (bảng gán vai trò có đủ cột).
- **`apps.applications.logo_key`, `requested_permissions`; `apps.resources.logout_endpoint`** (đặc tả 4): logo ứng dụng của tổ chức không
  lưu (trang đồng ý hiện tên và nhà phát hành đã xác minh — logo do bên thứ ba tải lên dễ giả mạo thương hiệu); quyền xin = quyền OpenIddict
  của ứng dụng (`oauth.applications.permissions`) và phạm vi khi đăng ký, không lặp cột; đăng xuất của sản phẩm đi bằng back-channel logout
  của **ứng dụng** (`backchannel_logout_uri`, OIDC Back-Channel Logout) và sự kiện `user.sessions_revoked` tới `event_endpoint` của tài
  nguyên — một địa chỉ đăng xuất theo tài nguyên sẽ trùng hai đường đó.
- **Cảnh báo hệ chữ trộn** (đặc tả 0.2): áp cho **tên miền của tenant** (`mixed_script_domain`, cần xác nhận). Địa chỉ thư của khách
  hay người dùng nằm dưới tên miền đã kiểm hoặc là địa chỉ ngoài mà BlueID chỉ gửi thư tới; tên hiển thị trộn hệ chữ đã bị kiểm
  bằng bộ khung nhầm lẫn (`Confusables`). Cổng không có nút "vẫn thêm" cho tên miền trộn hệ chữ: chỉ API (`confirmMixedScript`) — an
  toàn hơn cho người không chuyên.
- **Kiểm truy cập chéo tenant "mọi endpoint"** (đặc tả 10): mỗi phase có phép thử chéo tenant cho nhóm endpoint của nó (người dùng, nhóm,
  ứng dụng, chính sách, liên kết…), cộng phép thử quét guard (BUG-136). Không gom thành một phép thử duyệt mọi route: tham số và thân
  khác nhau, một bảng tay sẽ lệch dần.

## D83. Phạm vi khi so với Microsoft Entra ID (2026-12-15, docs/13)

Bảng so sánh docs/13 gặp vài tính năng của Entra không có trong đặc tả và không nằm trong danh sách loại trừ (đặc tả 12). Quyết định:

- **Application Proxy** (proxy ngược đưa ứng dụng nội bộ ra ngoài): ngoài phạm vi. Đó là việc của lớp mạng (Caddy/nginx của từng nơi
  cài đặt); BlueID chỉ cấp danh tính cho ứng dụng qua OIDC/SAML.
- **CSS tuỳ chỉnh trên trang đăng nhập**: cố ý khác. CSS do tổ chức tải lên có thể che hoặc giả các phần tử của trang (tên miền, nút đồng ý)
  và phá kiểm tương phản (D22, WCAG BUG-142); thương hiệu giữ ở logo, nền, màu nhấn và chữ.
- Các hệ con lớn còn "Chưa" ở docs/13 (gói truy cập, rà soát quyền, PIM, quy trình vòng đời, tự đăng ký, thông báo đẩy, chứng chỉ người
  dùng, thuộc tính tuỳ chỉnh) mỗi cái cần quyết định riêng ở đây trước khi làm; bảng docs/13 mục 13.4 giữ thứ tự.

## D84. "Duy trì đăng nhập" (hợp đồng 1.40, 2026-12-15, docs/13 dòng 1b, 12j)

Trước đây cookie đăng nhập luôn bền (D11): đóng trình duyệt vẫn còn đăng nhập. Entra hỏi "Stay signed in?" và có điều khiển phiên
"persistent browser session". Quyết định:

- Ô **"Duy trì đăng nhập"** ở bước mật khẩu, **mặc định chọn** (giữ nguyên hành vi cũ cho mọi sản phẩm và phép thử end-to-end của họ).
  Không hỏi thêm một trang như Entra: thêm một bước sau mỗi lần đăng nhập làm vỡ các luồng tự động của sản phẩm mà không tăng an toàn.
  Đăng nhập bằng passkey ở trang đầu và qua IdP của tổ chức giữ mặc định (bền) — máy dùng chung thì quản trị viên đặt chính sách.
- Câu trả lời đi qua các bước sau (MFA, đăng ký phương thức, đổi mật khẩu bắt buộc) bằng cookie phiên trình duyệt `bid_kmsi=0`, chỉ có
  khi người dùng bỏ chọn; cookie này chỉ làm phiên ngắn hơn, không cho thêm gì.
- `auth.sessions.persistent` ghi lựa chọn (phiên có sẵn = bền). Mọi chỗ đặt cookie đăng nhập (đổi tài khoản, đổi mật khẩu, phiên khách,
  quay về phiên nhà) theo cột này; phiên khách theo phiên nhà.
- Chính sách truy cập có điều khiển phiên `neverPersistentBrowser`: khi một chính sách đang bật áp dụng, phiên không bền dù người dùng chọn gì.
- Bộ chọn tài khoản (D33) không giữ phiên không bền: cookie danh sách tài khoản sống lâu hơn trình duyệt, giữ lại thì mở lại trình duyệt
  sẽ vào lại phiên mà không hỏi gì.

## D85. Khách tự rời tổ chức (hợp đồng 1.40, 2026-12-15, docs/13 dòng 2e)

Entra cho người dùng B2B rời tổ chức mời mình ở My Account → Organizations (mặc định cho phép, tổ chức mời tắt được). Quyết định:

- Luôn cho rời, không có công tắc chặn: người làm khách phải luôn rút được dữ liệu của mình khỏi tổ chức khác; tổ chức mời vẫn mời lại được.
- Rời = xoá mềm tài khoản khách như quản trị viên xoá (`DeleteUserAsync`): phiên ở tổ chức đó kết thúc, sản phẩm nhận `user.deleted`, tổ chức
  đó khôi phục được trong 30 ngày rồi xoá vĩnh viễn như thường. Nhật ký kiểm toán của tổ chức đó có thêm `user.left_organization`.
- Không rời được tổ chức nhà (409 `organization_is_home`); khách vào bằng mã qua thư (không có tài khoản nhà) rời được chính tổ chức đó.
- Rời từ phiên nhà hay từ chính phiên khách đều được; ở phiên khách thì phiên đó kết thúc và cổng quay về trang đầu.

## D86. Hai bí mật chồng thời gian, sửa địa chỉ chuyển hướng (hợp đồng 1.40, 2026-12-15, docs/13 dòng 9b, 9c)

Entra cho một ứng dụng nhiều bí mật, mỗi cái hạn riêng, để thay bí mật không gián đoạn. OpenIddict giữ một bí mật (dạng băm) cho mỗi ứng
dụng. Quyết định:

- Không làm danh sách bí mật tuỳ ý: chỉ **bí mật hiện tại + bí mật cũ** vừa bị thay. Xoay vòng nhận `keepPreviousDays` 0..30 (API mặc định
  0 = như trước; cổng dùng 7). Bản băm OpenIddict của bí mật cũ chuyển sang `apps.applications.previous_secret_hash` (không bao giờ giữ bí mật
  gốc), hết hạn ở ngày sớm nhất trong: bây giờ + số ngày, hạn cũ của nó, hạn của bí mật mới. Xoay tiếp thì bí mật cũ hơn mất luôn.
- Kiểm ở `BlueIdApplicationManager.ValidateClientSecretAsync`: bí mật hiện tại trước, sau đó bí mật cũ còn hạn, bằng hàm so băm của OpenIddict
  (thời gian không đổi). Mọi endpoint xác thực ứng dụng (token, PAR, introspection, revocation, device) đi qua đó. Xuất dữ liệu tenant bỏ cột này (`secret`).
- Địa chỉ chuyển hướng sửa được (`PUT …/redirect-uris`), cùng luật lúc đăng ký (khớp chính xác, không ký tự đại diện, không fragment), thay
  cả danh sách, ghi nhật ký trước/sau. Ứng dụng sản phẩm Blue không sửa ở đây (D36, tệp của người vận hành).

## D87. Từ cấm riêng của tổ chức trong mật khẩu (hợp đồng 1.40, 2026-12-15, docs/13 dòng 4e)

Entra Password Protection có danh sách cấm riêng (tối đa 1000 từ) so sau khi chuẩn hoá (hoa/thường, thay ký tự). Quyết định:

- `policy.password_policies.banned_words text[]`, tối đa 1000 từ, mỗi từ 4..64 ký tự sau khi gộp. Gộp (`BannedWords.Fold`): NFKC, chữ thường,
  0→o 1→l 3→e 4→a 5→s 7→t @→a $→s !→i |→l, bỏ mọi ký tự không phải chữ/số. Mật khẩu bị từ chối khi dạng gộp của nó **chứa** dạng gộp của một
  từ — không tính điểm như Entra: đơn giản, dễ giải thích cho người dùng, và đủ chặn "TênCôngTy2026!".
- Dấu tiếng Việt giữ nguyên (không bỏ dấu): "Hà Nội" và "hanoi" là hai từ; tổ chức muốn chặn cả hai thì ghi cả hai.
- Áp ở mọi chỗ đặt mật khẩu (`PasswordRules.Check`: đổi, đặt lại, quản trị viên đặt, tạo người, SCIM). Mật khẩu cũ không bị ép đổi.
- PUT không có `bannedWords` giữ danh sách (BlueAdmin cũ không xoá mất); nhật ký kiểm toán chỉ ghi số từ, không ghi từ.

## D88. Xuất nhật ký và thời hạn lưu nhật ký đăng nhập (hợp đồng 1.40, 2026-12-15, docs/13 dòng 13d, 13e)

Entra cho tải nhật ký CSV/JSON và giữ nhật ký 7–30 ngày theo gói (lâu hơn thì đẩy sang nơi khác). Quyết định:

- `GET /admin/v1/sign-in-logs/export.csv`, `GET /admin/v1/audit-logs/export.csv`: cùng bộ lọc với danh sách, mới nhất trước, tối đa 100 000
  dòng (đủ cho một tháng của tổ chức vài nghìn người; nhiều hơn thì lọc theo khoảng thời gian). CSV qua `Csv.Write` (BOM, chống chèn công thức).
  Mỗi lần xuất ghi `logs.exported` vào nhật ký kiểm toán: bản sao rời khỏi kiểm soát truy cập của BlueID.
- Thời hạn lưu chỉ cho **nhật ký đăng nhập** (`tenants.sign_in_log_retention_days`, 30..3650, null = giữ tới khi xoá người/tổ chức — mặc định
  như trước). Dưới 30 ngày không cho: phát hiện đoán mật khẩu và báo cáo đăng nhập thất bại cần vài tuần. `SignInLogRetention` (nút có việc
  nền) xoá mỗi giờ, từng lô 5 000 dòng.
- Nhật ký kiểm toán không có thời hạn lưu: là chuỗi băm toàn hệ thống (D10); xoá giữa chuỗi làm hỏng việc kiểm chứng. Nó chỉ mất khi tổ chức
  bị xoá vĩnh viễn (D40).

## D89. Chữ thương hiệu theo ngôn ngữ (hợp đồng 1.40, 2026-12-15, docs/13 dòng 16b)

Entra cho mỗi ngôn ngữ một bộ thương hiệu. Quyết định: chỉ **chữ** (tên hiển thị, lời nhắn) theo ngôn ngữ; logo, màu, ảnh nền, liên kết
điều khoản dùng chung (ít khi khác theo ngôn ngữ, và mỗi bản ảnh thêm là thêm dữ liệu phải kiểm).

- `Tenant.Branding.localized`: khoá là ngôn ngữ BlueID có (`JsonStringLocalizerFactory.Languages`), giá trị `{ displayName, signInMessage }`,
  cùng giới hạn như chữ mặc định (100, 500 ký tự). Trang đăng nhập chọn theo ngôn ngữ trang (D80: người dùng chọn, không theo trình duyệt),
  thiếu trường nào thì dùng chữ mặc định của trường đó, không có tên thì dùng tên tổ chức.
- PUT không có `localized` giữ nguyên (BlueAdmin cũ không xoá mất); `{}` xoá hết.

## D90. Nhật ký đăng nhập không tương tác và của ứng dụng (hợp đồng 1.40, 2026-12-15, docs/13 dòng 13b)

Entra tách nhật ký tương tác, không tương tác (làm mới thẻ) và của ứng dụng (service principal). Quyết định:

- Cột `auth.sign_in_logs.kind` (`INTERACTIVE` mặc định cho mọi dòng cũ, `NON_INTERACTIVE`, `APPLICATION`). Lần đổi mã lấy thẻ không ghi
  thêm (lần đăng nhập đã ghi ở authorize); lần làm mới ghi `NON_INTERACTIVE`, client credentials ghi `APPLICATION` (không có người, tên đã thử
  = client_id, tenant = tổ chức ứng dụng hành động trong đó, kể cả `tenant=` của sản phẩm nền tảng). Lần bị CA hay chặn ứng dụng khi làm mới
  cũng mang `NON_INTERACTIVE`.
- Thành công gộp mỗi giờ theo (tổ chức, loại, người, ứng dụng, tài nguyên, địa chỉ): ứng dụng làm mới vài phút một lần không làm phình bảng
  (lựa chọn an toàn hơn so với ghi tất cả: vẫn thấy ai, ứng dụng nào, từ đâu, trong giờ nào). Thất bại và bị chặn luôn ghi từng lần.
  Làm mới nằm trong ngân sách SQL của P12-08 (docs/06): mỗi nút nhớ trong bộ nhớ dòng nó đã ghi trong giờ (không tốn lệnh nào); lần đầu là một
  `INSERT … WHERE NOT EXISTS` (nút khác đã ghi thì cơ sở dữ liệu bỏ qua).
- Những chỗ hiểu "nơi người đó đăng nhập" chỉ đọc `INTERACTIVE`: danh sách Đăng nhập của tôi, mạng quen (rủi ro), tổng quan 7 ngày. Mặc định
  của `/admin/v1/sign-in-logs` vẫn là tương tác (người gọi cũ không thấy thay đổi); `kind=ALL` xem hết.

## D91. Mã truy cập tạm (hợp đồng 1.40, 2026-12-15, docs/13 dòng 5h)

Entra Temporary Access Pass: mã có hạn do quản trị viên cấp, đăng nhập không cần mật khẩu, tính là nhiều yếu tố. Quyết định:

- Bảng `auth.temporary_access_passes`, **một mã sống mỗi người** (`ux_temporary_access_passes_user`); tạo mới xoá mã cũ trong cùng giao dịch
  (khoá dòng người dùng). Chỉ giữ SHA-256 của mã: mã 16 ký tự ngẫu nhiên từ bảng 56 ký tự dễ đọc (≈ 93 bit), so bằng `FixedTimeEquals`.
- Ai cấp: quyền `users.security` (cùng người đặt lại MFA/mật khẩu), trong phạm vi quản trị (`AdminReach`). Không có công tắc chính sách riêng:
  ai đặt lại MFA được thì đã có quyền mạnh hơn. Chỉ **thành viên** (khách đăng nhập ở nhà, tài khoản tài nguyên không bao giờ).
- Hiệu lực 10 phút–24 giờ (Entra cho tới 30 ngày; chọn ngắn hơn vì mã là chìa khoá vào thẳng), mặc định 1 giờ, **một lần** mặc định;
  có thể hẹn bắt đầu trong 30 ngày.
- Dùng: gõ vào ô mật khẩu. Kiểm sau mật khẩu (mật khẩu đúng thì không đụng tới mã), trước xác thực chuyển tiếp; mã đúng thay cả mật khẩu lẫn
  bước hai: `amr = ["tap", "mfa"]` (acr `mfa`, không phải `phr`). Sai mã = sai mật khẩu (cùng bộ đếm khoá). Khoá tài khoản, tài khoản tắt,
  miền liên kết IdP vẫn từ chối; truy cập có điều kiện vẫn quyết định trong `CompleteAsync`. Mã một lần được "tiêu" bằng một UPDATE có điều
  kiện `used_at IS NULL` (hai lần đăng nhập song song chỉ một thắng).
- Không đổi mật khẩu bắt buộc sau khi vào bằng mã (người đó có thể chưa có mật khẩu); xoá vĩnh viễn và chuyển thành hộp thư dùng chung xoá mã.

## D92. Nhắc đăng ký phương thức (hợp đồng 1.40, 2026-12-15, docs/13 dòng 4c)

Entra registration campaign: sau đăng nhập, nhắc người chưa có Authenticator thiết lập, cho hoãn. Quyết định:

- Một trường của chính sách MFA: `registrationNudgeDays` (0 = tắt, 1–14 = số ngày được hoãn). Không thêm giới hạn số lần hoãn: khi tổ chức muốn
  bắt buộc thì đã có `required` (đăng ký ngay, không hoãn được).
- Chỉ sau đăng nhập **bằng mật khẩu** đã xong mọi bước (phiên đã có): thành viên, chưa có phương thức thứ hai, chưa hoãn. Trang `/login/nudge`
  không đổi gì của lần đăng nhập — "Thiết lập ngay" mở trang Bảo mật của cổng tài khoản (luồng ứng dụng đang đợi bỏ dở, người đó vào lại sau),
  "Để sau" ghi `users.mfa_nudge_snoozed_until` rồi đi tiếp tới `ReturnUrl`. Không nhắc giữa đăng nhập qua IdP, passkey, mã truy cập tạm.
- Phiên hỗ trợ không hoãn thay người dùng (`SupportPageFilter.PersonPages`).

## D93. Nhóm của tôi: vào, rời, chủ nhóm sửa thành viên (hợp đồng 1.40, 2026-12-16, docs/13 dòng 3d)

Entra My Groups: vào nhóm mở, xin vào nhóm cần duyệt, rời nhóm, chủ nhóm quản lý thành viên. Quyết định:

- Tự phục vụ chỉ cho nhóm **gán tay** do BlueID giữ (`Membership = Assigned`, `Source = Local`); nhóm động theo luật, nhóm SCIM/LDAP thì không
  (`group_managed_elsewhere`): nơi khác quyết định thành viên.
- **Vào**: thành viên của tổ chức (không khách, không tài khoản tài nguyên) vào nhóm `Public`. Nhóm `Private` không có hàng đợi "xin vào":
  chủ nhóm thêm người. (Một hàng đợi duyệt là thêm bảng, thư báo, hết hạn — để khi có sản phẩm cần.)
- **Rời**: nhóm gán tay mình đang ở trực tiếp, kể cả nhóm đặc quyền (rời chỉ bớt quyền).
- **Chủ nhóm**: xem, thêm (theo mã hoặc tên đăng nhập trong tổ chức — cổng tài khoản không có tìm kiếm thư mục), bỏ **người** (không lồng nhóm).
- **Nhóm đặc quyền** (`PrivilegedGroups`: có vai trò ứng dụng hoặc nằm trong chính sách truy cập có điều kiện, kể cả qua nhóm cha) không tự vào,
  chủ nhóm không thêm/bỏ được (`group_privileged`): vào nhóm đó là nhận quyền, việc của quản trị viên (như nhóm quản trị viên nhóm, Phase 4).
- Mọi thay đổi qua `IDirectoryWriter.AddMemberAsync/RemoveMemberAsync` (khoá tenant, ghế giấy phép, sự kiện, kiểm toán với người làm).

## D94. Khoá OATH phần cứng (hợp đồng 1.40, 2026-12-16, docs/13 dòng 5j)

Entra cho quản trị viên tải tệp CSV khoá OATH (sê-ri, bí mật, bước, số chữ số) rồi người dùng kích hoạt. Quyết định:

- Một khoá là một phương thức `TOTP` như ứng dụng xác thực, thêm `hardware_serial` (duy nhất trong tổ chức, `ux_mfa_methods_hardware_serial`),
  `totp_period` (30/60), `totp_digits` (6/8); bí mật mã hoá dưới khoá chủ như TOTP thường. Chỉ HMAC-SHA1 (mọi khoá OATH-TOTP thông dụng).
- Quản trị viên (`users.security`) đăng ký từng khoá **kèm mã khoá đang hiện**: bí mật gõ/dán sai thì không thành phương thức; mã đó đã tiêu
  (`last_used_step`). Không có bước kích hoạt riêng của người dùng: quản trị viên đang cầm khoá khi giao.
- Không tạo mã khôi phục lúc này (quản trị viên sẽ thấy chúng); `AddMfaMethodAsync` không có hash thì không tạo bộ mã khôi phục, phương thức
  tự đăng ký kế tiếp của người đó sẽ tạo. Không nhập CSV hàng loạt (API từng khoá; BlueAdmin có thể lặp).

## D95. Điều kiện nền tảng thiết bị (hợp đồng 1.40, 2026-12-16, docs/13 dòng 12c)

- Nền tảng đọc từ User-Agent của chính yêu cầu đang được xét (`DevicePlatforms.Of`, cùng cách Entra làm): `android`, `ios` (cả iPadOS ở chế độ
  máy tính: "Macintosh" + "Mobile/"), `windows`, `macos`, `linux`, `other`. Thứ tự dò: Android trước Linux, iPhone/iPad trước Mac.
- Đây là lời thiết bị tự khai, không phải bằng chứng: chỉ dùng để thu hẹp chính sách; tài liệu khuyên "chặn nền tảng lạ" chứ không
  "tin nền tảng X". Khi không có yêu cầu HTTP (công việc nền) hay không có User-Agent → `other`.
- `conditions.platforms` = `{ include, exclude }`; include rỗng hoặc có `any` = mọi nền tảng; `exclude` không nhận `any`. Một bộ đánh giá duy
  nhất (`ConditionalAccess`) đọc User-Agent qua `IHttpContextAccessor`, nên mọi đường vào (đăng nhập, authorize, làm mới, thiết bị, mật khẩu
  ứng dụng, SAML) đều có điều kiện này mà không sửa từng nơi. What-if nhận `platform` (bỏ trống = `other`).

## D96. Điều khoản sử dụng (hợp đồng 1.40, 2026-12-16, docs/13 dòng 1g, 12h)

Entra: điều khoản (PDF, nhiều ngôn ngữ) là một điều khiển cấp quyền của truy cập có điều kiện; người dùng chấp nhận một lần mỗi phiên bản,
quản trị viên xem ai đã chấp nhận. Quyết định:

- `policy.terms_of_use` (tên, nội dung văn bản thường ≤ 50 000 ký tự, `version`) và `auth.terms_acceptances` (người, phiên bản, lúc, địa chỉ;
  duy nhất theo điều khoản + người + phiên bản). Sửa **nội dung** = phiên bản mới; chỉ đổi tên thì không. Văn bản thường thay PDF: không
  phải lưu/quét tệp, hiện được ngay trong trang đăng nhập (CSP không đổi); đa ngôn ngữ để sau (tạo hai điều khoản nếu cần).
- Chính sách: `grant.requireTermsOfUse = <id>`; bộ đánh giá trả `termsRequired` và `PendingTerms`. `Satisfied` gồm cả điều khoản;
  `SatisfiedExceptTerms` cho những chỗ người dùng *có thể* chấp nhận ngay.
- Nơi chấp nhận: trang `/terms` (cần phiên, chỉ điều khoản của tổ chức của phiên) — authorize, SAML (qua địa chỉ `continue` đã ký) và
  trang thiết bị chuyển tới đó rồi quay lại cùng yêu cầu. `prompt=none` → `interaction_required`. Làm mới thẻ, thông tin ứng dụng, mật
  khẩu ứng dụng (giao thức cũ: `blocked`) không hiện được trang → bị từ chối như mọi điều kiện chưa đạt; người dùng đăng nhập lại qua trình duyệt.
- **Trang của chính BlueID** (cổng tài khoản, ứng dụng "blueid") không đòi điều khoản: đó là nơi người dùng đọc chúng, và đòi ở đó sẽ khoá
  vòng (`SessionAccessCheck` dùng `SatisfiedExceptTerms`). Khách vẫn được tạo phiên khách (điều khoản chặn ở ứng dụng).
- Không xoá được điều khoản khi còn chính sách đòi (`terms_in_use`); xoá rồi thì lượt chấp nhận vẫn giữ làm hồ sơ. Xoá người dùng
  (`PurgeUserAsync`) xoá lượt chấp nhận của họ. Trong phiên hỗ trợ không chấp nhận thay được (`/terms` thuộc `PersonPages`).

## D97. Mức đồng ý "rủi ro thấp, nhà phát hành đã xác minh" và phân loại quyền (hợp đồng 1.40, 2026-12-19, docs/13 dòng 11a, 11d)

- Ba mức: `ALL` (như `usersMayConsent = true` trước), `LOW_RISK_VERIFIED`, `NONE` (= false). Lưu bằng cột cũ + `tenants.consent_low_risk_only`
  nên khách cũ đọc `usersMayConsent` vẫn đúng; một quy tắc duy nhất `OAuth/UserConsent.MayConsentAsync` cho authorize, trang đồng ý và luồng thiết bị.
- **Nhà phát hành đã xác minh** (Entra: MPN): sản phẩm Blue (first-party), ứng dụng của chính tổ chức, hoặc ứng dụng có mục danh mục được nhà
  điều hành nền tảng duyệt và còn hiện (`AppCatalog.Visible`, D75). Không có chương trình xác minh riêng.
- **Phân loại quyền**: `policy.permission_classifications` — danh sách scope rủi ro thấp của tổ chức; chỉ nhận scope có thật, không cần quản
  trị viên, không phải scope dành cho sản phẩm. Quyền đăng nhập cơ bản (openid, profile, email, offline_access, bid.locale) luôn là rủi ro thấp,
  như mặc định Entra khuyên. Chỉ một mức "thấp" (Entra cũng chỉ có một).
- Không đủ điều kiện → trang đồng ý ở chế độ yêu cầu (D73), không từ chối thẳng.

## D98. Mức xác thực tuỳ chỉnh (hợp đồng 1.40, 2026-12-19, docs/13 dòng 12n)

- Bảng `policy.authentication_strengths` (tên duy nhất trong tenant, jsonb danh sách tổ hợp). Chính sách đòi một mức bằng
  `grant.requireAuthenticationStrength`; `Access/AuthStrengths` là danh mục tổ hợp và phép so khớp.
- Tổ hợp đọc từ `amr` của phiên (RFC 8176), nên chỉ mịn bằng `amr`: 5 tổ hợp `passkey` (hwk+user), `password+securityKey` (pwd+hwk),
  `password+otp` (pwd+otp — gồm TOTP, khoá OATH, mã thư, mã khôi phục), `temporaryAccessPass` (tap), `federatedMfa` (fed+mfa). Không tách
  thêm `amr` theo từng loại mã: đổi giá trị `amr` là thay đổi hợp đồng với mọi sản phẩm (docs/05 5.3); quản trị viên muốn bỏ mã qua thư thì
  tắt nó trong chính sách MFA.
- Bước nâng (step-up) dùng `acr` có sẵn: mức chỉ gồm tổ hợp chống lừa đảo → `phr`, còn lại → `mfa`. Nếu phiên đã đạt `acr` đó mà vẫn không
  khớp (VD mức chỉ nhận mã truy cập tạm), đăng nhập lại không giúp được → kết quả `blocked` thay vì vòng lặp đăng nhập.
- Mức bị xoá (không thể khi còn chính sách dùng, `strength_in_use`) thì không đòi gì, giống điều khoản đã xoá (D96). Giao thức cũ bị chặn khi
  chính sách đòi mức xác thực (như MFA).

## D99. Người dùng rủi ro (hợp đồng 1.40, 2026-12-19, docs/13 dòng 14b, một phần 14e)

- Bảng `auth.user_risks`, một dòng mỗi người (giữ lại sau khi xử lý để xem lịch sử, xoá khi xoá hẳn người đó). Mức LOW/MEDIUM/HIGH, trạng
  thái AT_RISK/CONFIRMED_COMPROMISED/DISMISSED/REMEDIATED; chỉ hai trạng thái đầu là "rủi ro đang hiệu lực" (`UserRiskLevels.LiveStates`).
- **Phát hiện** (không gọi dịch vụ ngoài, như D23): đăng nhập đúng mật khẩu trong lúc rủi ro đăng nhập là cao (≥ 10 lần sai/giờ) → MEDIUM,
  lý do `success_after_failures`. Rủi ro đang hiệu lực không bao giờ bị hạ bởi phát hiện mới; rủi ro đã bỏ qua/xử lý thì mở lại.
- **Xác nhận bị lộ**: HIGH, đổi security stamp, kết thúc mọi phiên (đăng xuất kênh sau), thu hồi mật khẩu ứng dụng, đặt `MustChange` cho mật
  khẩu → lần đăng nhập bằng mật khẩu tới phải đổi. Đây là cách BlueID làm "đòi đổi mật khẩu an toàn" của Entra thay vì thêm quyền cấp mới
  trong chính sách (dòng 14e còn Một phần vì vậy).
- **Xử lý**: mọi mật khẩu người đó tự chọn qua `ChangePasswordAsync` với `mustChange = false` (đổi, quên mật khẩu, bắt buộc đổi); mật khẩu tạm
  quản trị viên đặt (`mustChange = true`) không tính. Người dùng LDAP pass-through không đổi mật khẩu ở BlueID → quản trị viên bỏ qua.
- Điều kiện `userRisk` của chính sách đọc mức đang hiệu lực, "none" khi không có; chỉ đọc khi các điều kiện trước đó đã khớp (một truy vấn).
- Quyền: xem `policies.read`, xác nhận/bỏ qua `policies.write` (cùng vùng với truy cập có điều kiện).

## D100. Vai trò quản trị tuỳ chỉnh (hợp đồng 1.40, 2026-12-20, docs/13 dòng 18b)

- Dòng của `policy.admin_roles` có `tenant_id`, `name`, `description`, `built_in = false`, mã `CUSTOM_<32 hex>`; tên duy nhất trong tenant
  (`ux_admin_roles_custom_name`). Dùng lại bảng cũ để khoá ngoại `admin_role_assignments.role_code` giữ nguyên; xoá tenant xoá chúng theo
  vòng thử lại khoá ngoại sẵn có.
- Quyền được chọn: quyền tenant của quản trị viên toàn cục **trừ `roles.write`** (vai trò tuỳ chỉnh không gán được vai trò nên không ai tự
  nâng quyền, kể cả gán chính vai trò đó rộng hơn) và mọi quyền nền tảng. `PermissionService` lọc lại theo danh sách này lúc đọc, nên dữ
  liệu cũ hay sửa tay cũng không mở thêm.
- Gán: như vai trò dựng sẵn (chỉ người). Theo đơn vị tổ chức chỉ khi mọi quyền thuộc nhóm quản lý người dùng (`OrgUnitScoped`); sửa quyền
  của vai trò đang gán theo đơn vị mà vượt nhóm đó → `admin_role_tenant_only`. Xoá vai trò đang gán → `admin_role_in_use`.
- Không vào `bid_admin_roles`: sản phẩm Blue quyết theo mã cố định (mục 5.3, D66), mã tuỳ chỉnh vô nghĩa với họ. Chính sách truy cập có điều
  kiện vẫn chỉ nhắm vai trò dựng sẵn. Người giữ vai trò tuỳ chỉnh là quản trị viên như mọi người có vai trò (BUG-094: chỉ quản trị viên toàn
  cục quản lý tài khoản của họ; đăng nhập quản trị đòi MFA như cũ).

## D101. Luồng nhật ký sang SIEM (hợp đồng 1.40, 2026-12-20, docs/13 dòng 13g)

- Đẩy (push) qua HTTPS POST tới bộ thu của khách hàng, hai định dạng phổ biến nhất mà không cần SDK: **JSON theo dòng** (NDJSON — Elastic,
  Logstash, Vector, Fluent Bit, Sentinel qua DCR đều nhận) và **Splunk HEC**. Không làm syslog/TCP (không TLS chuẩn hoá, khó đi qua proxy) và
  không làm Event Hubs/Kinesis (SDK riêng từng hãng).
- Bảng `policy.log_streams` (tối đa 5 mỗi tenant); header xác thực mã hoá bằng khoá chủ (mục đích `log-streams`), không bao giờ trả về hay ghi
  vào nhật ký kiểm toán; đổi địa chỉ phải nhập lại (như BUG-077). Địa chỉ qua `OutboundGuard` (chặn mạng riêng, không theo redirect).
- Con trỏ theo từng luồng (`audit_cursor`, `sign_in_cursor`), bắt đầu ở cuối nhật ký lúc tạo. Nhật ký kiểm toán ghi dưới khoá chuỗi băm nên
  id tăng theo thứ tự commit; nhật ký đăng nhập không có khoá đó nên chỉ đọc dòng cũ hơn 30 giây để con trỏ không bước qua dòng đang ghi.
  Con trỏ chỉ tiến sau câu trả lời 2xx → giao **ít nhất một lần** (bộ thu khử trùng bằng `category` + `id` nếu cần).
- Worker `LogStreamPusher` (chỉ khi `RunsBackgroundWork`), mỗi phút, khoá advisory theo luồng (nhiều node), tối đa 20 lô × 500 dòng mỗi lượt.
  Lỗi → lùi 1, 2, 4… phút (tối đa 60), lưu `last_error` là mã HTTP hoặc loại lỗi, không lưu thân trả lời của bộ thu.
- Không có nút "gửi thử" trong API: tiến trình Api không giữ HttpClient ra ngoài (chỉ Web/worker), trạng thái của luồng hiện sau tối đa một phút.
- Quyền: xem `policies.read`, sửa `policies.write` (quản trị viên bảo mật làm được, như Entra).

## D102. Vai trò quản trị đúng lúc — PIM (hợp đồng 1.40, 2026-12-20, docs/13 dòng 18d)

- Hai thứ tách biệt: **điều kiện** (`policy.admin_role_eligibilities`, có thể có hạn) và **lần kích hoạt** = một dòng `admin_role_assignments`
  thường có thêm `expires_at`, `eligibility_id`, `justification`. Nhờ vậy mọi chỗ đọc quyền (PermissionService, CA theo vai trò, `bid_admin_roles`,
  phạm vi đơn vị) dùng chung một bảng, chỉ thêm điều kiện `expires_at IS NULL OR expires_at > now` — quyền mất **ngay** khi hết giờ, không chờ worker.
- `RoleActivationMonitor` (worker, mỗi phút) chỉ đóng dòng và ghi `admin_role.activation_ended`/`eligibility_ended`; kích hoạt mới tự dọn dòng đã
  hết giờ chưa đóng (trùng khoá `ux_admin_role_assignments`).
- Quy tắc như Entra, chọn mặc định an toàn: tối đa 8 giờ (cấu hình 1–24), bắt buộc MFA trong phiên đang kích hoạt (amr thoả acr mfa, không
  bước-lên tại chỗ: người dùng đăng nhập lại), bắt buộc lý do (≤ 500 ký tự). Tự kích hoạt, **không** có bước phê duyệt (để đợt sau, cùng 18e/18f).
- Kiểm tra khi cho đủ điều kiện = kiểm tra khi gán cố định (`ValidateRoleGrantAsync`: vai trò tồn tại, không PLATFORM_ADMIN, phạm vi đơn vị, người
  đăng nhập được). Lần kích hoạt không tính là quản trị viên toàn cục cố định trong luật "không mất GA cuối cùng".
- Gỡ điều kiện kết thúc lần kích hoạt đang chạy; xoá người (`PurgeUserAsync`) và chuyển thành hộp thư dùng chung xoá/đóng điều kiện; xoá vai trò
  tuỳ chỉnh bị chặn khi còn điều kiện trỏ tới.
- Thẻ đã cấp không bị thu hồi khi hết giờ (như Entra): `bid_admin_roles` phản ánh lúc cấp; thời hạn thẻ truy cập ngắn giới hạn phần thừa.

## D103. Rà soát quyền truy cập (hợp đồng 1.40, 2026-12-20, docs/13 dòng 18e)

- Phạm vi đợt đầu: **thành viên trực tiếp là người** của một nhóm gán tay (nhóm động/SCIM/LDAP do quy tắc hoặc nguồn quyết định, không rà
  soát) và **vai trò quản trị cố định của người** (lần kích hoạt D102 tự hết nên không rà soát). Chưa có đợt lặp định kỳ, rà soát ứng dụng, gói
  truy cập (18f) hay tài khoản khách riêng.
- Danh sách mục chụp lúc bắt đầu (`policy.access_review_items`, tối đa 5000); ai được quyết định thì tính lúc hỏi (`AccessReviewRules.MayReview`,
  dùng chung cho writer và truy vấn): chủ nhóm hiện tại, quản lý hiện tại (dự phòng: người được chọn), người được chọn, hoặc chính người đó (SELF).
  Không ai tự quyết định về mình ngoài SELF (như Entra mặc định). Mục không thuộc phần mình trả 404 như mục không tồn tại.
- Kết thúc: ACTIVE → COMPLETED đúng một lần bằng UPDATE có điều kiện (quản trị viên, worker trên nhiều node có thể tranh nhau). Sau đó từng mục
  được thực hiện trong giao dịch riêng qua `RemoveMemberAsync`/`RemoveAdminRoleAsync` (sự kiện, giấy phép, audit như gỡ bằng tay; tác nhân
  `system` tên `access_review:<tên>`), ghi `outcome`; chạy dở thì `AccessReviewMonitor` (5 phút) làm tiếp các mục chưa có outcome, xong mới
  đặt `applied_at`. Luật "không mất GA cuối cùng" thắng: outcome `KEPT_LAST_ADMIN`.
- Quyền: `policies.read/write` (quản trị viên bảo mật quản lý đợt rà soát như Identity Governance của Entra) **và** quyền gỡ bằng tay tương ứng
  (`directory.groups.write` / `roles.write`), để đợt rà soát không thành đường vòng gỡ quyền người khác.
- Người rà soát nhận thư lúc bắt đầu (`access_review_started`). Xoá người: mục của họ bị xoá, vai trò người rà soát/người tạo thành ẩn danh
  (gồm `array_remove` trên `reviewer_ids`).

## D104. Gói truy cập, tự xin quyền (hợp đồng 1.40, 2026-12-20, docs/13 dòng 18f, 3c, 3e, 10g)

- Một gói = danh sách nhóm (gán tay, không động/SCIM/LDAP, **không đặc quyền** — `PrivilegedGroups`, như D67) + ứng dụng (phân công
  `apps.assignments`) + một chính sách duy nhất: ai được xin (thành viên, có thể giới hạn theo nhóm trực tiếp; khách và tài khoản tài nguyên
  không), phê duyệt một cấp (quản lý của người xin, người dự phòng nếu không có; hoặc người được chọn), lý do, thời hạn. Không có catalog,
  phê duyệt nhiều cấp, người ngoài tổ chức hay câu hỏi khi xin (để đợt sau).
- Yêu cầu và lần gán là một dòng (`policy.access_package_assignments`) qua các trạng thái; "chỉ một yêu cầu/lần gán sống mỗi người mỗi gói" là
  unique index một phần (`status IN ('PENDING','DELIVERED')`). Hai người duyệt cùng lúc: UPDATE có điều kiện `status = 'PENDING'`, người đầu thắng.
- Cấp: dưới khoá thư mục của tenant, trong cùng giao dịch, qua `AddMemberAsync`/`AssignAppAsync` (sự kiện, giấy phép, audit thường). Kiểm tra có
  sẵn **trước** khi thêm (lỗi unique trong giao dịch PostgreSQL làm hỏng cả giao dịch) và ghi `added_group_ids`/`added_app_ids`.
- Thu lại (hết hạn, trả lại, quản trị viên kết thúc): chỉ những gì lần gán đã thêm; thứ mà một lần gán sống khác của cùng người cũng cấp thì
  chuyển sang lần gán đó (đi khi gói cuối cùng kết thúc). Quyền có trước gói không bao giờ bị gỡ.
- Hết hạn và yêu cầu quá 14 ngày: chạy cùng nhịp `AccessReviewMonitor` (5 phút). Sửa gói chỉ áp dụng cho lần cấp sau (như Entra).
- Quyền: `policies.read/write` và quyền cấp bằng tay tương ứng (`directory.groups.write`, `apps.write`) khi tạo/sửa gói. Gói người hỏi không được
  xin và yêu cầu không thuộc phần người hỏi duyệt đều trả 404.
- Thư: người duyệt khi có yêu cầu (`access_package_requested`), người xin khi có quyết định (`access_package_approved|denied`). Xoá người: các
  lần gán của họ bị xoá; vai trò người duyệt thành ẩn danh (`array_remove` trên `approver_ids`).

## D105. Chủ ứng dụng (hợp đồng 1.41, 2026-12-20, docs/13 dòng 9h)

- Chủ ứng dụng là thành viên của tổ chức (không khách, không tài khoản tài nguyên, đang bật) được quản trị viên (`apps.write`) gắn vào một ứng
  dụng **do chính tổ chức đăng ký** (`apps.app_owners`, tối đa 20 chủ mỗi ứng dụng, "một dòng mỗi người mỗi ứng dụng" là unique
  `ux_app_owners`). Ứng dụng sản phẩm Blue (`FirstParty`) và ứng dụng đa tổ chức của tổ chức khác không có chủ (`app_owner_not_allowed`).
- Chủ ứng dụng làm qua `/me/v1/owned-applications` những việc giữ cho ứng dụng chạy: xem, xoay bí mật (và kết thúc bí mật cũ), địa chỉ chuyển
  hướng, trang chủ, chứng chỉ. **Không** xoá ứng dụng, không đổi API/phạm vi, không đăng danh mục, không đồng ý thay tổ chức, không phân công,
  không thêm chủ khác — các việc đó đổi những gì ứng dụng được phép, vẫn chỉ của quản trị viên. Khác Entra (chủ làm gần hết): chọn cách an toàn hơn.
- Mỗi việc của chủ đi qua đúng lệnh mà quản trị viên dùng (cùng kiểm tra, cùng audit, tác nhân là người chủ); quyền chủ kiểm lại ở mỗi yêu cầu
  (bị gỡ thì hết ngay). Ứng dụng không có chủ nào khác người ấy vẫn có quản trị viên — không có luật "chủ cuối cùng".
- Xoá/xoá vĩnh viễn người, chuyển thành hộp thư dùng chung: các dòng chủ của họ bị xoá. Xoá ứng dụng: các dòng chủ bị xoá cùng.

## D106. Rà soát tài khoản khách (hợp đồng 1.41, 2026-12-20, docs/13 dòng 15e)

- Loại rà soát thứ ba của D103: `GUESTS` = mọi tài khoản khách đang bật của tổ chức lúc bắt đầu. Người rà soát: `MANAGERS` (quản lý nếu có, không
  thì người dự phòng), `SELECTED` hoặc `SELF` (khách tự xác nhận còn cần); `OWNERS` không áp dụng.
- Từ chối (hoặc mặc định `REMOVE` khi không ai quyết): **tắt** tài khoản khách (`SetUserEnabledAsync`, kết thúc phiên ngay, sự kiện
  `user.disabled` lý do `policy` — không thêm giá trị mới cho sản phẩm), không xoá: quản trị viên bật lại được, vòng đời khách (D21) hay
  quản trị viên xoá sau. Kết quả mục: `DISABLED`. Entra có tuỳ chọn "chặn rồi xoá sau 30 ngày"; xoá tự động để đợt sau nếu cần.
- Quyền tạo: `directory.users.write` (như tắt người bằng tay), ngoài `policies.write` của API rà soát.

## D107. Thuộc tính mở rộng của người (hợp đồng 1.41, 2026-12-20, docs/13 dòng 7l)

- Tổ chức định nghĩa tối đa 50 thuộc tính (`directory.extension_attributes`: tên camelCase 1–40, kiểu STRING ≤ 1000 ký tự | INTEGER (64 bit) |
  BOOLEAN | DATE `yyyy-MM-dd`, tên hiển thị, mô tả). Tên và kiểu không đổi sau khi tạo (đổi kiểu làm giá trị cũ sai nghĩa) — muốn khác thì xoá
  rồi tạo lại. Không có thuộc tính nhiều giá trị, bắt buộc, hay theo ứng dụng như Entra (để đợt sau nếu cần).
- Giá trị nằm ngay trên hàng người (`users.extensions` jsonb, khoá sắp theo thứ tự) để đọc không cần bảng phụ và ETag/`updated_at` đổi cùng
  hàng. Ghi qua `UpdateUserAsync` (PATCH người dùng ở `/admin/v1` và `/directory/v1` với quyền ghi người dùng): kiểm cả lô, sai một thì không
  ghi gì; `changed` của `user.updated` là `extensions` (không nêu từng tên — sản phẩm đọc lại người đó).
- Xoá định nghĩa = xoá giá trị của mọi người (như D69: thứ không ai thấy/sửa được nữa thì không giữ), mỗi người một `user.updated`. Xoá vĩnh
  viễn người: hàng bị xoá; giữ tối thiểu do lưu giữ pháp lý: `extensions` về `{}`.
- Chưa đưa vào thẻ (claim tuỳ chọn là dòng 9i), SCIM hay ngôn ngữ lọc: thêm sau là MINOR.
- Quyền: đọc định nghĩa `directory.users.read`; tạo/sửa/xoá định nghĩa `tenant.settings.write` (đổi lược đồ của cả tổ chức); ghi giá trị như
  mọi trường của người.

## D108. Claim tuỳ chọn trong ID token (hợp đồng 1.41, 2026-12-21, docs/13 dòng 9i)

- Danh sách đóng: `department`, `job_title`, `employee_id`, `office_location` (tên như Entra) và `ext.<tên>` cho thuộc tính mở rộng (D107), gộp vào
  một claim object `bid_ext` để tên của tổ chức không bao giờ trùng claim chuẩn hay claim của BlueID. Không có claim tuỳ ý (biểu thức, hằng số).
- Chỉ ID token: access token có đích là tài nguyên (API), không phải ứng dụng; API của tổ chức muốn thêm thì đọc danh bạ. Chỉ với phạm vi `profile`
  (người dùng đã đồng ý chia sẻ hồ sơ) và chỉ người của chính tổ chức sở hữu ứng dụng — khách mời hay người tổ chức khác dùng ứng dụng nhiều
  tổ chức thì không, vì tổ chức kia không chọn cho họ. Ứng dụng first-party bị bỏ qua (hợp đồng của chúng là mục 5.3 cố định).
- Lưu trong `apps.applications.optional_claims` jsonb, sắp thứ tự, kiểm `ext.*` với định nghĩa đang có lúc lưu; lúc cấp thẻ chỉ lấy thuộc tính
  vẫn còn (xoá định nghĩa thì claim biến mất ở thẻ sau, danh sách của ứng dụng để nguyên). Áp ở mọi chỗ cấp thẻ cho người qua `ForUser` có ID
  token: authorize, refresh, device. Token Exchange và tab không cấp ID token.

## D109. Bộ sưu tập ứng dụng (hợp đồng 1.41, 2026-12-21, docs/13 dòng 3b)

- Bộ sưu tập chỉ **nhóm** ứng dụng thành tab trong trình khởi chạy ("Ứng dụng của tôi"); không cấp quyền gì. Mỗi người thấy trong một bộ đúng
  những ứng dụng có trong `/me/v1/launch` của mình (gán, chặn, trang chủ như 1.40); bộ không còn gì để mở thì ẩn. Vì vậy không cần gán bộ cho
  nhóm như Entra — ai không mở được ứng dụng nào trong bộ thì không thấy bộ đó. Tab "Tất cả" luôn đứng đầu.
- `apps.app_collections` (tên duy nhất trong tổ chức, thứ tự `position` do quản trị đặt, `application_ids` jsonb giữ thứ tự). Chỉ ứng dụng SAML
  và OIDC của chính tổ chức (không có ứng dụng sản phẩm của Blue: chúng có trình khởi chạy riêng, D79). Xoá ứng dụng không sửa bộ: id mồ côi
  bị lọc lúc đọc (đọc rẻ, không cần dọn trong mọi đường xoá). Tối đa 50 bộ × 100 ứng dụng.
- Quyền: đọc `apps.read`, ghi `apps.write` (như đăng ký ứng dụng). Ghi qua `IDirectoryWriter` (khoá tenant, nhật ký kiểm toán).

## D110. Thuộc tính bảo mật tuỳ chỉnh (hợp đồng 1.41, 2026-12-21, docs/13 dòng 7k)

- Như Entra: thuộc tính nhạy cảm (cấp độ tiếp cận, mã dự án mật…) chỉ hai vai trò mới thấy — `ATTRIBUTE_ASSIGNMENT_ADMIN` (định nghĩa + gán giá trị)
  và `ATTRIBUTE_ASSIGNMENT_READER` (đọc). Quản trị viên toàn cục **không** có quyền này (chỉ gán được vai trò cho người khác hay chính mình — việc gán
  đó nằm trong nhật ký kiểm toán), và vai trò tuỳ chỉnh (D100) không cấp được (chúng chỉ cấp quyền của quản trị viên toàn cục).
- Dùng lại D107: cùng bảng định nghĩa (cờ `security`, cùng không gian tên để một tên không mang hai nghĩa, mỗi loại tối đa 50), cùng kiểu và
  cách kiểm giá trị. Giá trị **tách cột** `users.security_attributes` (không nằm trong `extensions`) để mọi đường đọc người dùng sẵn có (User,
  `/directory/v1`, SCIM, delta, sự kiện, claim tuỳ chọn) không thể lỡ để lộ; bản xuất tổ chức bỏ cột này (`TenantExport.IsSecret`).
- Ghi qua `IDirectoryWriter.SetSecurityAttributesAsync`: kiểm toán chỉ ghi **tên** thuộc tính (người đọc nhật ký kiểm toán không có quyền xem giá
  trị), không change log / sự kiện (sản phẩm không được biết). Xoá định nghĩa xoá giá trị của mọi người. Xoá vĩnh viễn người: hàng bị xoá; giữ tối
  thiểu do lưu giữ pháp lý: về `{}`.
- Chưa có: bộ thuộc tính (attribute set), giá trị định sẵn, nhiều giá trị, dùng trong điều kiện truy cập/ABAC — làm khi có nhu cầu.

## D111. Manifest ứng dụng (hợp đồng 1.41, 2026-12-21, docs/13 dòng 9g)

- Manifest là **một cách nhìn** đăng ký ứng dụng dạng JSON, không phải nơi lưu riêng: đọc ghép từ đăng ký, chứng chỉ, API tab, claim tuỳ chọn; ghi
  chuyển thành đúng các lệnh của endpoint riêng (redirect, trang chủ, claim tuỳ chọn, API) để luật, kiểm toán và mã lỗi chỉ có một chỗ. Chỉ lệnh nào
  thật sự đổi mới chạy (không sinh dòng kiểm toán thừa).
- Chỉ đọc: định danh, loại, nhiều tổ chức, PAR, thuật toán ký, quyền đã xin, bí mật và chứng chỉ (có thao tác riêng: xoay bí mật, thêm/bỏ chứng chỉ
  — không ai dán khoá hay bí mật vào JSON). Gửi lại giá trị như cũ thì chấp nhận (đọc–sửa–ghi nguyên tài liệu); khác thì `manifest_read_only`. Ngày
  giờ so theo thời điểm, không theo chuỗi.
- Một giao dịch cho cả lần ghi (các lệnh dùng chung DbContext; writer tham gia giao dịch ngoài): lỗi ở trường sau hoàn tác trường trước.
- Khác Entra: không có thuộc tính tuỳ ý, không đổi tên/loại qua manifest, `manifestVersion` cố định 1 (thêm trường là MINOR).

## D114. Vai trò của chính người gọi cho BlueAdmin (hợp đồng 1.42, 2026-12-21, B-32 của BlueAdmin)

- BlueAdmin cần biết người đăng nhập giữ vai trò theo đơn vị nào để cho họ vào và chỉ hiện phần họ làm được. Chọn **endpoint**
  `GET /admin/v1/me/admin-access`, **không** thêm claim: `bid_admin_roles` là hợp đồng với mọi sản phẩm (vai trò toàn tenant), thẻ không phình theo
  số đơn vị và cây con, đổi phạm vi có hiệu lực ngay ở lần gọi sau (thẻ sống tới 15 phút thì không).
- Câu trả lời tính bằng đúng luật của `RequirePermission`/`AdminReach`: vai trò theo đơn vị chỉ mở `Permissions.OrgUnitScoped` (quản lý người), phạm
  vi là đơn vị cùng cây con. Không thêm quyền mới, không đổi kiểm tra ở `/admin/v1`: BlueID vẫn tự quyết mọi lần gọi.
- **Nhóm không theo đơn vị** (khác Entra, nơi đơn vị quản trị chứa cả nhóm): nhóm ở BlueID không thuộc đơn vị tổ chức; cho quản trị viên một đơn vị
  sửa nhóm có thể đưa người ngoài đơn vị vào nhóm cấp quyền. Giữ quản lý nhóm là việc toàn tenant (an toàn hơn); làm sau nếu cần, bằng quyết định
  riêng.
- `SelfGuarded`: ai có phiên cũng đọc được vai trò của chính mình (không có vai trò → danh sách rỗng, không 403), để BlueAdmin phân biệt "không có
  vai trò" với "lỗi".

## D113. Tự đăng ký (hợp đồng 1.42, 2026-12-21, docs/13 dòng 15f)

- Entra có hai thứ cùng tên: "tự đăng ký có xác minh thư" (người có thư ở tên miền của tổ chức tự vào tổ chức) và luồng đăng ký của External ID
  (khách hàng, khách mời tự đăng ký vào ứng dụng). BlueID làm **cái thứ nhất**, cho người của tổ chức: khách vẫn chỉ vào bằng lời mời (D21, D61),
  không có luồng khách tự đăng ký (an toàn hơn; tổ chức nào cần thì mời).
- **Mặc định tắt**, bật theo tenant (`policy.self_service_signup_policies`), chọn **từng tên miền** (đã xác minh, không liên kết IdP — người của tên miền
  liên kết đăng nhập ở IdP, BlueID không giữ mật khẩu của họ, BUG-093). Tenant nền tảng không bật được (người vận hành không tự tạo).
- Xác minh địa chỉ **trước khi** có tài khoản: bảng riêng `auth.signup_requests` (thư, SHA-256 của mã 256 bit, hạn 1 giờ, dùng một lần, tối đa 3 lần/giờ
  mỗi địa chỉ), không dùng `auth.email_tokens` (cột đó gắn với người đã có). Liên kết mới làm liên kết cũ của cùng địa chỉ hết hạn.
- **Không lộ ai có tài khoản**: trang trả lời giống nhau, cùng thời gian tối thiểu như đăng nhập. Địa chỉ đã có tài khoản (UPN hay địa chỉ phụ, kể cả
  người đã xoá mềm) không nhận thư nào — không gửi thư "bạn đã có tài khoản" (ít thư lạ hơn; người đó dùng "Quên mật khẩu").
- Tài khoản tạo ra: thành viên `LOCAL`, UPN = thư = địa chỉ đã chứng minh, **không** giấy phép (tự cấp giấy phép D68 vẫn chạy nếu tổ chức bật),
  **không** vai trò. Nhóm: chỉ nhóm tĩnh của BlueID, tối đa 10, **không nhóm đặc quyền** (cấp vai trò sản phẩm hoặc có trong chính sách truy cập
  có điều kiện) — kiểm lúc lưu chính sách và lại lúc tạo (nhóm đổi tính chất sau đó thì bị bỏ qua, không ép). Tạo người, tiêu liên kết, thêm nhóm
  trong **một giao dịch** của writer (`SignUpUserAsync`): mật khẩu bị từ chối hay địa chỉ vừa bị chiếm thì liên kết vẫn dùng lại được.
- **Không tạo phiên** sau khi đăng ký: chuyển về trang đăng nhập với tên điền sẵn — mọi kiểm tra của đăng nhập (đăng ký yếu tố thứ hai bắt buộc,
  truy cập có điều kiện, chính sách khoá) đi một đường như mọi người.
- Tắt chính sách làm mọi liên kết còn sống hết hạn trong cùng giao dịch; liên kết đang sống còn được kiểm lại lúc mở (tên miền vẫn trong chính sách,
  chưa liên kết IdP, tenant còn hoạt động, địa chỉ chưa có chủ). Xoá hẳn người xoá dòng đăng ký gắn với người hoặc địa chỉ của họ.
- Không sự kiện mới: `user.created` (`source = local`) và `group.membership_changed` như thường. Nhật ký `user.signed_up` (người làm = chính người mới,
  loại `self_signup`), `policy.self_service_signup_changed`. Phê duyệt của quản trị viên trước khi vào (Entra không có ở luồng này): không làm.

## D112. Vai trò của API do tổ chức định nghĩa (hợp đồng 1.42, 2026-12-21, docs/13 dòng 9f)

- Ứng dụng của tổ chức bật API (`api://{clientId}`, D62) định nghĩa được **vai trò** (tối đa 50: `value`, `displayName`, `description`), lưu ngay
  trên ứng dụng (`apps.client_applications.api_roles` jsonb). Không tạo `apps.resources` cho API của tổ chức: tài nguyên ở BlueID là danh mục toàn
  hệ thống của OpenIddict (phạm vi, quyền tài nguyên), tổ chức không được ghi vào đó.
- **Phạm vi giữ một cái cố định** `access_as_user` (như D62): tên phạm vi duy nhất toàn hệ thống, và thẻ tab chỉ do sản phẩm Blue đã uỷ quyền trước
  xin thay người — vai trò là chỗ phân quyền trong API. Khác Entra ở chỗ này (cố ý, chọn an toàn hơn).
- Gán ở bảng riêng `apps.api_role_assignments` (người hoặc nhóm, duy nhất theo ứng dụng + vai trò + người/nhóm), không trộn với
  `apps.app_role_assignments` (vai trò trên tài nguyên sản phẩm) hay `apps.assignments` (gán ứng dụng). Giữ vai trò **không** thay cho gán ứng dụng:
  ứng dụng "chỉ người được gán" vẫn đòi gán (ít luật ngầm hơn).
- **Chỉ tổ chức sở hữu** định nghĩa và gán, cho người/nhóm của chính mình; người của tổ chức khác dùng ứng dụng nhiều tenant không có `roles` (như D76:
  vai trò do tổ chức khác gán không tính). Chỉ đường đổi thẻ tab mang `roles`; ứng dụng tự lấy thẻ (client credentials, D76) không tới `api://`.
- Bỏ vai trò khỏi danh sách → mọi lượt gán của nó bị xoá mềm trong cùng giao dịch. Xoá nhóm xoá mềm lượt gán của nhóm với đúng `DeletedAt` của nhóm,
  khôi phục nhóm trả lại (như vai trò ứng dụng sản phẩm). Xoá hẳn người, chuyển thành hộp thư dùng chung: xoá lượt gán của người.
- Không sự kiện: thẻ tab sống tối đa 15 phút và không refresh, đổi vai trò có hiệu lực ở lần đổi sau. Nhật ký: `app.api_roles_changed`,
  `app.api_role_assigned`, `app.api_role_unassigned`.

## D115. Quy trình vòng đời vào làm / nghỉ việc (hợp đồng 1.42, 2026-12-21, docs/13 dòng 18g)

- Mốc là hai trường mới của người: `employeeHireDate`, `employeeLeaveDate` (kiểu ngày, không giờ). Chúng nằm trên User, ghi bằng `PATCH`
  như các trường hồ sơ khác, để nguồn nhân sự (sau này 18j, hôm nay quản trị viên hay sản phẩm có quyền ghi người dùng) chỉ cần đặt ngày.
  Không đưa vào thẻ, SCIM hay bộ lọc ở bản này (thêm sau là việc MINOR).
- Quy trình gồm loại (JOINER/LEAVER), độ lệch −60..60 ngày, phạm vi đơn vị (cả cây con, rỗng = mọi thành viên), và danh sách bước cố định. Chọn
  **danh sách bước đóng**, không phải bước tuỳ ý (gọi URL ngoài, chạy kịch bản): mỗi bước đi qua `IDirectoryWriter` như thao tác tay, nên có sự
  kiện, nhật ký, khoá tenant, quy tắc nhóm/giấy phép sẵn có. Gọi ra ngoài sẽ làm cùng `events` (sản phẩm đã nhận `user.*`).
- **Không bước nào trao thông tin đăng nhập** (không gửi mật khẩu hay mã truy cập tạm qua thư, D56): thư chào mừng chỉ có tên tài khoản và đường
  dẫn cổng. Mã truy cập tạm vẫn do quản trị viên tạo và chuyển tận tay.
- **Người giữ vai trò quản trị bất kỳ bị bỏ qua** (lượt `SKIPPED`, `admin_role_holder`): quy trình chạy dưới tên hệ thống, không được tắt, xoá
  hay đổi nhóm của quản trị viên (cùng lý do BUG-094). Nhóm đặc quyền (cấp vai trò sản phẩm, có trong truy cập có điều kiện) không là đích của
  `ADD_TO_GROUPS` — kiểm khi lưu và lại khi chạy. `REMOVE_FROM_GROUPS` chỉ gỡ nhóm tĩnh quản lý trong BlueID (nhóm động tự tính lại, nhóm
  SCIM/LDAP thuộc nguồn của chúng). `DELETE_ACCOUNT` là xoá mềm (30 ngày khôi phục) và luôn là bước cuối.
- Chạy **một lần cho mỗi quy trình, người và mốc**: chỉ mục duy nhất `ux_lifecycle_runs_scheduled` là chỗ "giành" lượt, nên nhiều worker hay
  hai vòng liền nhau không chạy lặp; đổi mốc thì là mốc mới, chạy lại. Ngày tính theo múi giờ mặc định của tenant (ngày vào làm là ngày lịch
  ở nơi tổ chức). Worker dừng thì chạy bù trong 7 ngày; quá 7 ngày thì không chạy (an toàn hơn: một quy trình vừa bật không xoá hàng loạt
  người nghỉ việc từ năm trước). Chạy tay (`run`) không xét mốc và không chiếm lượt theo lịch.
- Bước lỗi không dừng bước sau; kết quả từng bước (`DONE|SKIPPED|FAILED` + mã) lưu ở `directory.lifecycle_runs`, nhật ký `lifecycle.run_completed`
  trên người đó. Xoá quy trình là xoá mềm, lượt chạy giữ làm lịch sử; xoá hẳn người xoá các lượt chạy của họ.
- Quyền riêng `lifecycle.read|write` và vai trò `LIFECYCLE_WORKFLOWS_ADMIN` (kèm đọc người dùng, nhóm, giấy phép), quản trị viên toàn cục có sẵn;
  không mở cho vai trò theo đơn vị.

## D116. Cấp phát từ hệ thống nhân sự (hợp đồng 1.42, 2026-12-21, docs/13 dòng 18j)

- Entra có hai đường: kết nối dựng sẵn với Workday/SuccessFactors, và "API-driven inbound provisioning" (hệ thống nhân sự bất kỳ gửi lô SCIM).
  Chọn **đường thứ hai, trên SCIM sẵn có**: không gắn BlueID với một phần mềm nhân sự cụ thể (ở Việt Nam mỗi nơi một phần mềm, nhiều nơi chỉ có
  Excel), nguồn nhân sự là một client cấp phát kiểu token như IdP (token, phạm vi `source = SCIM`, nhật ký, phiên bản), không thêm loại client
  hay nguồn mới. Một kịch bản nhỏ đọc tệp xuất của phần mềm nhân sự rồi gửi lô là đủ.
- **SCIM Bulk** (RFC 7644 3.7): tối đa 100 thao tác, thân ≤ 1 MB (giới hạn sẵn có của cấp phát), chạy theo thứ tự, mỗi thao tác riêng (RFC không
  đòi tất cả hoặc không gì; khoá tenant và phiên bản của từng tài nguyên vẫn áp dụng). `bulkId` chỉ trỏ ngược (thao tác trước): không sắp xếp
  lại, không vòng — đơn giản và đoán trước được; nguồn tự xếp quản lý trước nhân viên.
- **Khớp theo `externalId`** chỉ trong Bulk: POST một người mà client đã có `externalId` đó → thay (200). `externalId` theo RFC là mã phía client,
  đúng là mã nhân viên của nguồn. Chỉ khớp trong người của **chính client** (không bao giờ chiếm người tạo tay hay của nguồn khác). POST lẻ giữ
  nghĩa cũ (409) để không đổi hành vi với IdP sẵn có.
- **Mở rộng HR** riêng của BlueID (`urn:blueid:params:scim:schemas:extension:hr:1.0:User`) thay vì nhét vào Enterprise: `hireDate`, `leaveDate`
  nuôi quy trình vòng đời (D115) — nguồn nhân sự đặt ngày, quy trình làm phần còn lại; `managerEmployeeNumber` vì nguồn không biết mã BlueID
  của quản lý (chỉ ghi; không tìm được đúng một người → từ chối, không bỏ qua — BUG-035). Thiếu khối = ngày giữ nguyên, để PUT của IdP cũ không
  xoá ngày quản trị viên đã đặt.
- Nghỉ việc: nguồn gửi `active: false` và/hoặc `leaveDate`; tắt/xoá/gỡ quyền theo quy trình LEAVER của tổ chức. Không gửi mật khẩu qua SCIM (D25).

## D117. Đăng nhập bằng chứng chỉ người dùng (hợp đồng 1.42, 2026-12-21, docs/13 dòng 5i)

- Như Entra CBA: tổ chức tải CA gốc/trung gian của **chính mình**; chuỗi chỉ được dựng tới CA gốc của tenant (`CustomRootTrust`, không kho tin cậy của
  máy, không tải chứng chỉ trung gian từ AIA — không để chứng chỉ quyết định BlueID đi đâu). Chỉ chứng chỉ công khai: PEM có khoá riêng bị từ chối
  để khoá không bao giờ nằm trong CSDL.
- **Host riêng sau proxy** thay vì hỏi chứng chỉ ở host chính: hỏi chứng chỉ máy khách ở TLS làm trình duyệt bật hộp chọn ở mọi trang, và Kestrel
  sau proxy không thấy TLS của trình duyệt. Proxy (`mode request`, không tự kiểm) chuyển DER base64 kèm **bí mật dùng chung** (so `FixedTimeEquals`);
  host chính luôn xoá hai tiêu đề; host certauth chỉ phục vụ một trang (còn lại 404). Không đặt `BID_CERTAUTH_HOST` = không có tính năng.
- Hai host không chung cookie: vé (Data Protection, 5 phút) mang người, tenant, `ReturnUrl`, ngôn ngữ và nonce; host chính đặt nonce vào cookie
  `bid_cba` trước khi chuyển. Trở về bằng mã dùng một lần (2 phút, `auth.used_tokens` loại `certauth`) chỉ đổi được khi nonce khớp cookie — mã lộ
  (Referer, lịch sử) không mở được phiên ở trình duyệt khác.
- Thu hồi: CRL của từng CA có địa chỉ (http(s) qua HttpClient `blueid-federation` có chặn mạng nội bộ, ≤ 10 MB), kiểm chữ ký và tên CA, giữ tới
  `nextUpdate` (làm mới sau 4 giờ), không bao giờ thay bằng danh sách cũ hơn. **Không lấy được → từ chối** (fail closed). Không có địa chỉ = không
  kiểm (giống Entra; giao diện cảnh báo). OCSP chưa làm: CRL đủ cho CA nội bộ, OCSP thêm một đường mạng ra ngoài mỗi lần đăng nhập.
- Khớp người: UPN (SAN otherName) hoặc e-mail (SAN rfc822Name) phải **bằng** tên đã gõ ở bước tên — không tìm người theo chứng chỉ (không lộ tài
  khoản, không chiếm tài khoản khác cùng tenant). Liên kết hiện theo tên miền có chính sách bật, không theo người. Tên miền liên kết IdP: từ chối.
- `amr`: `swk` (RFC 8176, khoá do phần mềm/thẻ giữ). Mặc định là **một** yếu tố (không biết khoá có PIN không); tổ chức bật "hai yếu tố" khi phát
  thẻ có PIN → `["swk","mfa"]`. `swk` + `otp`/`hwk` ở bước hai = `mfa`. Sau đó đi đúng đường của mọi lần đăng nhập (`SecondStepAfterFederationAsync`,
  `CompleteAsync`: trạng thái tài khoản, truy cập có điều kiện, nhật ký).
- Kiểm KU `digitalSignature` (nếu có) và EKU `clientAuth` hoặc đăng nhập thẻ thông minh (nếu có); CA phải là CA, còn hạn, RSA ≥ 2048 hoặc EC; tối đa
  20 CA mỗi tenant. Gỡ CA gốc cuối cùng → chính sách tự tắt.

## D118. Không làm thông báo đẩy/khớp số; duyệt trên điện thoại bằng passkey (2026-12-21, docs/13 dòng 5b)

- Thông báo đẩy kiểu Microsoft Authenticator cần một ứng dụng xác thực di động của Blue (đặc tả không có), khoá đăng ký thiết bị, và dịch vụ đẩy
  của Google/Apple (FCM/APNs: tài khoản nhà phát triển, khoá bên ngoài, dữ liệu đi qua bên thứ ba). Làm nửa vời (không ứng dụng) là stub — không làm.
- Lý do chọn khác, không chỉ vì thiếu ứng dụng: thông báo đẩy kể cả có khớp số vẫn **lừa được** (trang giả chuyển tiếp số cho người dùng gõ); passkey
  gắn với tên miền nên không lừa được. Nhu cầu "duyệt trên điện thoại" đã có: passkey nằm trên điện thoại, đăng nhập trên máy tính bằng mã QR +
  Bluetooth (FIDO hybrid, CTAP 2.2) — BlueID không giới hạn `authenticatorAttachment`, nên mọi trình duyệt hiện hành đều cho cách này mà không cần
  thêm mã. Entra cũng đang đưa passkey vào chính Authenticator.
- Mở lại khi có ứng dụng di động của Blue cần yếu tố này: khi đó làm theo hướng passkey trong ứng dụng (chống lừa đảo), không theo hướng đẩy/duyệt.

## D119. Đòi đổi mật khẩu trong chính sách truy cập (hợp đồng 1.42, 2026-12-22, docs/13 dòng 14e)

- Bổ sung D99: `grant.requirePasswordChange`. Người mà điều kiện `userRisk` của chính sách nhắm tới phải đổi mật khẩu rồi mới đi tiếp; đổi xong thì rủi ro
  thành REMEDIATED (D99) nên chính sách hết áp dụng — không có trạng thái "đã đổi" riêng phải lưu.
- Chỉ lưu được khi có điều kiện `userRisk` không gồm `none` (nếu không sẽ đòi mãi), có `requireMfa` hoặc `requirePhishingResistant`, và không kèm
  `block` → sai thì `policy_password_change_invalid`. Entra cũng buộc đi cùng MFA: ai đoán được mật khẩu mà không có yếu tố thứ hai thì không được
  tự xoá rủi ro bằng chính mật khẩu đó. Bộ đánh giá hỏi MFA trước, đổi mật khẩu sau.
- Nơi đổi: trang `/password/change` sẵn có, bằng phiên của người đó, **vẫn hỏi mật khẩu hiện tại** (có đếm lần sai, BUG-143); phiên mới giữ `amr` cũ.
  Authorize, SAML, trang thiết bị chuyển tới đó rồi quay lại đúng yêu cầu (như điều khoản, D96). `prompt=none` → `interaction_required`; làm mới
  thẻ, đổi thẻ → `invalid_grant`; mật khẩu ứng dụng và phiên khách bị chặn.
- Khác D96 ở **trang của chính BlueID**: chính sách phủ cả "blueid" thì cổng và API của nó đóng tới khi đổi xong (`SessionAccessCheck` trả
  `AllowedForPasswordChange` chỉ cho trang đổi mật khẩu, đăng xuất và các đường giao thức). Đăng nhập xong được đưa thẳng tới trang đổi; cookie đó chưa
  được đánh dấu "đã kiểm" nên yêu cầu kế tiếp bị kiểm ngay, không đợi 5 phút.
- Người không có mật khẩu ở BlueID (liên kết IdP, LDAP pass-through, chỉ dùng passkey): không đổi được ở đây, trang nói nhờ quản trị viên; quản trị
  viên xử lý ở nguồn rồi bỏ qua rủi ro. Không tự cho qua: rủi ro chưa được xử lý.

## D120. Ảnh người dùng: phía gửi thu nhỏ, BlueID chỉ kiểm (hợp đồng 1.43, 2026-12-23, B-34 của BlueAdmin)

- Giữ cách có sẵn (ba ảnh 48/96/240 đã cắt) và ghi vào hợp đồng, thay vì nhận một ảnh gốc rồi tự thu nhỏ: giải mã ảnh do người ngoài gửi trên máy chủ
  cần thêm một thư viện ảnh (bề mặt tấn công, "bom" giải nén) chỉ để làm việc trình duyệt làm sẵn. BlueID chỉ đọc phần đầu tệp (`ImageProbe`).
- Hệ quả: siêu dữ liệu của ảnh (EXIF) do phía gửi bỏ — hợp đồng ghi rõ; cổng BlueID vẽ lại qua canvas nên đã bỏ.
- `PUT` không có `sizes` = gỡ ảnh giữ nguyên (hành vi đã phát hành), ghi thành lưu ý trong hợp đồng.

## D121. Khôi phục người đã xoá: giữ chỗ tên thay vì hỏi tên mới (hợp đồng 1.43, 2026-12-23, B-33 và B-47 của BlueAdmin)

- Microsoft 365 thả tên của người đã xoá rồi hỏi tên mới khi khôi phục bị trùng. BlueID giữ chỗ tên và mọi địa chỉ tới khi xoá hẳn (từ Phase 4), nên không có
  gì để hỏi. Giữ cách này: thư gửi tới người vừa nghỉ không rơi vào tay người mới trùng tên, và khôi phục luôn trả lại đúng như cũ.
- Ai cần tên ngay thì xoá hẳn người cũ — một quyết định rõ ràng, có nhật ký — thay vì mất dần địa chỉ mà không biết.
- Đơn vị bị xoá trong lúc chờ: người trở lại không thuộc đơn vị nào (BUG-153), không tự dựng lại đơn vị.

## D122. Địa chỉ phụ của nhóm (hợp đồng 1.44, 2026-12-23, B-36 của BlueAdmin)

- Dùng chung bảng `user_addresses` (đã có `group_id`, `type`) và chỉ mục duy nhất toàn hệ thống: không migration, không chỗ thứ hai để trùng địa chỉ.
- Đổi địa chỉ chính vẫn thả địa chỉ cũ như trước 1.44 (Microsoft 365 giữ nó làm địa chỉ phụ): đổi nghĩa của `PATCH mail` đã phát hành là thay đổi phá vỡ.
  Ai muốn giữ thì thêm lại một lần gọi; địa chỉ phụ có sẵn không bị mất khi đổi.
- Địa chỉ phụ của nhóm không vào SCIM hay LDAP: hai nguồn đó không có khái niệm này cho nhóm.

## D123. Lỗi giấy phép tính tại chỗ, không lưu (hợp đồng 1.45, 2026-12-23, B-37 của BlueAdmin)

- Microsoft 365 cho người vào nhóm rồi ghi lỗi "hết ghế" từng người. BlueID từ chối cả thao tác khi vượt ghế (mục Giấy phép ở trên), nên không có người chờ
  ghế; đổi sang kiểu Microsoft là đổi nghĩa của 409 đã phát hành và làm người mất sản phẩm âm thầm → giữ nguyên.
- Vẫn có người được gán mà không có giấy phép: gói hết hạn, ngưng, chưa mua (thêm người vào nhóm của SKU chưa có gói không bị từ chối vì không tốn ghế nào),
  và tài khoản tài nguyên trong nhóm. `GET license-errors` tính từ cùng dữ liệu với `Licensing.EffectiveAsync` — không bảng mới, không bao giờ cũ, không cần
  "thử lại". Phép thử so danh sách với giấy phép thật của từng người để hai chỗ không lệch nhau.

## D124. Người dùng xin giấy phép (hợp đồng 1.46, 2026-12-23, B-38 của BlueAdmin)

- Bảng `tenant.license_requests` (migration `LicenseRequests`, chỉ thêm bảng); một yêu cầu chờ mỗi người mỗi SKU là chỉ mục duy nhất.
- Không có công tắc bật/tắt: xin không cấp gì, chỉ quản trị viên cấp; chỉ thấy SKU tổ chức đã mua. Quản trị viên không bị thư dồn: một thư mỗi yêu cầu mới,
  không có lệnh rút yêu cầu nên không lặp xin–rút để gửi thư được.
- Duyệt gán trong cùng giao dịch và khoá tenant với mọi thay đổi giấy phép khác: không có trạng thái "đã duyệt mà chưa có giấy phép".
- Không thêm loại sự kiện: `user.license_changed` đã báo sản phẩm; người xin nhận thư và thấy kết quả ở cổng.

## D125. Tổ chức duyệt phiên hỗ trợ (hợp đồng 1.47, 2026-12-23, B-39 của BlueAdmin)

- Mặc định tắt để tổ chức đang có không mất đường hỗ trợ khi nâng cấp. Bật/tắt và quyết định cần `roles.write`: chỉ quản trị viên toàn cục, và phiên hỗ trợ
  chỉ đọc (D41) nên người điều hành đang ở trong tổ chức không tự duyệt hay tự tắt được.
- Luật nằm ở `GrantSupportAsync` (writer), không ở API: mọi đường cấp vé đều phải có yêu cầu đã duyệt khi tổ chức bật.
- Duyệt không mở phiên: người điều hành mở khi sẵn sàng, một lần, trong 12 giờ kể từ lúc xin (không gia hạn khi duyệt) — vé vẫn 2 phút như D41.
- Chỉ người đã xin dùng được duyệt đó. Người điều hành khác nhận 404. Tổ chức tắt chính sách thì yêu cầu cũ vẫn giữ nguyên kết quả của nó.
- Không có đường khẩn cấp vượt duyệt: không ai trả lời thì không ai vào. Tổ chức bật chính sách nên giữ ít nhất hai quản trị viên toàn cục.
- Migration `SupportApproval`: thêm cột `tenant.tenants.support_approval_required` (mặc định false) và bảng `auth.support_requests`.

## D126. Nhóm trong đơn vị tổ chức (hợp đồng 1.48, 2026-12-23, B-40 của BlueAdmin)

- Một nhóm một đơn vị (cột `directory.groups.org_unit_id`, migration `GroupOrgUnits`, chỉ thêm), giống người; Microsoft cho một nhóm vào nhiều đơn vị, nhưng cây đơn vị của
  BlueID đã cho cấp trên quản lý nhóm của cấp dưới.
- Đặt nhóm vào đơn vị không kéo thành viên theo: quản trị viên đơn vị quản lý nhóm, không quản lý những người trong nhóm nằm ngoài đơn vị (như Microsoft 365).
- `[RequirePermission(…, Units = true)]` phải ghi rõ trên từng endpoint nhóm: các endpoint khác dùng `directory.groups.read` (tài nguyên, vai trò ứng dụng của cả tổ
  chức) không tự mở theo. `Contract148Tests` đếm số endpoint đã mở và thử từng đường với nhóm ngoài phạm vi.
- Quy tắc động chỉ cho quản trị viên toàn tổ chức: quy tắc quét mọi người nên lách được giới hạn "chỉ thêm người trong phạm vi".
- `USER_ADMIN` theo đơn vị cũng quản lý nhóm của đơn vị, vì vai trò đó toàn tổ chức vốn có quyền nhóm. Nâng cấp không cho ai thêm gì: chưa nhóm nào thuộc đơn vị.
- `/directory/v1` ghi nhóm vẫn cần vai trò toàn tổ chức.

## D127. Chủ nhóm mời khách vào nhóm của mình (hợp đồng 1.49, 2026-12-23, B-42 của BlueAdmin)

- Một cờ `owners_may_invite` trong `policy.guest_invitation_policies` (migration `GuestOwnerInvitations`, chỉ thêm), không phải giá trị thứ tư của `whoMayInvite`: BlueAdmin
  và sản phẩm đã đọc ba giá trị cũ; thêm giá trị lạ sẽ làm máy khách cũ hiểu sai. Mặc định tắt: nâng cấp không cho ai thêm quyền mời.
- Quyền này gắn với nhóm: chủ nhóm chỉ mời khi nêu nhóm mình sở hữu, và khách vào đúng nhóm đó. Không nêu nhóm thì vẫn theo `whoMayInvite`.
- Lời mời và việc vào nhóm nằm trong một giao dịch: thiếu ghế giấy phép của nhóm (409) thì không có khách mồ côi và không có thư gửi đi.
- Chỉ nhóm mà chủ nhóm tự quản lý thành viên được (D93): không nhóm động, đồng bộ, đặc quyền. Luật đó gom vào `SelfServiceGroups`, dùng chung với cổng.

## D128. Thay đổi gói đã hẹn (hợp đồng 1.50, 2026-12-23, B-41 của BlueAdmin)

- Bảng `tenant.subscription_changes` (migration `SubscriptionChanges`, chỉ thêm). `SubscriptionMonitor` (mỗi phút) thực hiện theo thứ tự ngày, dưới khoá của tenant, nên nhiều
  máy chủ không làm hai lần.
- "Không gia hạn" không phải một dòng riêng: `validTo` đã là ngày kết thúc. Hai nơi giữ cùng một sự thật sẽ lệch nhau; `END` chỉ được tính lúc đọc.
- Đổi SKU sửa chính dòng gói và mọi chỗ nêu SKU cũ của tenant (lượt gán, yêu cầu đang chờ, thay đổi hẹn sau, chính sách tự nhận, quy trình vòng đời). Chỗ mới lưu SKU theo
  tenant phải thêm vào `SwitchSkuAsync`. Chỉ trong cùng sản phẩm: sang sản phẩm khác là mua gói mới, không phải đổi gói.
- Giảm ghế dưới số người đang giữ: không thực hiện, giống `PUT` ngay (không ai mất sản phẩm mà không ai biết). Không tự thử lại: tự giảm ghế nhiều ngày sau hẹn sẽ bất ngờ.

## D129. Logo nền tối và chủ đề theo nhóm (hợp đồng 1.51, 2026-12-23, B-43 của BlueAdmin)

- Bảng `tenant.themes`, cột `theme_id` ở `tenant.logos` (migration `BrandingThemes`: thêm bảng, thêm cột, thay chỉ mục duy nhất bằng chỉ mục có thêm cột). Mọi thay đổi đi dưới
  khoá thương hiệu của tenant nên hai người thêm cùng lúc không vượt quá năm chủ đề.
- Người ở nhiều chủ đề: thứ tự do quản trị viên đặt, không theo tên hay ngày tạo. Tính cả nhóm lồng nhau, như giấy phép.
- Chủ đề không vào thẻ: màu và logo là chuyện hiển thị, đổi lúc nào cũng được, và thẻ đã dài. Sản phẩm đọc một địa chỉ, giữ 5 phút.
- Trang đăng nhập chỉ dùng thương hiệu của tổ chức: hiện chủ đề theo tên vừa gõ sẽ cho người lạ biết người đó thuộc nhóm nào. Cũng vì thế thẻ uỷ quyền chỉ đọc được chủ đề của
  chính mình, trừ người đọc được mọi nhóm.
- Màu theo đúng luật tương phản sẵn có. Chế độ tối giữ màu của sản phẩm; logo tối riêng, không tự đảo màu ảnh (BlueID không giải mã ảnh, D18).
- Chủ đề có logo riêng mà thiếu logo tối thì không mượn logo tối của tổ chức: đó là một dấu hiệu khác.

## D130. Trường của thẻ hồ sơ (hợp đồng 1.52, 2026-12-23, B-44 của BlueAdmin)

- Một cột `card_fields` ở `policy.profile_field_policies` (migration `ProfileCardFields`, chỉ thêm; null = mặc định), chung dòng và ETag với danh xưng/cách đọc tên. Đường riêng
  (`policies/profile-card`) để `PUT policies/profile-fields` của máy khách cũ không vô tình xoá lựa chọn này.
- BlueID trả sẵn thẻ (`/users/{id}/card`) thay vì chỉ trả danh sách tên trường: năm sản phẩm không phải mỗi nơi tự ghép quản lý, đơn vị, nhãn thuộc tính mở rộng.
- Là lựa chọn hiển thị, không phải kiểm soát truy cập: đối tượng User giữ nguyên, nếu không sẽ là thay đổi phá vỡ. Tài liệu nói rõ để không ai hiểu nhầm.
- Thuộc tính bảo mật tuỳ chỉnh (D110) không bao giờ chọn được. Ngày nghỉ việc không nằm trong danh sách: đồng nghiệp không nên biết từ thẻ hồ sơ.

## D131. Thành viên nhận làm chủ nhóm không chủ (hợp đồng 1.53, 2026-12-23, B-45 của BlueAdmin)

- Bảng `directory.group_owner_claims` (migration `GroupOwnerClaims`, chỉ thêm), chỉ giữ hàm băm của mã. Đường dẫn gắn với một người: thư bị chuyển tiếp thì người khác không dùng
  được, và người nhận vẫn phải đăng nhập (kể cả MFA, truy cập có điều kiện).
- Phạm vi ứng dụng riêng `directory.groups.owner_claims` thay vì cho BlueAdmin `directory.readwrite.all`: việc nền hằng tuần chỉ cần đúng một việc, lộ khoá thì kẻ xấu cũng chỉ mời
  được thành viên sẵn có của nhóm.
- BlueID không gửi thư: BlueAdmin đã có lịch nhắc, lời nhắn và số lần (D25 bên đó); hai nơi cùng gửi sẽ trùng.
- "Có chủ" = còn một chủ có tài khoản chưa xoá, đúng như danh sách chủ mà API trả. Chủ bị khoá vẫn là chủ: khoá thường là tạm thời, đổi chủ thì không.
- Nhóm đặc quyền, động, đồng bộ không nhận được (luật D93): chủ nhóm đặc quyền tự thêm được người vào vai trò.
- Từ chối có hiệu lực 90 ngày, để thư nhắc hằng tuần không hỏi mãi một người đã nói không.
- Đặt chủ (`AddOwnerAsync`) nay cũng lấy khoá tenant: quản trị viên đặt chủ đúng lúc thành viên đồng ý thì không thành hai chủ ngoài ý muốn.

## D132. Ứng dụng con của SKU (hợp đồng 1.54, 2026-12-23, B-46 của BlueAdmin)

- Sản phẩm khai và tự chặn: BlueID không biết "Webmail" là gì. SKU chưa khai thì `servicePlans` rỗng và BlueAdmin không hiện công tắc, nên không có công tắc nào bấm mà vô tác dụng.
- Lượt gán chỉ lưu phần **tắt** (`tenant.license_assignments.disabled_plans`, null = bật hết): sản phẩm thêm ứng dụng con thì người đang có giấy phép dùng được ngay, đúng như gói
  trước đây. Thẻ thì mang phần **bật** (`plans`): sản phẩm cũ hay lỗi đọc thiếu sẽ chặn thừa chứ không mở thừa.
- Nhiều lượt gán: bật thắng tắt (như `lic`, giấy phép cộng dồn). Muốn tắt hẳn thì tắt ở mọi lượt gán; cổng ghi rõ "đang bật nhờ nhóm".
- `GET groups/{id}/licenses` trả danh sách chuỗi, không thêm trường được nên có `license-plans` riêng.
- `EffectiveAsync` trả `LicenseSet` (SKU + phần tắt chung) từ cùng một câu truy vấn: phát thẻ không tốn thêm lượt gọi cơ sở dữ liệu.
- Cột mới có mặc định, không sửa dữ liệu cũ (migration `ServicePlans`).

## D133. Tên miền nền tảng và dự phòng (hợp đồng 1.55, 2026-12-23, B-48 của BlueAdmin)

- Hai cờ ở `tenant.domains` (`is_platform`, `is_fallback`, migration `PlatformDomains`), chỉ mục duy nhất "một dự phòng mỗi tổ chức". Migration không biết `BID_PLATFORM_DOMAIN` nên
  tên miền `{slug}` của tổ chức cũ được đánh dấu lúc khởi động (`PlatformDomains.BackfillAsync`, chạy lại không sao).
- Tên miền dự phòng không bỏ được: tổ chức mất tên miền riêng (hết hạn, bán đi) vẫn còn chỗ để quản trị viên đăng nhập.
- Tên đã thuộc tổ chức khác thì **không cấp lại**, kể cả khi họ đã bỏ: thư và tên đăng nhập cũ của họ sẽ rơi vào tay người mới. Cùng lý do, tạo tổ chức có slug trùng tên như vậy bị
  từ chối `tenant_slug_taken`.
- Tối đa 5 mỗi tổ chức và danh sách tên giữ chỗ (BUG-071) dùng chung với slug, để không ai gom tên hay lấy `mail`, `login`.
- Bỏ tên miền mặc định rồi chuyển về dự phòng phải gửi `useFallback=true`; mặc định giữ 409 như cũ. BlueID không tự chuyển người sang tên miền khác: đổi tên đăng nhập hàng loạt
  mà người dùng không biết trước là khoá họ ở ngoài.
- Danh mục ứng dụng: nhà phát hành chỉ có tên miền nền tảng thì không được dấu "đã xác minh" (trước đây chỉ xét `{slug}`).

## D134. Nhận ra thiết bị của tổ chức bằng chứng chỉ (hợp đồng 1.56, 2026-12-23, R16 của BlueDrive)

- Đặc tả mục 12 để **quản lý thiết bị (MDM)** ngoài phạm vi và vẫn vậy: không đăng ký máy, không kiểm cấu hình, không có điều kiện "thiết bị tuân thủ" trong truy cập có điều kiện. BlueID chỉ
  trả lời "trình duyệt này có giữ chứng chỉ do tổ chức cấp cho máy không". Chủ dự án chưa chọn riêng việc này; quyết theo quy tắc "chọn hướng an toàn hơn, ghi lại, làm tiếp",
  mặc định tắt nên bỏ được mà không ảnh hưởng ai.
- Không dùng tên trình duyệt, cookie "máy đã biết" hay địa chỉ mạng: đều giả được. Dùng lại host certauth của D117.
- **CA riêng cho thiết bị** (`for_devices`): nếu dùng chung, người quản máy cấp chứng chỉ có tên người khác là đăng nhập thay được, và thẻ cá nhân cắm ở máy lạ lại thành "máy của tổ chức".
- Câu trả lời gắn với phiên: mã dùng một lần chỉ đổi được bởi trình duyệt giữ đúng phiên đã hỏi, nên máy của người khác không trả lời hộ được. Người có quyền trên máy vẫn có thể chép
  cookie phiên sang máy khác; muốn chặn xuất khoá thì khoá phải nằm trong TPM (ghi ở docs/02).
- Ba trạng thái. Không tải được danh sách thu hồi → **không biết**, không bao giờ `true`. Device flow không có claim: máy nhận thẻ không phải máy đã duyệt (dấu riêng `bid_sd` ở mã và
  refresh token phân biệt). Token Exchange chép thẻ nguồn thay vì đọc phiên, cùng lý do.
- Hỏi một lần mỗi phiên, không chặn đăng nhập: hỏi mỗi yêu cầu làm người dùng thấy hộp chọn liên tục. Đổi lại, chứng chỉ bị thu hồi giữa phiên chỉ có tác dụng sau tối đa 7 ngày; thu hồi
  phiên khi mất máy.
- Yêu cầu authorize quá dài để mang qua URL (> 7000 ký tự) thì bỏ qua bước hỏi: không biết còn hơn đăng nhập hỏng.

## D135. Quy trình xin giấy phép riêng của tổ chức (hợp đồng 1.57, 2026-12-23, B-49 của BlueAdmin)

- Bảng `policy.license_request_policies` (một dòng mỗi tổ chức, không có dòng = xin trong BlueID). Tên trường là `ownProcess`, không phải `enabled`: "bật" có thể hiểu ngược thành "cho xin".
- Chặn ở writer chứ không chỉ ẩn nút: ứng dụng cũ gọi thẳng API cũng bị từ chối. Yêu cầu đang chờ vẫn duyệt được, vì người gửi đã làm đúng cách lúc đó.
- Đường dẫn chỉ https và mở ở thẻ mới không kèm trang nguồn; lời nhắn là văn bản thuần, không HTML: quản trị viên không chèn được mã vào trang tài khoản của người khác.
- Lời nhắn chỉ hiện với người còn gì để xin; người đã đủ giấy phép không cần đọc.

## D136. Báo cáo mức dùng ứng dụng và phương thức đăng nhập (hợp đồng 1.58, 2026-12-24, docs/13 dòng 13h)

- D90 ghi rằng lần đổi mã "đã ghi ở authorize", nhưng dòng ở trang đăng nhập không mang ứng dụng nào (một phiên mở nhiều ứng dụng): quản trị viên không biết ai dùng ứng dụng nào trừ khi
  ứng dụng làm mới thẻ. Nay authorize thành công, device code và phản hồi SAML ghi một dòng `NON_INTERACTIVE`, gộp mỗi giờ như D90.
- Ghi ở authorize chứ không ở lần đổi mã: ở đó địa chỉ mạng là của người dùng, không phải của máy chủ ứng dụng. Phiên hỗ trợ (D41) không ghi: không phải người đó dùng.
- Vẫn là `NON_INTERACTIVE`, không phải loại mới: danh sách "Đăng nhập của tôi", mạng quen và tổng quan chỉ đọc `INTERACTIVE` nên không đổi.
- Báo số **người**, không báo số lần: dòng gộp mỗi giờ nên số lần không đúng. Ứng dụng của tổ chức không ai dùng cũng hiện, vì đó là thứ cần dọn.
- Mật khẩu không có trong báo cáo phương thức: hầu như ai cũng có, và lần dùng không được ghi riêng.

## D137. Lọc và luật nhóm động theo thuộc tính mở rộng (hợp đồng 1.59, 2026-12-24, docs/13 dòng 7l)

- D107 để lại phần này. Viết `extensions.<tên>`: không trùng được với trường có sẵn, và đúng đường dẫn trong JSON trả về.
- Kiểu lấy từ định nghĩa, không đoán theo cách viết: `level gt 9` phải so theo số (10 > 9), không theo chữ. SQL dùng `jsonb_extract_path_text` rồi đổi sang số;
  trong bộ nhớ `JsonText.Of` cho cùng kết quả — một biểu thức cho cả hai như mọi trường khác.
- Không mở cho thuộc tính bảo mật (D110): lọc được là đoán được giá trị.
- Xoá định nghĩa đang có trong luật của nhóm chưa xoá: từ chối (409, nêu tên nhóm). Nếu cho xoá, người rời nhóm mất giấy phép mà không ai báo, và luật không đọc được
  nữa. Nhóm đã xoá không giữ chân định nghĩa; khôi phục nhóm đó sau khi thuộc tính mất thì báo `filter_invalid`, nhóm vẫn ở thùng rác.
- Không lập chỉ mục cho jsonb: lọc luôn nằm trong một tổ chức. SCIM chưa có thuộc tính mở rộng.

## D138. Đợt rà soát quyền truy cập lặp lại (hợp đồng 1.60, 2026-12-24, docs/13 dòng 18e)

- Lịch nằm ngay trên đợt mới nhất (`next_start_at`), không có bảng chuỗi riêng: mỗi đợt là một đợt đầy đủ như D103, nối nhau bằng `previous_review_id` (chỉ mục duy nhất:
  nhiều node cùng chạy vẫn chỉ ra một đợt). Mỗi đợt chụp lại danh sách người lúc bắt đầu.
- Một đợt phải xong trước đợt sau (≤ 28 ngày cho mỗi tháng), nên không bao giờ có hai đợt cùng hỏi một chuyện; đợt sau chỉ mở khi quyết định của đợt trước đã thực hiện xong.
- Không bắt đầu được thì **bỏ qua kỳ đó, giữ chuỗi**, ghi lý do lên đợt và nhật ký: nhóm hôm nay trống có thể có người ở kỳ sau. Người rà soát đã nghỉ thì bỏ ra; không còn ai
  thì kỳ đó không mở, vì "không ai quyết định → gỡ" sẽ gỡ quyền mà không ai được hỏi.
- Tổ chức đang tạm ngưng: không mở đợt (không ai đăng nhập để trả lời được). Các kỳ đã lỡ không làm bù.
- Chuỗi vẫn chạy khi người tạo đã nghỉ hay mất vai trò: đó là chính sách của tổ chức (như Entra), ai có `policies.write` cũng dừng được.
- Huỷ một đợt chỉ huỷ đợt đó; dừng hẳn là việc riêng (`stop-repeating`), để huỷ nhầm một đợt không làm mất lịch.

## D139. Xin vào nhóm riêng tư (hợp đồng 1.61, 2026-12-24, docs/13 dòng 3d)

- D93 để lại phần này. **Chủ nhóm bật cho từng nhóm, mặc định tắt**: tên một nhóm riêng tư có thể đã là điều không nên lộ ("Kế hoạch sáp nhập"). Nhóm chưa bật trả 404 như
  nhóm không tồn tại; khi bật, thành viên tổ chức thấy tên và mô tả, không thấy địa chỉ thư hay thành viên.
- Đường riêng (`groups/requestable`), không trộn vào `groups/joinable`: client cũ coi mọi dòng ở đó là vào được ngay.
- Chỉ chủ nhóm quyết định; quản trị viên thêm người như trước. Nhóm không còn chủ đang hoạt động thì không hiện để xin (không ai trả lời).
- Một yêu cầu chờ cho mỗi người và nhóm (chỉ mục duy nhất), thư cho chủ nhóm một lần. Bị từ chối thì 7 ngày sau mới xin lại được, để không làm phiền; quá 30 ngày không ai trả
  lời thì yêu cầu không còn tính (tính lúc đọc, không cần tác vụ nền).
- Cho vào = `AddMemberAsync` trong cùng giao dịch: hết ghế giấy phép thì 409 và yêu cầu vẫn chờ. Nhóm thành đặc quyền sau khi xin: không cho vào được bằng đường này (D93).
- Xoá người, đổi thành hộp thư chung: yêu cầu của họ bị xoá; yêu cầu họ đã quyết định thì ẩn danh người quyết định.

## D140. Gói truy cập duyệt hai bước (hợp đồng 1.62, 2026-12-24, docs/13 dòng 18f)

- D104 để lại phần này. Bước hai tuỳ chọn, chỉ là danh sách người được chọn; tối đa hai bước (Entra cho ba, chưa ai cần).
- **Hai người khác nhau**: người đã duyệt bước một không duyệt được bước hai, dù có tên ở cả hai nơi. Khi không còn ai khác duyệt được, bước một bị từ chối nhận (409) để người
  duyệt biết ngay, thay vì yêu cầu chờ mãi.
- Cờ `second_approval_required` tách khỏi danh sách: xoá người cuối cùng trong danh sách thì yêu cầu dừng lại, không tự thành một bước.
- `secondApproverIds` không gửi = giữ như cũ: client viết theo hợp đồng cũ sửa gói không vô tình bỏ bước hai.
- Trạng thái vẫn `PENDING` giữa hai bước (client cũ hiểu đúng: chưa có quyền). Mỗi bước có 14 ngày. Người xin chỉ nhận thư khi có kết quả cuối.
- Quản trị viên bỏ bước hai khi có yêu cầu đang ở bước hai: yêu cầu quay về luật một bước, người duyệt bước một quyết định.

## D141. Duyệt trước khi kích hoạt vai trò quản trị (hợp đồng 1.63, 2026-12-24, docs/13 dòng 18d)

- D102 để lại phần này. Bật **cho từng dòng đủ điều kiện** (người + vai trò), mặc định tắt; không đặt theo vai trò cho cả tổ chức.
- **Người duyệt = ai khác đang có `roles.write` trên cả tổ chức.** Họ vốn gán được vai trò đó bằng tay nên việc duyệt không trao thêm quyền cho ai, và không có danh sách người
  duyệt để lỗi thời khi nhân sự đổi. Không ai duyệt yêu cầu của mình, kể cả khi đang giữ `roles.write`.
- Mọi kiểm tra của lần kích hoạt (giờ, lý do, MFA trong phiên) làm lúc **xin**; lý do luôn bắt buộc khi cần duyệt. Yêu cầu chỉ sống 24 giờ để yếu tố thứ hai vừa chứng minh còn
  ý nghĩa. Thời gian tính từ lúc duyệt; giới hạn giờ hiện hành được áp lại.
- Một yêu cầu chờ mỗi dòng đủ điều kiện (chỉ mục duy nhất). Hai người quyết định cùng lúc: UPDATE có điều kiện, người đầu thắng. Gỡ dòng đủ điều kiện, xoá người, đổi thành hộp
  thư chung: yêu cầu mất theo.
- `StartActivationAsync` là chỗ duy nhất biến đủ điều kiện thành đang giữ.

## D142. Rà các phần thêm từ 1.42: xuất dữ liệu cá nhân, soát xét quyền khi tạm ngưng (hợp đồng 1.64, 2026-12-24)

- **Xuất dữ liệu của tôi** phải theo kịp mọi bảng có dữ liệu của một người. `Contract164Tests` quét các thực thể có `UserId`: bảng mới phải nằm trong bản xuất hoặc trong danh sách
  loại trừ **có lý do**. Không xuất: thuộc tính bảo mật tuỳ chỉnh (D110), mức rủi ro và kết quả soát xét (đánh giá của tổ chức), bí mật và hàng đợi kỹ thuật.
- **Đợt soát xét quyền đứng yên khi tổ chức bị tạm ngưng**: không ai đăng nhập để trả lời được, mà mặc định có thể là gỡ quyền. Mở lại thì đợt còn mở có ít nhất 7 ngày;
  `planned_days` giữ độ dài gốc để đợt lặp sau không dài theo.

## D143. Quét tách biệt tổ chức trên mọi thao tác quản trị (2026-12-24)

- `TenantIsolationSweepTests` lấy danh sách thao tác từ `docs/openapi/admin-v1.json`: quản trị viên toàn cục của tổ chức A gọi mọi thao tác nhận mã bằng mã của tổ chức B (trên đường
  dẫn, trong nội dung, và "lưu đè" qua `id`). Sau đó: dữ liệu của B không đổi (băm từng bảng), không câu trả lời nào chứa tên miền của B, không dòng nào của A trỏ tới B.
- Cùng lớp phép thử quét `/me/v1`: một đồng nghiệp không có vai trò gọi mọi thao tác nhận mã bằng mã phiên, thiết bị, phương thức, yêu cầu, nhóm, ứng dụng của người khác.
- Thêm hai cửa bằng token: `/directory/v1` (ứng dụng có mọi phạm vi của tổ chức mình, theo mã và theo tên đăng nhập) và SCIM (địa chỉ của tổ chức khác, đối tượng của tổ chức khác,
  đưa người của họ vào nhóm mình, kể cả qua Bulk).
- API mới tự vào danh sách. Loại đối tượng mới không có trong `Kinds`/`Seeds` thì phép thử trượt; thao tác chỉ trả 400 cũng trượt, vì chưa chứng minh được gì.
- Lần chạy đầu tìm ra BUG-162: chính sách truy cập có điều kiện nhận người và nhóm không thuộc tổ chức. Nay trả `policy_condition_invalid`; mã đã có trong chính sách đang lưu vẫn được
  giữ (người đó có thể đã bị xoá vĩnh viễn).

## D144. Tình trạng gửi thư trên trang Vận hành (contract 1.65, 2026-12-24)

- Thư hỏng thì không thể báo bằng thư, nên báo ở trang Vận hành của người điều hành nền tảng và qua API quản trị. `/health/ready` **không** đổi: máy chủ thư hỏng không phải lý do rút nút
  ra khỏi Caddy, người ta vẫn đăng nhập được.
- Một người nhận sai địa chỉ không phải sự cố: chỉ báo hỏng khi 3 thư liền không gửi được sau thư gửi được gần nhất (chưa từng gửi được thì 1), hoặc thư chờ quá 10 phút mà chưa ai thử.
- Lỗi trả ra đã bỏ địa chỉ thư: người điều hành nền tảng không cần biết ai của tổ chức nào nhận thư.

## D145. Thuộc tính mở rộng qua SCIM (contract 1.66, 2026-12-24, docs/13 dòng 7l)

- Một khối riêng của BlueID, tên cố định, nội dung theo định nghĩa của từng tổ chức. Không nhét vào khối HR (D116): khối đó có nghĩa cố định, còn đây là lược đồ của tổ chức.
- Cùng quy tắc với khối HR: máy khách không biết khối này thì không làm mất giá trị quản trị viên đã nhập; có gửi khối thì nó là trọn bộ.
- Kiểm trước khi tạo tài khoản, nên bản ghi sai không để lại tài khoản dở dang.
- Thuộc tính bảo mật (D110) không hiện, không nhận và không lọc được: lọc cũng làm lộ giá trị.
- So lớn/nhỏ trên số bị từ chối vì giá trị lưu là chữ trong JSON, so theo chữ sẽ cho 12 < 7.

## D146. Đẩy SCIM gửi thêm trường do quản trị viên chọn (contract 1.67, 2026-12-24, docs/13 dòng 10e)

- Mặc định không gửi thêm gì: hồ sơ nhân sự chỉ rời BlueID khi quản trị viên chọn từng trường cho từng ứng dụng. Nhật ký ghi lại ánh xạ.
- Quản trị viên đặt được tên đích, vì mỗi ứng dụng có lược đồ riêng; một khối cố định của BlueID thì hầu hết ứng dụng không hiểu.
- Đích không bao giờ là danh tính, trạng thái, mật khẩu, nhóm hay vai trò của tài khoản: ánh xạ một trường hồ sơ không được trở thành cách cấp quyền ở ứng dụng.
- Thuộc tính bảo mật (D110) không chọn được.

## D147. Đẩy nhóm qua SCIM (contract 1.68, 2026-12-24, docs/13 dòng 10e)

- Tắt mặc định, chỉ nhóm được gán cho ứng dụng: ứng dụng không cần biết các nhóm khác của tổ chức.
- Nhóm lồng nhau được trải phẳng, để người vào được ứng dụng nhờ nhóm nào thì có mặt trong nhóm đó ở ứng dụng.
- Không nhận nhóm trùng tên có sẵn (khác với người, vốn khớp theo tên đăng nhập): nhóm ở ứng dụng thường mở quyền, ví dụ "Administrators"; nhận nó là vừa xoá thành viên cũ vừa trao quyền
  chỉ vì trùng tên. Chỉ nhận lại nhóm mang đúng `externalId` của BlueID (lượt trước tạo được mà chưa kịp ghi nhớ).
- Bỏ gán thì làm rỗng chứ không xoá nhóm: quyền gắn với nhóm là cấu hình của ứng dụng.

## D148. Thu hồi được nhớ lâu bằng phiên của sản phẩm (contract 1.69, 2026-12-24, BUG-177)

- `RevocationRetention` mặc định 31 ngày: sản phẩm Blue dùng cookie 14 ngày và kiểm cookie bằng chính kho thu hồi của gói; 75 phút chỉ đủ cho thẻ truy cập.
- Đặt trong mặc định của gói chứ không chỉ trong tài liệu: quên cấu hình thì phải nghiêng về phía an toàn. Cái giá là vài trăm byte cho mỗi lần thu hồi.
- Thu hồi vẫn chỉ từ chối lần đăng nhập có `iat` ≤ thời điểm sự kiện, nên giữ lâu không cản người đăng nhập lại.
- Kho trong bộ nhớ mất khi khởi động lại: chỉ đủ cho API chỉ nhận thẻ. Sản phẩm có cookie cần kho bền, kể cả khi chỉ chạy một tiến trình.

## D149. Hạn giữ của dữ liệu vận hành (2026-12-25, BUG-180)

- Việc dọn mỗi giờ (D27) xoá thêm những dòng không ai còn dùng được:
  - nhật ký thay đổi, sự kiện và lượt gửi: 60 ngày. Mã delta sống 30 ngày, cộng 30 ngày cho một vòng đọc đang dở; sự kiện chỉ gửi trong 72 giờ và cho kéo thêm 7 ngày;
  - thư đã gửi hoặc đã bỏ: 30 ngày; liên kết, mã gửi qua thư và yêu cầu tự đăng ký: 30 ngày sau khi hết hạn; yêu cầu kiểm mật khẩu qua tác tử: 1 ngày sau khi hết hạn.
- Giữ lại: thư đang chờ, thư gửi được gần nhất (trang tình trạng thư cần), và các sự kiện của chính tổ chức (huỷ lịch xoá cần biết vì sao tổ chức bị tạm ngừng).
- Nhật ký kiểm toán không đổi: đó là nơi tra cứu lâu dài, có chuỗi băm. Nhật ký đăng nhập theo hạn của từng tổ chức như trước.
- Hạn cố định trong mã, không thêm cấu hình: chúng suy từ hạn của mã delta và hạn gửi sự kiện, đặt ngắn hơn là hỏng đồng bộ.

## D150. Số thứ tự sau khi phục hồi (2026-12-25, BUG-181)

- Hợp đồng buộc sản phẩm bỏ qua `bid_seq` không lớn hơn số đã xử lý và cho phép có khoảng trống, nên cách đúng là nhảy vượt lên, không cần sản phẩm làm gì.
- Khoảng số bị mất được ghi thành một dòng `restore` trong nhật ký thay đổi của từng tổ chức (sống 60 ngày, lâu hơn mã delta 30 ngày); không cần cột mới, nên phục hồi được cả bản sao lưu của phiên bản cũ.
- Mã delta trong khoảng đó nhận `410 delta_token_expired`, mã lỗi sản phẩm đã biết xử lý.
- Mã delta cấp trước lúc sao lưu vẫn dùng được: tới đó hai CSDL giống nhau.

## D151. Cảnh báo khi sản phẩm không nhận sự kiện (contract 1.70, 2026-12-25, BUG-182)

- Cảnh báo hiện trong cổng, trên mọi trang của người điều hành nền tảng, chứ không chỉ bằng thư: thư cũng có thể đang hỏng, và cả hai đã cùng hỏng trên bản thật.
- `FAILING` tính từ lần giao được gần nhất: một sự kiện bị từ chối rồi các sự kiện sau vẫn giao được thì cảnh báo tự tắt.
- Không thêm nút gửi lại: sự kiện cũ không bù được phần đã quá hạn giữ. Sản phẩm đồng bộ lại trạng thái hiện tại (hợp đồng 13.43).
- `EventBearerToken` rỗng coi như không đặt là an toàn: chữ ký của SET mới là thứ xác thực, bearer chỉ là lớp thêm.

## D152. Quét lỗ hổng của image (2026-12-25, BUG-183)

- `scripts/ops/scan-images.sh` quét mọi image bên thứ ba trong `deploy/docker-compose.yml` và image BlueID; workflow `scan-images` chạy hằng tuần và khi các image đổi.
- Chỉ **trượt** khi có lỗ hổng nghiêm trọng (CRITICAL) đã có bản vá; mức cao được in ra để người đọc xét. Tách khỏi workflow `ci`: một công bố mới không được chặn việc đang làm.
- Bỏ qua `gosu` trong image PostgreSQL: nó chỉ đổi người dùng lúc khởi động, không mở kết nối nào.
- Nâng Caddy: đọc mục "Breaking changes" của từng bản. 2.11 tự thay `Host` khi nói TLS với phía sau; BlueID không bị ảnh hưởng vì đọc `X-Forwarded-Host`.

## D153. Cảnh báo khi không có bản sao lưu (contract 1.71, 2026-12-25, BUG-185)

- `scripts/ops/backup.sh` ghi thời điểm bắt đầu vào **chú thích của CSDL** (`COMMENT ON DATABASE`), sau khi bản sao đã đọc lại được. Không cần bảng hay migration, nên script mới dùng được
  với BlueID bản cũ; `pg_dump` không chép chú thích này, nên bản phục hồi đúng là "chưa sao lưu lần nào".
- Trễ sau 26 giờ: đủ cho lịch mỗi ngày. Nơi sao lưu bằng công cụ khác đặt `BID_BACKUP_LATE_HOURS=0`; môi trường dev cũng vậy.
- Đây chỉ là dấu "script đã chạy xong", không chứng minh phục hồi được hay đã chép ra máy khác: vẫn phải thử phục hồi định kỳ (docs/03).

## D154. Nhắc trước khi bí mật, chứng chỉ hết hạn (contract 1.72, 2026-12-25, BUG-186)

- **Vấn đề**: thứ có hạn dùng (bí mật và chứng chỉ ứng dụng, chứng chỉ ký SAML, chứng chỉ IdP, CA) hết hạn là ngừng đăng nhập, mà chỉ có một
  báo cáo phải tự mở mới thấy.
- **Quyết định**: thư khi còn 30, 7, 1 ngày, đọc đúng danh sách của báo cáo (`ExpiringCredentials.ListAsync`), nên loại mới chỉ thêm một chỗ. Mỗi
  người một thư gộp mỗi lượt. Dòng đánh dấu (`auth.expiry_notices`, khoá duy nhất) và thư nằm trong một giao dịch: không gửi hai lần, không mất.
- **Khoá theo ngày hết hạn**: gia hạn thì ngày đổi, việc nhắc bắt đầu lại; không phải dọn đánh dấu khi sửa ứng dụng.
- **Không nhắc**: tenant đang tạm ngưng, ứng dụng đã tắt, chứng chỉ ứng dụng đã có bản mới. Thứ **đã** hết hạn không gửi thư nữa, vẫn đỏ trong báo cáo.
- **Phương án bỏ**: đánh dấu trên từng bảng (sáu bảng, dễ quên khi thêm loại); sự kiện cho sản phẩm (không sản phẩm nào cần).

## D155. Báo khi kết nối của tổ chức hỏng (contract 1.73, 2026-12-25, BUG-187)

- **Vấn đề**: tác tử chết là người nghỉ việc không bị tắt tài khoản; đẩy SCIM lỗi là họ còn quyền ở ứng dụng. Cả hai chỉ thấy khi tự mở đúng trang.
- **Quyết định**: mỗi 5 phút so tình trạng thật với bảng ghi nhớ `auth.connection_problems`: mới hỏng thì ghi, chạy lại thì xoá, đủ lâu thì báo trên
  portal và gửi **một** thư. Lần hỏng sau là dòng mới nên được báo lại.
- **Đủ lâu**: lỗi 3 giờ (lượt sau có thể tự khỏi). Im lặng tính theo nhịp thật của tác tử, nên tác tử tự báo nhịp; không báo thì 26 giờ để tác tử chạy
  mỗi ngày một lần không bị báo nhầm. Khi thấy im lặng còn chờ thêm 10 phút, phòng khi chính BlueID vừa ngừng.
- **Không xét**: bên gọi SCIM bằng token (không biết nhịp), tác tử chưa gọi lần nào, tenant tạm ngưng, kết nối đã tắt.
- **Phương án bỏ**: gửi thư báo đã khỏi (thêm thư, portal đã hết cảnh báo).

## D156. Báo khi việc chạy nền dừng (contract 1.74, 2026-12-25, BUG-189)

- **Vấn đề**: mọi thư nhắc và cảnh báo đều do worker làm; worker chết thì chính các cảnh báo đó im theo.
- **Quyết định**: worker ghi nhịp mỗi phút và mỗi vòng ghi lượt tốt, lượt lỗi gần nhất vào `auth.background_jobs`. Trang do `api` trả lời nên vẫn báo
  được khi worker chết. Báo trên portal, **không** gửi thư: chính worker là bên gửi thư.
- **Ngưỡng**: 5 phút không nhịp là dừng; 3 giờ không lượt nào tốt là lỗi (vòng dài nhất chạy mỗi giờ). Worker vừa khởi động lại thì tính lại từ đầu.
- **Ghi trong bộ nhớ, lưu mỗi phút**: có vòng chạy hai lần mỗi giây, ghi thẳng CSDL thì tốn.
- **Phương án bỏ**: cho `/health` của worker báo hỏng khi một việc lỗi — container bị khởi động lại liên tục vì một lỗi mà khởi động lại không chữa được.

## D157. Canh chứng chỉ HTTPS của chính BlueID (contract 1.75, 2026-12-25, BUG-190)

- **Quyết định**: mở một kết nối TLS tới `BID_ISSUER` và đọc hạn của chứng chỉ được trình ra, kết quả giữ 10 phút. Nhìn từ ngoài như người dùng nên đúng với
  mọi proxy, kể cả Caddy dùng chung; không đọc file hay API của proxy. Không gửi gì qua kết nối đó và không tin gì từ nó.
- **Ngưỡng**: còn dưới một phần năm thời hạn, nhiều nhất 30 ngày. Caddy gia hạn khi còn một phần ba, nên tới một phần năm là gia hạn đang hỏng; tính theo
  tỉ lệ thì chứng chỉ 6 ngày, 90 ngày hay một năm đều đúng.
- **Không kết nối được**: không báo gì. Có mạng không cho máy bên trong gọi ra địa chỉ công khai của chính nó; báo động giả thường xuyên thì không ai đọc.

## D158. Canh dung lượng ổ đĩa (contract 1.76, 2026-12-25, BUG-195)

- **Quyết định**: đọc dung lượng trống của ổ gốc trong container. Đó là ổ chứa dữ liệu của Docker, cũng là ổ của CSDL trong `docker-compose.yml`, và tính cả
  chỗ mà ứng dụng khác trên máy đã dùng. Không cần quyền hay cấu hình gì thêm.
- **Ngưỡng**: dưới một phần mười ổ; chặn trên 20 GB để ổ lớn không báo quá sớm, chặn dưới 2 GB cho ổ nhỏ.
- **Thư mỗi ngày một lần**, đếm bằng chính hàng đợi thư (khoá advisory, nhiều worker vẫn một thư). `/health/ready` không đổi: ngừng nhận khách vì ổ sắp đầy
  chỉ làm sự cố đến sớm hơn.
- **Giới hạn**: PostgreSQL ở máy khác, hoặc volume đặt trên ổ khác, thì không thấy; docs/05 13.49 nói rõ.

## D159. Kiểm chuỗi băm của nhật ký kiểm toán mỗi ngày (contract 1.77, 2026-12-25, BUG-196)

- **Quyết định**: worker đi hết chuỗi mỗi 24 giờ (một worker nhận việc; worker chết giữa chừng thì một giờ sau có worker khác làm lại) và báo mọi dòng không
  khớp, không dừng ở dòng đầu.
- **Điểm cuối chuỗi** của lần trước được nhớ (`audit.chain_checks`): xoá các dòng cuối để lại một chuỗi vẫn khớp, chỉ điểm này làm lộ. Nó cũng được ghi ra
  nhật ký máy chủ: người có toàn quyền trên CSDL viết lại được cả chuỗi lẫn bảng này, nhưng không viết lại được nhật ký đã chuyển đi nơi khác.
- **Báo tới khi có người xác nhận**, kể cả khi dòng đã được trả về như cũ: việc nó từng bị sửa mới là điều cần xem. Xác nhận là hành động có ghi nhật ký, cần
  `platform.keys.write` (quyền an ninh sẵn có của người vận hành). Không có nút "sửa chuỗi": viết lại chuỗi là xoá bằng chứng.
- **Giới hạn**: dòng đã xác nhận mà bị sửa lần nữa thì không báo lại.

## D160. Lệnh thêm người vận hành nền tảng (2026-12-25)

- Vấn đề: `PLATFORM_ADMIN` chỉ có từ lúc cài đặt (D77), nên bản cài chỉ có một người vận hành; người đó mất mật khẩu mà máy chủ chưa gửi được thư thì
  không ai điều hành được nền tảng.
- **Quyết định**: `blueid add-operator` chạy trong container `web`. D77 giữ nguyên: không API, không nút trên cổng. Ai chạy được lệnh trong container đã có CSDL và
  khoá chủ, nên lệnh không cho thêm quyền nào họ chưa có.
- Lệnh không chạy migration, không mở cổng, không chạy việc nền; ghi qua `IDirectoryWriter` như mọi đường ghi khác (nhật ký, sự kiện). Mật khẩu tạm do CSPRNG sinh, chỉ in ra
  màn hình của người chạy, buộc đổi ở lần đăng nhập đầu; không nhận mật khẩu qua tham số vì tham số lộ trong danh sách tiến trình và lịch sử lệnh.
- Không có lệnh đặt lại mật khẩu người vận hành: có người thứ hai thì người đó đặt lại trên cổng, có tên trong nhật ký.

## D161. Tên ngắn của tổ chức làm địa chỉ riêng (contract 1.80, 2026-12-25)

- Chủ dự án muốn mỗi tổ chức có địa chỉ BlueSite riêng như SharePoint (`acme.bluesite.…`). BlueID đã có tên ngắn duy nhất cho mỗi tổ chức; hai nơi cùng giữ thì sớm muộn lệch nhau.
- **Quyết định**: BlueID giữ tên ngắn, sản phẩm chỉ đọc. Không thêm tên thứ hai.
- **Một ràng buộc duy nhất** trên `tenant.tenant_slugs` gồm cả tên hiện tại và tên cũ, kể cả của tổ chức đã xoá hẳn: tên từng dùng mà cấp lại thì liên kết cũ dẫn người ta tới tổ chức lạ. Hàng của bảng này ở lại sau khi xoá hẳn tenant (chỉ có tên ngắn, không có dữ liệu cá nhân).
- **Chỉ người điều hành nền tảng đổi được**; quản trị viên tổ chức thấy tên. Đổi tên làm đổi mọi địa chỉ đã gửi và chiếm vĩnh viễn một tên, nên không để đổi tuỳ ý.
- **Không đổi tên miền theo**: tên đăng nhập và thư gắn với tên miền; đổi theo thì người đang dùng không đăng nhập được.
- Luật mới (3–50 ký tự, không `--`) chỉ áp khi đổi tên. Áp cho lúc tạo sẽ từ chối yêu cầu mà hợp đồng cũ nhận.
- **Không cho vào thẻ**: thẻ sống lâu hơn một lần đổi tên, và mọi thẻ dài thêm vì một sản phẩm.
- **Không có redirect ký tự đại diện**: giữ luật khớp chính xác; sản phẩm dùng một địa chỉ nhận chung.
- Ô "BlueSite" trên cổng do sản phẩm khai (`launchTiles`), không viết cứng trong BlueID; không khai thì cổng như cũ.

## D162. Bản sao lưu mã hoá ở máy khác (2026-12-25)

- `backup-offsite.sh` mã hoá bằng khoá công khai (CMS, AES-256-GCM, RSA-4096 OAEP, lệnh `openssl` có sẵn): máy chủ không giữ thứ gì mở được bản sao.
- **Chỉ thêm, không xoá**: khoá SSH của máy chủ bị giới hạn ở lệnh `receive`. Kẻ chiếm máy chủ không xoá được bản sao cũ. Dọn bản cũ là việc của máy cất.
- Bản sao chỉ mang tên thật khi mã kiểm tra khớp; đứt giữa chừng không để lại bản cụt.
- **Không gửi lại bản cũ**: bản mới nhất quá 26 giờ thì lệnh báo lỗi, để việc sao lưu đã ngừng không bị che.
- Không viết thành dịch vụ trong BlueID: BlueID không được giữ quyền tới bản sao lưu của chính nó.

## D163. Cảnh báo khi bản sao ở máy khác ngừng tới (contract 1.81, 2026-12-25)

- `backup-offsite.sh` ghi thời điểm chụp của bản đã tới nơi vào **thiết lập của CSDL** (`ALTER DATABASE … SET blueid.offsite_backup`). Không dùng chung chú thích của D153: BlueID
  bản cũ không đọc được chú thích có thêm phần khác và sẽ báo nhầm là chưa sao lưu. Bản sao lưu cũng không mang thiết lập này theo.
- Ghi lúc **chụp**, không phải lúc gửi: đó là mốc mà phục hồi từ nơi kia đưa về được.
- Đã có rồi ngừng thì báo ở mọi trang; chưa từng có thì chỉ nhắc ở trang Vận hành, vì có nơi chép bản sao bằng công cụ khác.

## D164. Thư chờ được máy chủ thư hỏng (2026-12-26, BUG-213)

- **Máy chủ từ chối chính thư đó** (550–554, hoặc thư không viết ra được): bỏ sau 8 lần, khoảng 42 phút, như trước.
- **Máy chủ hỏng, bận, không trả lời hoặc từ chối đăng nhập của BlueID**: lỗi không nằm ở thư, nên thư chờ tới **2 ngày**, mỗi lần cách nhau tối đa 15 phút. Lâu hơn thì tin
  "có lượt đăng nhập mới" hay lời nhờ duyệt gây hiểu nhầm hơn là có ích.
- **Mã và liên kết ngắn hạn** (mã đăng nhập, mã khách, đặt lại mật khẩu, tự đăng ký) chỉ chờ tới khi hết hạn dùng; nội dung bị xoá ngay lúc đó.
- Hai thư liền không nhận được trả lời thì dừng lượt gửi: đợi 30 giây cho từng thư trong 20 thư chỉ giữ khoá các dòng lâu hơn.

## D165. Thư bị nơi nhận trả lại (contract 1.82, 2026-12-26, BUG-214)

- **Máy chủ thư báo cho BlueID**, BlueID không đọc hộp thư báo lỗi: cách kia cần giữ thêm một mật khẩu IMAP và phân tích thư của người lạ.
- Nhận ra thư bằng **Message-ID ngẫu nhiên**, tạo lúc xếp hàng và lưu cùng thư. Nó phải có trước khi gửi: thư có thể bị trả về trước khi lượt gửi kịp ghi lại. Người không cầm thư
  không đoán được mã, nên không đánh dấu bừa được thư của người khác.
- Không tự gửi lại: nơi nhận đã trả lời dứt khoát. Quản trị viên thấy địa chỉ hỏng ở trang của người đó và sửa địa chỉ.
- **Một địa chỉ sai không phải là hỏng máy chủ thư**: trang Vận hành chỉ báo động khi ba địa chỉ khác nhau liền nhau đều bị trả.
- Máy chủ thư khác BlueMail không báo được thì mọi thứ như trước.

## D166. Kênh phát hành của tổ chức (contract 1.83, 2026-12-27, BlueAdmin B-60)

- Người thử chọn theo **nhóm**, không theo danh sách người: nhóm đã có sẵn việc thêm bớt, đồng bộ, kiểm toán.
- Sản phẩm đọc ở danh bạ, **không có claim mới**: thẻ sống lâu làm lựa chọn có hiệu lực chậm, và mọi thẻ dài thêm vì một thứ ít khi dùng.
- API sản phẩm chỉ trả `STANDARD`/`TARGETED` của một người, không trả danh sách nhóm: sản phẩm khỏi tự tính nhóm bắc cầu, và người đọc không suy ra được nhóm riêng tư của người khác.
- Không phải quyền: tính năng cần quyền vẫn phải kiểm quyền. Không đọc được thì coi như kênh chuẩn.

## D167. Nhóm cộng tác (contract 1.84, 2026-12-27, BlueAdmin B-59)

- Thêm **một loại nhóm**, không thêm đối tượng mới: thành viên, chủ, địa chỉ, hạn dùng, xin vào, khôi phục đều đã có sẵn cho nhóm. BlueID không tạo hộp thư, phòng chat hay thư mục;
  mỗi sản phẩm tự mở phần của mình khi thấy loại này.
- **Mặc định không nhận khách**, khác Microsoft: khách vào nhóm là thấy ngay thư, chat và tệp của nhóm ở mọi sản phẩm, nên phải có người chủ động bật.
- Tắt `allowGuests` không tự đuổi khách đang có: gỡ người là việc nhìn thấy được, làm riêng. Nhóm động thì theo luật, nên gỡ ngay.
- **Không lồng nhóm vào trong**: sản phẩm có đúng danh sách người, và khách không lọt vào qua một nhóm con.
- Không tính là nhóm bảo mật trong claim `groups`, như Entra: nhóm do chủ tự quản lý không nên thành quyền ở ứng dụng chỉ hỏi nhóm bảo mật.

## D168. Sự kiện khi vai trò quản trị đổi (contract 1.85, 2026-12-27, BlueAdmin B-56)

- Gửi **toàn bộ danh sách còn lại**, không gửi phần thêm và bớt: sản phẩm chỉ việc thay, lỡ một sự kiện thì sự kiện sau vẫn sửa đúng.
- Danh sách và claim `bid_admin_roles` đọc cùng một chỗ (`AdminRoles.InTokens`), nên không lệch nhau. Mọi đường đổi vai trò lấy khoá của tổ chức **trước** khi ghi: hai người
  cùng gỡ hai vai trò của một người thì sự kiện cuối vẫn đúng.
- **Không thu hồi phiên** khi gỡ vai trò: BlueID kiểm vai trò ở từng lời gọi, còn sản phẩm nay biết ngay. Bắt đăng nhập lại chỉ phiền người đó.
- Vai trò kích hoạt có hạn: thẻ thôi ghi đúng lúc hết hạn, sự kiện tới khi việc nền dọn (trong vòng một phút hoặc hơn chút).

## D169. Vai trò quản trị cho nhóm (contract 1.86, 2026-12-27, BlueAdmin B-57, chủ dự án đồng ý)

- Thay phần "chỉ gán cho người" của D56, với rào chắn của Entra: nhóm phải được **tạo riêng** cho việc này và không đổi được, thành viên chọn tay, chỉ quản trị viên toàn cục sửa. Lo ngại của D56
  (nhóm động, nhóm đồng bộ thành đường leo thang) không còn: hai loại đó không đánh dấu được.
- **Mỗi thành viên có một dòng gán riêng** ghi nhóm nguồn, do `SyncGroupRolesAsync` giữ khớp dưới khoá của tổ chức. Hơn 40 chỗ hỏi "người này có vai trò gì" (thẻ, quyền, đặt lại mật khẩu, thời
  hạn phiên, truy cập có điều kiện, thư cảnh báo…) vì thế đúng mà không phải sửa; đổi từng câu truy vấn thì chỉ cần sót một chỗ là hở quyền.
- Người quản trị toàn cục cuối cùng và tài khoản khẩn cấp chỉ tính gán thẳng: sửa nhóm không cần kiểm gì thêm mà vẫn không ai tự khoá mình ra ngoài.
- Rà soát quyền quản trị chỉ hỏi dòng gán thẳng; vai trò qua nhóm thì rà soát thành viên của nhóm.

## D170. Quan hệ đối tác với quyền uỷ thác (contract 1.87, 2026-12-27, BlueAdmin B-58)

Chủ dự án đặt bốn điều (2026-12-27): khách phải chấp nhận, tự hết hạn, khách gỡ được bất cứ lúc nào, ghi nhật ký ở cả hai bên.

- **Lời mời bằng mã**, không gửi thẳng theo tên miền: đối tác (`roles.write`) chọn vai trò, số ngày (1–730), nhận một mã 256 bit (chỉ lưu SHA-256, 30 ngày) và tự chuyển cho
  khách. BlueID không cho đối tác biết tổ chức nào tồn tại, và không ai bị gửi lời mời rác.
- **Khách chấp nhận**: `roles.write` của tổ chức khách, phiên có MFA. Màn hình nêu tên đối tác, tên miền đã xác minh của họ, từng vai trò và ngày hết hạn. Chấp nhận được **ít** vai trò hơn lời mời,
  không bao giờ nhiều hơn. Muốn thêm vai trò hoặc thêm hạn: lời mời mới.
- **Không uỷ thác được** `GLOBAL_ADMIN`, `PLATFORM_ADMIN`, vai trò tự tạo và mọi vai trò có `roles.write`: có chúng thì đối tác tự gán quyền cho mình và ở lại sau khi quan hệ hết. Đây là chỗ chặt hơn
  Microsoft.
- **Người của đối tác** do quản trị viên đối tác chỉ định vào từng quan hệ, mỗi người một phần các vai trò đã nhận; chỉ thành viên đang hoạt động của đối tác. Khách thấy danh sách người này.
- **Loại tài khoản mới `PARTNER`** trong tổ chức khách, tạo khi người đó vào lần đầu (`home_user_id`, `home_tenant_id` như khách). Không dùng `GUEST`: khách không bao giờ quản trị được, và luật đó phải giữ.
  Gần như mọi chỗ của BlueID đòi đúng `MEMBER`, nên loại mới mặc định không được gì: không giấy phép, không nhóm, không mật khẩu, không hiện trong danh bạ, `/directory/v1`, SCIM; sự kiện chỉ có
  `user.admin_roles_changed` và `user.sessions_revoked`. `sub` là mã riêng trong tổ chức khách (như khách mời), không phải `sub` ở nhà.
- **Vai trò** là dòng của `admin_role_assignments` có `expires_at` = hết quan hệ và mã quan hệ: mọi phép kiểm quyền, thẻ và `user.admin_roles_changed` đúng sẵn. Không tính vào quản trị viên toàn cục
  cuối cùng hay tài khoản khẩn cấp.
- **Phiên** mở từ phiên nhà (`parent_session_id`), phiên nhà phải có MFA. Kiểm ở **mỗi** yêu cầu: quan hệ còn hiệu lực, hai tổ chức còn hoạt động, người còn hoạt động ở nhà và còn được chỉ định, phiên nhà
  còn. Vì thế gỡ quan hệ là hết ngay, không đợi thẻ. Truy cập có điều kiện của tổ chức khách áp dụng như với người ngoài. Phiên hỗ trợ không mở được phiên đối tác.
- **Thẻ** có `acct = "partner"` và `bid_partner { id, tid, name, sub }` (mã quan hệ, tổ chức đối tác, `sub` ở nhà); chỉ cấp cho ứng dụng BlueAdmin và cổng BlueID. Sản phẩm khác chưa nhận loại này nên bị từ chối ở authorize.
- **Nhật ký**: mỗi việc của quan hệ (mời, chấp nhận, từ chối, đổi người, gỡ vai trò, kết thúc, hết hạn, vào) ghi ở **cả hai** tổ chức; việc làm trong tổ chức khách ghi ở đó với tên
  `partner: <tên người> (<tên đối tác>)`.
- **Kết thúc**: khách gỡ từng vai trò hoặc cả quan hệ, đối tác tự rút, hết hạn, hoặc một bên bị tạm ngừng/xoá. Kết thúc xoá vai trò và phiên trong cùng giao dịch; tài khoản `PARTNER` bị xoá hẳn
  sau 30 ngày. Thư báo cho quản trị viên khách khi còn 30, 7 và 1 ngày. Không tự gia hạn.
- Bổ sung sau khi BlueAdmin xem khuôn (2026-12-27): quan hệ có **tên** do đối tác đặt; tạo lời mời trả `code` (trang chấp nhận ở BlueAdmin, BlueID không biết địa chỉ của nó) đúng một lần; mã lỗi
  riêng cho mã đã dùng, hết hạn, đã rút, của chính tổ chức mình (chỉ người có đúng mã 256 bit mới thấy, nên không lộ gì); kết thúc thì phiên đối tác bị thu hồi bằng `user.sessions_revoked` có
  `sessionIds`, phiên ở tổ chức nhà không bị đụng tới. Một trình duyệt mỗi lúc ở một tổ chức.
- Khi làm xong (2026-12-27): khách từ chối thì đối tác chỉ biết "có người từ chối", không biết tổ chức nào. Tổ chức nền tảng không nhận đối tác. Quản trị viên khách không mở, sửa, xoá được tài khoản
  `PARTNER` ở mục người dùng (404, `AdminReach`): chỉ qua quan hệ. Phép thử: `Contract187Tests`.
- Giới hạn cần biết: đối tác có quyền tạo người hoặc đăng ký ứng dụng (`USER_ADMIN`, `APP_ADMIN`) thì **thứ họ đã tạo** vẫn còn sau khi quan hệ kết thúc, như mọi quản trị viên khác. Nhật ký ghi rõ
  đối tác nào tạo; khách nên xem lại khi kết thúc.

## D171. Thiết lập khách chung cho nhóm cộng tác (contract 1.89, 2026-12-27, BlueAdmin B-61)

- Một cột `policy.group_policies.guests_blocked` (mặc định tắt), không thêm bảng. `allowGuests` của từng nhóm giữ nguyên: bật lại thì mọi thứ như cũ.
- Khách đang có **không bị gỡ**, kể cả ở nhóm động: gỡ thì bật lại sẽ mất dấu ai từng ở trong nhóm. Quyền xem nội dung do sản phẩm chặn theo `guestAccess`.
- `guestAccess` chỉ theo thiết lập chung, không gộp `allowGuests`: từ 1.84 tắt `allowGuests` chỉ chặn khách mới, gộp vào thì khách cũ mất quyền mà không ai quyết.
- Một sự kiện mức tổ chức thay cho `group.updated` ở từng nhóm: tổ chức có hàng nghìn nhóm thì một lần bấm không được sinh hàng nghìn sự kiện.
- Ghi mà thiếu giá trị thì từ chối, không đoán: đoán sai là mở nội dung cho khách.

## D172. Danh sách nhóm không chủ, người chưa có giấy phép; báo trường lạ (contract 1.90, 2026-12-31, BlueAdmin B-54, B-62)

- Hai điều kiện là tham số riêng, không phải thuộc tính của ngôn ngữ lọc: ngôn ngữ đó còn dùng cho luật nhóm động và chạy cả trong bộ nhớ, nơi không có chủ
  nhóm hay giấy phép của người.
- "Chưa có giấy phép" theo đúng trường `licenses` của người đó: gói hết hạn không cho gì nên không tính. Tài nguyên không dùng giấy phép thì từ chối, không
  trả cả tổ chức: trả về mọi người dễ bị hiểu là chưa ai được gán.
- Trường lạ trong thân: **không** từ chối mặc định. Sản phẩm viết theo hợp đồng mới có thể gửi trường mà BlueID cũ chưa biết, và các bên đang chạy có thể gửi
  thừa; từ chối là phá vỡ trong cùng phiên bản lớn. Ai cần thì tự chọn bằng tiêu đề chuẩn `Prefer: handling=strict`.
