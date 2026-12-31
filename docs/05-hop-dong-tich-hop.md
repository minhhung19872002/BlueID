# 05 — Hợp đồng tích hợp BlueID (Integration contract)

**Phiên bản hợp đồng: 1.90** · Ngày: 2026-12-31 · Trạng thái: **đã duyệt** (biên bản: `docs/00` D8)

Đây là **tài liệu duy nhất** một sản phẩm (BlueMail, BlueChat, BlueDrive, BlueOffice, ứng dụng bên thứ ba) cần đọc để
tích hợp với BlueID. Sản phẩm không đọc mã hay CSDL của BlueID; mọi thứ ở đây là chuẩn mở (OIDC, OAuth 2.0, SCIM, SET)
hoặc API có tài liệu.

Từ khoá **PHẢI / KHÔNG ĐƯỢC / NÊN / CÓ THỂ** hiểu theo RFC 2119.

---

## 1. Chính sách phiên bản và thay đổi

| Thứ | Cách đánh phiên bản | Thay đổi được phép trong cùng phiên bản lớn |
|---|---|---|
| Hợp đồng này | `MAJOR.MINOR` ở đầu tài liệu | MINOR: chỉ **thêm** (claim mới, trường JSON mới, loại sự kiện mới, endpoint mới, mã lỗi mới) |
| API danh bạ / quản trị / tài khoản / nội bộ | trong đường dẫn: `/directory/v1`, `/internal/v1`… | Thêm trường, thêm tham số tuỳ chọn, thêm giá trị enum (xem dưới) |
| Sự kiện | hậu tố trong định danh loại: `…/user.disabled/v1` | Thêm trường vào payload |
| Claims trong thẻ | theo phiên bản hợp đồng | Thêm claim |

Quy tắc cho **bên dùng** (sản phẩm) — bắt buộc để BlueID thêm được mà không làm vỡ ai:

1. **PHẢI bỏ qua** claim, trường JSON, tiêu đề HTTP, loại sự kiện mà mình không biết.
2. **PHẢI chịu được** giá trị enum mới (ví dụ `status` mới): coi như giá trị "khác", không ném lỗi.
3. **KHÔNG ĐƯỢC** dựa vào thứ tự trường JSON, thứ tự claim, độ dài cố định của mã (`id`, `jti`, con trỏ phân trang).
4. Mã (`sub`, `tid`, `sid`, `home_tid`, `id` của người/nhóm/đơn vị/tên miền, `sub_id.id` trong sự kiện…) là **chuỗi mờ**: hiện là UUID dạng chữ thường có gạch nối (`6f1c2a7e-0b3d-4c1e-9a2f-…`), nhưng sản phẩm **so nguyên chuỗi** (phân biệt hoa thường, không chuẩn hoá) và **không suy ra gì từ định dạng** — không tách thành GUID để đổi dạng, không đọc phiên bản/thời điểm trong UUID, không kiểm độ dài hay mẫu khi nhận. Cùng một đối tượng mang **cùng một chuỗi** ở mọi nơi sản phẩm gặp: thẻ, userinfo, `/directory/v1`, sự kiện, `/internal/v1`. Lưu ở sản phẩm: cột chuỗi (hoặc `uuid` nếu chỉ dùng nội bộ, miễn là ghi ra/so lại bằng chính chuỗi BlueID gửi). Đổi định dạng mã không phải thay đổi phá vỡ, nhưng BlueID **báo trước**: một dòng ở mục 14 và thông báo tới các sản phẩm trước khi phát hành bản đổi (sản phẩm nào lỡ lưu mã theo kiểu UUID có thời gian đổi sang chuỗi). (Ghi rõ ở 1.21, R14 của BlueDrive; phép thử `Contract121IdentifierTests`.)

Thay đổi phá vỡ (bỏ/đổi nghĩa/đổi kiểu): chỉ ở **phiên bản lớn mới** chạy song song với bản cũ ít nhất **12 tháng**;
bản cũ trả tiêu đề `Deprecation` (RFC 9745) và `Sunset` (RFC 8594) ngay từ khi bản mới ra; lịch ghi ở mục 14.

Mọi thay đổi hợp đồng đi kèm phép thử hợp đồng (trong `tests/BlueID.IntegrationTests`, gọi qua HTTP như một sản phẩm, và qua gói `BlueID.AspNetCore` trong ứng dụng mẫu) và một dòng ở mục 14.

---

## 2. Issuer, discovery, endpoint

- **Một issuer cho mỗi bản triển khai**, ví dụ `https://id.example.com/` (dev: `https://id.blue.test:54443/`); giá trị
  chính xác (kèm `/` cuối) là `issuer` trong discovery và là `iss` của mọi thẻ. Tenant
  **không** nằm trong issuer mà trong claim `tid`.
- Discovery: `{issuer}/.well-known/openid-configuration` (OIDC Discovery 1.0) và
  `{issuer}/.well-known/oauth-authorization-server` (RFC 8414) — cùng nội dung.
- Sản phẩm **NÊN** đọc endpoint từ discovery; đường dẫn dưới đây là cố định trong v1 để cấu hình tĩnh khi cần:

| Mục đích | Đường dẫn |
|---|---|
| Authorization | `/connect/authorize` |
| Pushed Authorization Request (RFC 9126) | `/connect/par` |
| Token | `/connect/token` |
| UserInfo | `/connect/userinfo` |
| JWKS | `/.well-known/jwks.json` |
| Introspection (RFC 7662) | `/connect/introspect` |
| Revocation (RFC 7009) | `/connect/revoke` |
| End session (RP-Initiated Logout 1.0) | `/connect/logout` |
| Device authorization (RFC 8628) | `/connect/device` (người dùng nhập mã ở `/device`) |
| Kéo sự kiện (RFC 8936) | `/events/v1/poll` |
| API danh bạ | `/directory/v1`; (1.39) mô tả OpenAPI `/directory/v1/openapi.json` = `docs/openapi/directory-v1.json` |
| API nội bộ | `/internal/v1`; (1.39) mô tả OpenAPI `/internal/v1/openapi.json` = `docs/openapi/internal-v1.json` |
| API tài khoản của tôi (cổng) | `/me/v1`; (1.39) mô tả OpenAPI `/me/v1/openapi.json` = `docs/openapi/me-v1.json` |
| SCIM 2.0 (nhận người dùng từ hệ thống khách) | `/scim/v2/{tenantId}` (mục 4.4) |
| Kênh của tác tử BlueID Connect | `/agent/v1/{tenantId}` (mục 4.4) |
| SAML 2.0 IdP cho ứng dụng bên thứ ba của tenant | `/saml/{tenantId}/metadata`, `/saml/{tenantId}/sso`, (1.21) `/saml/{tenantId}/slo` (mục 4.5) |
| API quản trị (1.23, cho trung tâm quản trị BlueAdmin) | `/admin/v1` (mục 8.7); mô tả OpenAPI `/admin/v1/openapi.json` |
| Tình trạng dịch vụ đăng nhập (1.23) | `/health/status` (công khai, dưới đây) |

(1.23, B-09) `GET {issuer}/health/status` — công khai, không cần thẻ, không lưu đệm (`Cache-Control: no-store`). Khuôn ổn định:
`{ "status": "healthy" | "degraded" | "unhealthy", "components": [ { "name": "sign-in", "status": … }, { "name": "database", "status": … } ] }`;
200 khi `healthy`/`degraded`, 503 khi `unhealthy`. Chỉ có tên và trạng thái (không lỗi, không tên máy, không thời gian đo); thành phần
mới có thể được thêm (mục 1 quy tắc 1). `/health` (sống) và `/health/ready` (cho proxy) không đổi và không thuộc hợp đồng.

---

## 3. Tài nguyên (resource), ứng dụng, đích của thẻ

### 3.1. Đăng ký một sản phẩm

Mỗi sản phẩm là **một tài nguyên** (resource server) cộng **một hoặc nhiều ứng dụng** (OAuth client). Sản phẩm Blue
được BlueID đăng ký sẵn (seed) với `first_party = true` (không hỏi đồng ý). Khai báo của tài nguyên:

```json
{
  "identifier": "https://api.mail.example.com",
  "name": "BlueMail",
  "scopes": [ { "value": "mail.read", "description": "Read your mail", "adminConsentRequired": false } ],
  "appRoles": [ { "value": "Mail.Admin", "displayName": "Mail administrator", "allowedMemberTypes": ["User", "Application"] } ],
  "licenseSkus": ["mail.standard", "mail.premium"],
  "groupClaims": "NONE | SECURITY | ALL",
  "eventEndpoint": "https://api.mail.example.com/blueid/events",
  "eventAuth": { "type": "none | bearer", "token": "…" },
  "eventTypes": ["user.*", "group.*", "tenant.*"],
  "backchannelLogoutUri": "https://mail.example.com/blueid/backchannel-logout",
  "adminRoles": [ { "code": "MAIL_ADMIN", "displayName": "Mail administrator" } ]
}
```

(1.27, ghi rõ) `adminRoles` của sản phẩm Blue là **vai trò quản trị BlueID** cố định (không do sản phẩm tự khai lúc chạy): `MAIL_ADMIN`, `CHAT_ADMIN`, `DRIVE_ADMIN`, `OFFICE_ADMIN`. Quản trị viên có quyền gán vai trò (`GLOBAL_ADMIN`) gán chúng cho **người**, **toàn tenant** (gán theo đơn vị tổ chức → 400 `admin_role_tenant_only`) qua `POST /admin/v1/admin-role-assignments` hoặc cổng quản trị; chúng có trong `GET /admin/v1/admin-roles` (`source = blueid`, `product` = tên sản phẩm, `permissions = []`) và trong `bid_admin_roles` (mục 5.3) của mọi thẻ. Chúng **không** cho quyền gì ở BlueID (`/admin/v1`); sản phẩm và BlueAdmin quyết định chúng mở gì ở phần quản trị của sản phẩm. Khác vai trò ứng dụng `Mail.Admin`… (claim `roles`, chỉ ở thẻ của tài nguyên đó, gán được cho nhóm): sản phẩm có thể nhận cả hai. Như mọi vai trò quản trị, người có chúng chỉ được quản trị viên toàn cục đổi mật khẩu, MFA, khoá, xoá (BUG-094).

| Sản phẩm | `identifier` (production) | dev |
|---|---|---|
| BlueID (API danh bạ, nội bộ) | `{issuer}/directory` | `https://id.blue.test:54443/directory` |
| BlueMail | `https://api.mail.<domain>` | `https://api.mail.blue.test` |
| BlueChat | `https://api.chat.<domain>` | `https://api.chat.blue.test` |
| BlueDrive (gồm BlueSite, 1.19) | `https://api.drive.<domain>` | `https://api.drive.blue.test` |
| BlueOffice (BlueDoc, BlueSheet, BlueSlide; 1.26) | `https://api.office.<domain>` | `https://api.office.blue.test` |
| BlueAdmin (trung tâm quản trị chung, 1.22) | `https://api.admin.<domain>` | `https://api.admin.blue.test` |
| Ứng dụng mẫu | — | `https://sample.blue.test:54443/api` |

Tài nguyên đăng ký sẵn (bật khi BlueID có biến tương ứng; nhóm trong thẻ: `SECURITY`; `first_party = true`):

| Sản phẩm | Biến | Phạm vi | Giấy phép | Vai trò ứng dụng |
|---|---|---|---|---|
| BlueMail | `BID_RESOURCE_MAIL` | `mail.read`, `mail.send`, `mail.settings`; (1.23) `mail.admin` | `mail.standard`, `mail.premium` | `Mail.Admin`, `Mail.ComplianceReader`; (1.23) `AdminCenter.Read` |
| BlueChat | `BID_RESOURCE_CHAT` | `chat.read`, `chat.write`; (1.23) `chat.admin`; (1.26) `channel.read`, `channel.messages.read`\*, `channel.messages.send`, `team.manage`\*, `meetings.readwrite`, `meetings.artifacts.read`\*, `presence.read` | `chat.standard` | `Chat.Admin`, `Chat.ComplianceReader`; (1.23) `AdminCenter.Read`; (1.26) cho ứng dụng (thẻ `idtyp = app`): `Chat.Messages.Read.All`, `Chat.Create.All`, `Channel.Messages.Read.All`, `Team.Read.All`, `Team.Manage.All`, `Meetings.ReadWrite.All`, `Presence.Read.All`, `Chat.Bot` |
| BlueDrive + BlueSite (1.19) | `BID_RESOURCE_DRIVE` | `drive.read`, `drive.write`, `site.read`, `site.write`, `site.manage`; (1.23) `drive.admin` | `drive.standard`, `site.standard` | `Drive.Admin`, `Site.Admin`; cho ứng dụng của tenant (thẻ `idtyp = app`): `Site.Read.All`, `Site.ReadWrite.All`, `Lists.ReadWrite.All`; (1.23) `AdminCenter.Read` |
| BlueOffice (1.26) | `BID_RESOURCE_OFFICE` | `office.read` (mở, xem, xuất PDF), `office.write` (soạn, lưu phiên bản, cộng tác, chạy BlueScript), `office.admin` (chỉ BlueAdmin) | `office.standard` | `Office.Admin`, `AdminCenter.Read` (chỉ BlueAdmin) |
| BlueAdmin (1.22) | `BID_RESOURCE_ADMIN` | `admin.center`, `launcher.read` (1.38, chỉ sản phẩm Blue — mục 3.5) | — | — (BlueAdmin dùng thẻ uỷ quyền `{issuer}/directory` và `bid_admin_roles`; BlueID và từng sản phẩm tự kiểm quyền — mục 3.5) |

(1.26) `office.admin` của BlueOffice theo đúng luật dưới đây như `mail.admin`.

(1.26, R4 của BlueChat) Phạm vi đánh `*` cần **quản trị viên đồng ý** cho ứng dụng không phải first-party (người dùng không tự đồng ý được, BUG-103); máy khách của chính BlueChat không bị hỏi. Đăng ký nhận thay đổi không có phạm vi riêng: theo phạm vi đọc tương ứng (như Graph). Vai trò ứng dụng của BlueChat chỉ có nghĩa trong thẻ ứng dụng (`idtyp = app`) — BlueChat **PHẢI** kiểm `idtyp`; quản trị viên tenant **gán** vai trò cho ứng dụng (`/admin/v1` gán vai trò ứng dụng, chủ thể là ứng dụng) và chính việc gán đó là đồng ý của quản trị viên; `Chat.Bot` cũng thế (một lần cho ứng dụng). Cài bot vào nhóm/cuộc trò chuyện nào (kiểu RSC) là việc của BlueChat. Thẻ client credentials mang `tid` của tenant sở hữu ứng dụng: bot do chính tenant đăng ký dùng được ngay; ứng dụng nhiều tenant của nhà phát hành khác chưa xin được thẻ ứng dụng cho tenant đã thêm nó (chưa có trong hợp đồng).

(1.23) `mail.admin`, `chat.admin`, `drive.admin` và vai trò `AdminCenter.Read` **chỉ** dành cho ứng dụng của BlueAdmin (mục 3.5): ứng
dụng của chính sản phẩm, ứng dụng do tenant đăng ký, luật Token Exchange đều không có được chúng (`scope_product_only`), và
`AdminCenter.Read` không gán được qua API (`app_role_reserved`). Sản phẩm tự quyết `mail.admin`… cho làm gì (hợp đồng quản trị của sản phẩm
với BlueAdmin), luôn cùng với vai trò của người trong thẻ (`roles`, `bid_admin_roles`).

(1.19) BlueDrive và BlueSite là **một** tài nguyên (một máy chủ, một ứng dụng web, một lần đăng nhập — như OneDrive và SharePoint):
một thẻ mang đủ `lic`/`roles` của cả hai, không phải đổi `resource` giữa chừng. `BID_RESOURCE_SITE` không còn là sản phẩm riêng: để
trống, hoặc nếu còn đặt thì tài nguyên cũ ở địa chỉ đó được **gộp vào** tài nguyên BlueDrive lúc khởi động (mục 14, dòng 1.19);
đặt `BID_RESOURCE_SITE` mà không có `BID_RESOURCE_DRIVE` → BlueID.Web không khởi động.

Ứng dụng (client) của sản phẩm: first-party, đa tenant, chỉ `private_key_jwt`, gắn với tài nguyên của sản phẩm — người vận hành BlueID khai nó trong tệp `BID_PRODUCT_CLIENTS_FILE` (`docs/00` D36, ví dụ và các bước: `docs/12` mục 4).

**Máy khách công khai của sản phẩm (1.19)** — ứng dụng desktop và di động của sản phẩm (không giữ được bí mật, RFC 8252
mục 8.4). Khai trong cùng tệp với `"type": "public"`; mỗi sản phẩm có **đúng một** ứng dụng bí mật (như trên) và **bao nhiêu
máy khách công khai cũng được**:

| | Máy khách công khai |
|---|---|
| Xác thực máy khách | `none` (không JWKS, không bí mật; khai `jwks`/`jwksFile` → BlueID.Web không khởi động) |
| Luồng | Authorization Code + **PKCE `S256` bắt buộc** (thiếu hoặc `plain` → `invalid_request`), refresh token **xoay vòng** (dùng lại → thu hồi cả chuỗi, mục 4) |
| Đích, phạm vi | Chỉ tài nguyên của sản phẩm và phạm vi của nó, cùng `openid profile email offline_access bid.locale`; không `{issuer}/directory`, không `internal.*`, `events.poll` |
| Đồng ý | first-party: không hỏi; vẫn qua mọi kiểm của BlueID (tenant còn dùng ứng dụng, truy cập có điều kiện, gán nếu có) |
| Redirect | Loopback `http://127.0.0.1/{đường dẫn}` hoặc `http://[::1]/…` với **cổng bất kỳ** lúc chạy (RFC 8252 mục 7.3; không nhận `localhost`); scheme riêng dạng tên miền đảo có dấu chấm (`vn.bluestar.bluedrive:/oauth`, mục 7.1); `https` đã khai (mục 7.2). Phần còn lại **khớp nguyên văn** |
| Bị từ chối | Client credentials (`invalid_request`/`unauthorized_client`), Token Exchange, `/internal/v1` và `/events/v1/poll` (403 kể cả khi cầm thẻ người dùng của nó) |
| `xms_cc` | Như mọi máy khách (`claims` ở authorize, mục 5.3) — giống `@blueid/client` |
| Thời hạn | Refresh token theo `publicClientRefreshTokenDays` của tài nguyên nếu có (mục 5.4) |
| Thu hồi | Theo phiên như máy khách khác: đăng xuất, khoá tài khoản, thu hồi phiên, đổi mật khẩu → refresh token hết hiệu lực |

(1.31) **Công cụ dòng lệnh, thiết bị không có trình duyệt**: máy khách công khai khai thêm `"deviceCode": true` được grant
device code (RFC 8628: `POST /connect/device`, người dùng mở `/device`, nhập mã, đăng nhập với MFA và truy cập có điều kiện như
đăng nhập web — loại máy khách `mobile_desktop`), cùng refresh token xoay vòng; không khai `redirectUris` thì **không** có luồng mã.
`deviceCode` chỉ cho máy khách công khai (ứng dụng bí mật khai → BlueID.Web không khởi động).

Không khai được cho máy khách công khai (khởi động báo lý do): `backchannelLogoutUri`, `eventEndpoint`, `eventBearerToken`,
`eventTypes`, `accessTokenMinutes`, `refreshTokenDays`, `publicClientRefreshTokenDays`, `tenantStatusBaseUrl` — chúng thuộc ứng
dụng bí mật của sản phẩm.

(1.19) Ứng dụng bí mật của sản phẩm khai thêm được `tenantStatusBaseUrl` (https; dev: http): nơi BlueID hỏi tình trạng tenant
khi `identifier` không phải địa chỉ tới được sản phẩm (dev) — mục 7.7.

(1.54) **Ứng dụng con của SKU**: ứng dụng bí mật của sản phẩm khai `servicePlans` — `{ "mail.standard": [{ "id": "mail.webmail", "name": "Webmail" }] }`: các phần của
SKU mà quản trị viên tắt được cho từng người hay nhóm. `id` do sản phẩm đặt (chữ thường, có dấu chấm, ≤ 64), giữ nguyên mãi; 1–30 mỗi SKU; hai SKU của cùng sản phẩm dùng
chung `id` được. Khai nghĩa là sản phẩm **tự chặn** theo claim `plans` (mục 5.3): BlueID chỉ ghi và chuyển. Ứng dụng con khai thêm sau thì mọi người đang có SKU được bật sẵn.

(1.20) **Hạn mức theo SKU**: ứng dụng bí mật của sản phẩm khai `skuLimits` — `{ "drive.standard": { "storageBytesPerSeat":
107374182400, "sitesPerTenant": 50 } }`: các con số có tên **do sản phẩm đặt và hiểu** (tên camelCase chữ và số, giá trị nguyên ≥ 0,
tối đa 20 tên mỗi SKU, chỉ SKU của tài nguyên đó). Người điều hành nền tảng ghi đè từng tên cho một tenant ở gói của tenant
(`PUT /admin/v1/platform/tenants/{id}/subscriptions/{sku}` `{ "seats", "validTo", "limits": { "storageBytesPerSeat": … } }`; không
gửi `limits` = giữ, `{}` = về mặc định; sai → 400 `subscription_limits_invalid`). Sản phẩm nhận **hạn mức hiệu lực** (mặc định của
SKU, tên nào gói ghi đè thì lấy giá trị của gói) ở `GET /internal/v1/tenants` và `tenant.subscription_changed`; nhân với `seats` hay
không là việc của sản phẩm.

(1.80) **Ô mở ứng dụng trên cổng**: ứng dụng bí mật của sản phẩm khai `launchTiles` — `[{ "name": "BlueSite", "sku": "site.standard", "url":
"https://{slug}.bluesite.example/" }]`, 1–10 ô, chỉ SKU của tài nguyên đó. Người có giấy phép của SKU thấy ô trong "Ứng dụng của tôi" (`GET /me/v1/launch`,
`kind = product`). `{slug}` (không bắt buộc) phải là trọn một nhãn của tên máy chủ và được thay bằng tên ngắn của tổ chức (mục 13.53). Khai sai thì BlueID không khởi động.

### 3.4. Sản phẩm của nền tảng đọc danh bạ của từng tenant (1.19)

Thẻ client credentials của ứng dụng sản phẩm mang `tid` của tenant **nền tảng** (tenant sở hữu ứng dụng). Để đọc danh bạ và
delta của tenant khách, ứng dụng **bí mật** first-party của sản phẩm xin thẻ với tham số `tenant`:

```
POST /connect/token
grant_type=client_credentials & client_assertion=… & resource={issuer}/directory
& scope=directory.read.all directory.delta & tenant=<tid>
```

- Chỉ cho tenant **sản phẩm phục vụ**: đang hoạt động (hoặc dùng thử) **và** có gói còn hiệu lực của ít nhất một SKU của tài nguyên
  sản phẩm (mục 3.1). Không phải → `unauthorized_client`. Thẻ mang `tid` = tenant đó; `/directory/v1` (kể cả delta) trả dữ liệu
  của tenant đó.
- Chỉ `resource = {issuer}/directory` với `directory.read.all` và/hoặc `directory.delta`; phạm vi khác (`internal.*`,
  `directory.readwrite.all`, phạm vi sản phẩm) cùng `tenant` → `invalid_request`. Không có `tenant`: như cũ (tenant của ứng dụng).
- Kiểm lại ở **mỗi** lời gọi `/directory/v1`: gói hết hạn/bị ngừng, tenant tạm ngừng → thẻ đang cầm bị từ chối ngay (401/403), không
  chờ hết hạn thẻ.
- Danh sách tenant sản phẩm phục vụ: `GET /internal/v1/tenants` (phạm vi `internal.tenants.read`, mục 10), cùng sự kiện
  `tenant.subscription_changed` (mục 7.2) để biết tenant mới. (1.70) `includeSuspended=true`: thêm tenant **tạm ngừng** đang có hoặc từng có gói của sản phẩm.
- Máy khách công khai không dùng được (không có client credentials).

### 3.5. Trung tâm quản trị BlueAdmin (1.23, docs/00 D56)

BlueAdmin là trung tâm quản trị chung của các sản phẩm Blue. Ứng dụng của nó là ứng dụng bí mật first-party gắn với tài nguyên
`BID_RESOURCE_ADMIN`, khai trong `BID_PRODUCT_CLIENTS_FILE` như mọi sản phẩm (`docs/12` mục 4). Ngoài những gì ứng dụng sản phẩm nào cũng có
(mục 3.1, 3.3), **chỉ** nó có:

| Thẻ | Cách xin | Được gì |
|---|---|---|
| Uỷ quyền cho `{issuer}/directory`, `admin.read` / `admin.readwrite` | Authorization Code + PKCE như mọi đăng nhập (người quản trị đăng nhập BlueAdmin) | Gọi `/admin/v1` thay người đó (mục 8.7) — **chỉ** những gì vai trò của người đó cho phép, như ở cổng quản trị BlueID |
| Uỷ quyền cho tài nguyên một sản phẩm Blue, `mail.admin` / `chat.admin` / `drive.admin` | Refresh token của lần đăng nhập có `admin.read`/`admin.readwrite`, gửi `resource=<sản phẩm>` và `scope=<sp>.admin` (hoặc bỏ `scope`); hoặc authorize thẳng tới tài nguyên đó | Gọi hợp đồng quản trị của sản phẩm thay người đó; thẻ chỉ có `aud` = sản phẩm, `scp = <sp>.admin` (cùng các phạm vi OIDC), `bid_admin_roles` và `roles` của người đó ở sản phẩm. Refresh token mới trả về **vẫn là** của lần đăng nhập (danh bạ, `admin.*`): dùng nó tiếp cho `/admin/v1` hay sản phẩm khác. Phạm vi khác của sản phẩm → bị từ chối; lần đăng nhập không có `admin.*` → `invalid_target` |
| Ứng dụng, `{issuer}/directory`, `directory.read.all` / `directory.delta`, `tenant=<tid>` | Client credentials như mục 3.4 | Danh bạ của **mọi tenant đang hoạt động hoặc dùng thử** (BlueAdmin không có SKU nên không theo luật gói của mục 3.4); kiểm lại ở mỗi lời gọi |
| (1.53) Ứng dụng, `{issuer}/directory`, `directory.groups.owner_claims` (kèm hoặc không kèm hai phạm vi trên), `tenant=<tid>` | Client credentials như dòng trên | Phát đường dẫn nhận làm chủ nhóm ở tenant đó (mục 8.7 "Nhóm không chủ"), không ghi được gì khác |
| Ứng dụng, tài nguyên một sản phẩm Blue, **không phạm vi**, `tenant=<tid>` | Client credentials, `resource=<sản phẩm>`, `tenant=<tid>` | Thẻ `idtyp = app`, `tid` = tenant đó, `roles = ["AdminCenter.Read"]` — việc nền không có người (dò tình trạng, báo cáo). Có phạm vi → `invalid_request`; tenant không hoạt động/không có → `unauthorized_client` |
| Ứng dụng, `internal.tenants.read` | Client credentials | `GET /internal/v1/tenants` trả **mọi** tenant đang hoạt động/dùng thử với mọi gói còn hiệu lực (mục 10) |

Ứng dụng của sản phẩm khác dùng `tenant=` với tài nguyên không phải danh bạ → `invalid_request` như trước.

**Script gọi BlueAdmin (1.31, B-26, docs/00 D70).** Công cụ dòng lệnh của BlueAdmin là máy khách công khai `blueadmin-cli` của tài
nguyên `BID_RESOURCE_ADMIN` với `"deviceCode": true` (mục 3.1; người vận hành khai trong `BID_PRODUCT_CLIENTS_FILE`, `docs/12` mục 4):
`POST /connect/device` `client_id=blueadmin-cli`, `scope=openid offline_access admin.center`, `resource=<BID_RESOURCE_ADMIN>` → thẻ
`aud` = BlueAdmin, `scp = admin.center`, của **chính người quản trị** đã nhập mã. BlueAdmin kiểm thẻ đó (`RequireBlueId()`, audience =
identifier của nó) rồi **đổi** nó (mục 9) bằng ứng dụng bí mật của mình lấy `admin.read`/`admin.readwrite` cho `{issuer}/directory` hoặc
`<sp>.admin` cho tài nguyên một sản phẩm Blue — **không cần luật của nền tảng**, chỉ khi `subject_token` được cấp cho một ứng dụng
first-party của chính tài nguyên BlueAdmin (máy khách dòng lệnh hoặc ứng dụng bí mật của nó); vai trò của người đó vẫn quyết định
như khi đăng nhập web. Thẻ đổi được: tối đa 15 phút, không refresh token (script giữ refresh token của `blueadmin-cli` và đổi lại).
Không ứng dụng nào khác lấy được các phạm vi dành riêng này qua đổi thẻ; `blueadmin-cli` không tự xin được chúng.
(1.32, B-27, D72) Cùng lối đổi thẻ đó cho `{issuer}/directory` cũng cấp `directory.read` / `directory.readwrite` (uỷ quyền, `/directory/v1`
mục 4): script đọc/ghi danh bạ với tư cách người quản trị — ghi chỉ khi người đó có vai trò cho việc ấy (như mọi bên gọi uỷ quyền);
không bao giờ `directory.read.all`/`directory.readwrite.all` (phạm vi của ứng dụng tự thân). Mỗi lần đổi một nhóm phạm vi cho một việc:
`/admin/v1` cần `admin.*`, `/directory/v1` cần `directory.*`.

**Ô ứng dụng tuỳ chỉnh trong trình chuyển ứng dụng (1.38, B-31, docs/00 D79).** Tài nguyên BlueAdmin có thêm phạm vi uỷ quyền `launcher.read`:
BlueAdmin phục vụ ô ứng dụng tuỳ chỉnh của tổ chức (Hồ sơ tổ chức) cho trình chuyển ứng dụng của mọi sản phẩm Blue. Máy chủ của **sản phẩm Blue**
xin thẻ bằng Token Exchange (mục 9) với ứng dụng bí mật first-party của mình: `subject_token` = thẻ của người dùng cho sản phẩm (từ bất kỳ máy khách
nào của nó), `resource=<BID_RESOURCE_ADMIN>`, `scope=launcher.read` (hoặc bỏ `scope`) — **không cần luật của nền tảng, không hỏi đồng ý**. Thẻ: `aud` =
BlueAdmin, `scp = launcher.read`, cùng `sub`, `tid`, `sid`, `amr`, `acct` như thẻ gốc, `act.client_id` = ứng dụng của sản phẩm; tối đa 15 phút, không
quá thẻ gốc, không refresh token (cần nữa thì đổi lại). Đổi thẻ kiểm như mọi lần đổi: phiên còn sống, ứng dụng không bị tổ chức chặn, truy cập có
điều kiện. **Khách** (`acct = guest`) không có: `invalid_grant`. Chỉ lối này cấp `launcher.read`: phạm vi khác của BlueAdmin theo lối này →
`invalid_scope`; luật đổi thẻ của nền tảng và ứng dụng do tổ chức đăng ký không xin được nó (`scope_product_only`); máy khách của BlueAdmin
không tự xin được nó khi đăng nhập. BlueAdmin chỉ nhận thẻ có `scp` chứa `launcher.read` ở API ô ứng dụng và trả ô của `tid` trong thẻ.

### 3.2. Đích của thẻ (RFC 8707)

- Máy khách **PHẢI** gửi `resource=<identifier>` ở yêu cầu authorize **và** token. Thiếu `resource` khi có phạm vi của
  tài nguyên → `invalid_target`. Phạm vi chỉ OIDC (`openid profile email offline_access`) không cần `resource`.
- Một access token chỉ có **đúng một** `aud` (một tài nguyên). Muốn gọi tài nguyên khác: authorize lại cho tài nguyên đó
  (`prompt=none` khi phiên còn sống, không hiện gì với người dùng), hoặc Token Exchange (mục 9). Refresh token chỉ cho thẻ của
  tài nguyên mà nó được cấp; refresh với `resource` khác (hoặc phạm vi chưa được cấp) → `invalid_target` / `invalid_grant`, không bao
  giờ là thẻ của tài nguyên cũ (BUG-126; câu cũ "dùng refresh token xin thẻ với `resource` khác" chưa từng chạy). Ngoại lệ duy nhất: ứng
  dụng BlueAdmin (mục 3.5).
- Phạm vi viết **không có tiền tố** tài nguyên (`mail.read`), vì `resource` đã xác định tài nguyên. Phạm vi của hai tài
  nguyên khác nhau trong cùng một yêu cầu → `invalid_scope`.
- Sản phẩm **PHẢI** kiểm `aud` chứa đúng identifier của mình.

### 3.3. Phạm vi của BlueID (`resource = {issuer}/directory`)

| Phạm vi | Loại | Cho phép |
|---|---|---|
| `directory.read` | uỷ quyền (người dùng) | Đọc người, nhóm, thành viên, tên miền trong tenant **mà người dùng được thấy** |
| `directory.readwrite` | uỷ quyền | + ghi theo vai trò quản trị của chính người dùng |
| `directory.read.all` | ứng dụng (client credentials) | Đọc toàn tenant đã đồng ý cho ứng dụng |
| `directory.readwrite.all` | ứng dụng | + ghi (chỉ ứng dụng first-party hoặc quản trị viên đồng ý) |
| `directory.delta` | ứng dụng | Truy vấn delta |
| `directory.guests.invite` | uỷ quyền | (1.26) Mời khách thay người dùng: `POST /directory/v1/guests/invitations` (mục 4.1); chính sách mời khách của tenant vẫn quyết. Ứng dụng bí mật của sản phẩm Blue có sẵn và đổi được thẻ sản phẩm của người dùng lấy nó **không cần luật** (mục 9); ứng dụng do tenant đăng ký cần quản trị viên đồng ý |
| `directory.groups.owner_claims` | ứng dụng, **chỉ ứng dụng của BlueAdmin** | (1.53) `POST /directory/v1/groups/{id}/ownerClaims` (mục 8.7 "Nhóm không chủ") |
| `internal.app_passwords.verify` | ứng dụng, chỉ tài nguyên đã đăng ký | `POST /internal/v1/app-passwords/verify` |
| `internal.users.lookup` | ứng dụng | `GET /internal/v1/users/by-address` |
| `internal.sessions.read` | ứng dụng | `GET /internal/v1/sessions/{sid}` |
| `internal.tenants.read` | ứng dụng, chỉ tài nguyên đã đăng ký | (1.19) `GET /internal/v1/tenants` — tenant sản phẩm phục vụ (mục 3.4, 10) |
| `internal.mail.returns` | ứng dụng, chỉ tài nguyên đã đăng ký | (1.82) `POST /internal/v1/mail/returns` — báo thư của BlueID bị trả lại (mục 10, 13.55) |
| `admin.read` | uỷ quyền, **chỉ ứng dụng BlueAdmin** | (1.23) Đọc `/admin/v1` theo vai trò quản trị của chính người dùng (mục 8.7) |
| `admin.readwrite` | uỷ quyền, **chỉ ứng dụng BlueAdmin** | (1.23) Đọc và ghi `/admin/v1` theo vai trò quản trị của chính người dùng (mục 8.7) |

Phạm vi OIDC chuẩn: `openid`, `profile`, `email`, `offline_access` (cấp refresh token). Thêm `bid.locale` (claim
`locale`, `zoneinfo`, `hour_cycle` — gộp sẵn trong `profile`, phạm vi riêng cho ứng dụng chỉ cần cài đặt hiển thị).

---

## 4. Luồng được hỗ trợ / bị từ chối

| Được hỗ trợ | Ghi chú |
|---|---|
| Authorization Code + **PKCE `S256` bắt buộc** cho **mọi** máy khách | `plain` bị từ chối (`invalid_request`) |
| Refresh token **xoay vòng** | Mỗi lần dùng trả refresh token mới; dùng lại token cũ → **thu hồi cả chuỗi** + sự kiện `user.sessions_revoked` (lý do `refresh_token_reuse`) |
| Client Credentials | Chỉ máy khách bí mật; thẻ có `idtyp = app`. (1.36, R7 của BlueChat) Ứng dụng bí mật **của tổ chức** cũng dùng được: `resource` = tài nguyên mà chính tổ chức đó gán vai trò ứng dụng cho nó, **không** `scope` (có → `invalid_scope`), không `tenant` (→ `invalid_request`); thẻ có `tid` = tổ chức của ứng dụng và `roles` = vai trò tổ chức đó gán; chưa có vai trò nào của tài nguyên → `unauthorized_client`. Gỡ vai trò hay chặn ứng dụng (1.34) thì không cấp nữa (thẻ đã cấp hết hạn theo đời thẻ) |
| Device Authorization (RFC 8628) | Cho máy khách được đăng ký grant `urn:ietf:params:oauth:grant-type:device_code`. `POST /connect/device` (`client_id`, `scope`, `resource` — cùng luật mục 3.2, sai → lỗi ngay ở đây) → `device_code`, `user_code`, `verification_uri` (`{issuer}device`). Người dùng mở `/device`, đăng nhập BlueID, nhập mã, **luôn** được hỏi cho phép (cả sản phẩm Blue — chống lừa nhập mã, RFC 8628 §5.4). Thiết bị hỏi `/connect/token` với `grant_type=…device_code`: `authorization_pending` → thẻ như luồng mã (cùng kiểm phiên, người dùng, tenant); từ chối → `access_denied`; mã dùng một lần (1.5) |
| Token Exchange (RFC 8693) | Theo danh sách cho phép (mục 9) |
| PAR (RFC 9126) | Tuỳ chọn; ứng dụng có `require_par` thì bắt buộc |
| `response_mode`: `query`, `form_post` | |
| `prompt=login`, `max_age` (OIDC Core 3.1.2.1) | (1.23, ghi rõ, B-08) Luôn được tôn trọng: phiên cũ hơn `max_age` giây (kể cả `max_age=0`) hoặc `prompt=login` → người dùng đăng nhập lại (một phiên **mới**); `auth_time` trong ID token là lúc của phiên đó. Một dấu đánh lại do BlueID ký giữ cho việc này không lặp và không bị bỏ qua bằng cách chép URL. Ứng dụng **NÊN** tự kiểm `auth_time` khi cần (thao tác nhạy cảm) |
| Xác thực máy khách: `private_key_jwt` (RFC 7523, **bắt buộc cho ứng dụng bí mật của sản phẩm Blue**; ứng dụng của tổ chức dùng chứng chỉ đăng ký ở mục 8.7 — 1.39), `client_secret_basic` | `client_secret_post` chỉ cho ứng dụng được đăng ký riêng phương thức này (mặc định tắt, thêm ở 1.1); `client_secret_jwt` không hỗ trợ; `none` cho máy khách công khai (SPA, ứng dụng gốc; máy khách desktop/di động của sản phẩm Blue — 1.19, mục 3.1) |
| Ứng dụng gốc (RFC 8252): redirect loopback `http://127.0.0.1:{bất kỳ cổng}/path`, scheme riêng `com.example.app:/cb` | Cổng loopback là ngoại lệ duy nhất của "khớp chính xác" (RFC 8252 §7.3). Máy khách công khai **không** dùng client credentials, Token Exchange, `/internal/v1`, `/events/v1/poll` (1.19) |

### 4.1. Khách mời và nhiều tổ chức (1.5)

- Một người có thể làm **khách** ở tổ chức khác: khách là một người dùng riêng của tổ chức mời (`sub` riêng, `acct = guest`,
  `home_tid` = tổ chức gốc khi khách dùng tài khoản BlueID; không có `home_tid` khi khách đăng nhập bằng mã email). Thẻ của
  khách mang `tid` = tổ chức mời; `roles`/`lic`/`groups` của khách ở tổ chức đó.
- Tham số authorize **`bid_tenant`** = mã tenant hoặc tên miền đã xác minh: tổ chức ứng dụng muốn người dùng làm việc. Khác
  tổ chức của phiên hiện tại → BlueID đưa người dùng qua trang chuyển tổ chức (mở phiên khách nếu được mời và được phép);
  với `prompt=none` → `interaction_required`. Giá trị không biết bị bỏ qua (chỉ là gợi ý).
- Phiên khách **gắn với phiên gốc**: phiên gốc kết thúc (đăng xuất, thu hồi, khoá tài khoản gốc, đổi mật khẩu) → phiên khách
  kết thúc theo, có đăng xuất kênh sau và `user.sessions_revoked` cho người dùng khách. Mỗi lần kiểm phiên/làm mới thẻ đều kiểm
  lại: lời mời đã chấp nhận, chưa hết hạn, tài khoản và tổ chức gốc còn hoạt động, cài đặt liên tenant của **cả hai** bên cho
  phép. Không đạt → `invalid_grant` ở làm mới thẻ, 401 ở API danh bạ.
- Khách chỉ đọc được **hồ sơ của chính mình** trong `/directory/v1` (thẻ uỷ quyền); mọi truy vấn khác → `403
  guest_directory_limited`. Sản phẩm muốn giới hạn khác cho khách dựa vào claim `acct`.
- Sự kiện: lời mời tạo khách → `user.created` (`accountType = "guest"`); chấp nhận → `user.updated`
  (`changed: ["invitationState", "homeTenantId"]`); rà soát (gia hạn) chỉ vào nhật ký thay đổi của delta, không phát sự kiện.
- Quản trị (API riêng): `POST /admin/v1/guests/invitations` (`{ "email", "displayName", "expiresInDays": 1–730 }`, quyền
  `directory.guests.invite`), `GET /admin/v1/guests`, `POST /admin/v1/guests/{id}/review` (`{ "expiresInDays" }`), xoá khách
  như xoá người dùng; `GET|PUT /admin/v1/policies/cross-tenant` (`{ "partnerTenantId": null|"…", "inboundAllowed",
  "inboundTrustMfa", "outboundAllowed" }`), `DELETE /admin/v1/policies/cross-tenant/partners/{id}`. Mặc định khi chưa cài:
  vào/ra được, **không** tin MFA của tổ chức gốc.

**(1.26) Mời khách từ sản phẩm** (yêu cầu R1 của BlueChat, `docs/00` D61) — như Teams cho chủ nhóm thêm khách:

- Máy chủ sản phẩm đổi thẻ của người dùng (`aud` = sản phẩm) lấy thẻ danh bạ: Token Exchange (mục 9) với `resource={issuer}/directory`,
  `scope=directory.guests.invite`, bằng ứng dụng bí mật của sản phẩm — **không cần luật** của nền tảng (chỉ phạm vi này). Thẻ có `act.client_id`
  = ứng dụng của sản phẩm.
- `POST /directory/v1/guests/invitations` `{ "email", "displayName"?, "expiresInDays"? (1–730, mặc định 180) }` với thẻ đó (chỉ thẻ uỷ quyền;
  thẻ ứng dụng → 403 `delegated_token_required`). Trả **201** `{ "id", "mail", "displayName", "userPrincipalName", "invitationState":
  "PENDING_ACCEPTANCE", "expiresAt", "existing": false }` — `id` là `sub` của khách **ngay lúc mời**, sản phẩm thêm khách vào nhóm/kênh trước khi
  khách chấp nhận (khách chưa đăng nhập được tới khi chấp nhận). Địa chỉ đã là khách của tenant (kể cả chưa chấp nhận) → **200** cùng khuôn,
  `existing: true`, không gửi thư lần nữa. Địa chỉ là thành viên của chính tenant → 409 `guest_is_member`.
- BlueID kiểm cho **người mời**: chính sách mời khách của tenant (dưới), tên miền của địa chỉ, và nếu địa chỉ là tài khoản BlueID của tổ chức
  khác thì cài đặt liên tenant của **cả hai** (vào của tenant mời, ra của tổ chức kia) → 403 `guest_invitations_disabled`,
  `guest_invitation_not_allowed`, `guest_domain_not_allowed`, `cross_tenant_blocked`. Tối đa 200 lời mời mỗi giờ mỗi tenant → 429 `rate_limited`.
  Sự kiện như mọi lời mời: `user.created` (`accountType = guest`), chấp nhận → `user.updated`.
- Chính sách mời khách: `GET|PUT /admin/v1/policies/guest-invitations` `{ "whoMayInvite": "NOBODY | ADMINS | MEMBERS", "domainMode":
  "ALL | ALLOW | BLOCK", "domains": ["doitac.vn"] }` (≤ 500 tên miền, gồm cả tên miền con; `ALLOW`/`BLOCK` cần ít nhất một). `ADMINS` = người có
  quyền `directory.guests.invite` toàn tenant (vai trò Guest Inviter, quản trị viên…); `MEMBERS` = mọi thành viên (khách không mời được).
  **Chưa đặt = `ADMINS`, `ALL`** — đúng hành vi trước 1.26. `NOBODY` và luật tên miền áp cả cho `POST /admin/v1/guests/invitations`.
- **(1.49, B-42, docs/00 D127) Chủ nhóm mời khách vào nhóm của mình**: chính sách có thêm `ownersMayInvite` (mặc định `false`; `PUT` không gửi = giữ nguyên), tách khỏi
  `whoMayInvite`: `ADMINS` + `ownersMayInvite: true` = quản trị viên mời bất kỳ đâu, chủ nhóm chỉ mời vào nhóm mình sở hữu. `NOBODY` vẫn chặn tất cả.
  - Sản phẩm: `POST /directory/v1/guests/invitations` nhận thêm `groupId`; cổng "Tài khoản của tôi": `POST /me/v1/groups/{id}/guests` `{ "email", "displayName"?,
    "expiresInDays"? }` → 201 (mời mới) hoặc 200 `existing: true` (đã là khách, không gửi thư), trả `{ id, mail, displayName, invitationState, expiresAt, existing }`.
    `GET /me/v1/groups/owned` có `mayInviteGuests`.
  - Khách vào nhóm **ngay lúc mời** (thành viên trước khi chấp nhận; sự kiện `user.created` rồi `group.membership_changed`); lời mời và việc vào nhóm cùng thành công hoặc
    cùng không. Người mời không sở hữu nhóm → 404 `group_not_found`; nhóm động/đồng bộ → 422 `group_managed_elsewhere`; nhóm đặc quyền → 422 `group_privileged`.
    Luật tên miền, liên tenant và 200 lời mời/giờ áp như trên.

### 4.2. Truy cập có điều kiện — điều sản phẩm thấy (1.7)

Chính sách của tổ chức (PROMPT 6.6) được đánh giá ở **mọi** lối: đăng nhập, `/connect/authorize`, làm mới thẻ, device code,
kiểm mật khẩu ứng dụng. Sản phẩm không cấu hình gì, chỉ gặp các câu trả lời chuẩn:

| Lối | Chính sách chặn | Chính sách đòi thêm (MFA, khoá truy cập, đăng nhập lại) |
|---|---|---|
| Authorize | Lỗi `access_denied` về client (`error_description` nói là do chính sách) | Người dùng được đưa qua trang đăng nhập với mức đảm bảo cần thiết, rồi quay lại; `prompt=none` → `login_required` |
| Làm mới thẻ, device code | `invalid_grant` | `invalid_grant` (không có tương tác ở đây: ứng dụng cho người dùng đăng nhập lại) |
| `POST /internal/v1/app-passwords/verify` | `{ "valid": false, "reason": "blocked_by_policy" }` | Như chặn: giao thức cũ không làm được bước hai |

**Đòi đổi mật khẩu (1.42, docs/00 D119).** Chính sách có `grant.requirePasswordChange: true` (chỉ cùng `conditions.userRisk` không gồm `none` và
`requireMfa` hoặc `requirePhishingResistant`): authorize, SAML và trang thiết bị đưa người đang bị rủi ro qua trang đổi mật khẩu rồi quay lại đúng
yêu cầu; `prompt=none` → `interaction_required`; làm mới thẻ và đổi thẻ → `invalid_grant`; mật khẩu ứng dụng → `blocked_by_policy`. Đổi mật khẩu kết
thúc mọi phiên cũ (sự kiện như mọi lần đổi mật khẩu).

**Duy trì đăng nhập (1.40, docs/00 D84).** Trang mật khẩu có ô "Duy trì đăng nhập" (mặc định chọn). Bỏ chọn, hoặc một chính sách đang bật
có `session.neverPersistentBrowser: true`, thì cookie đăng nhập của BlueID hết khi đóng trình duyệt; phiên khách mở từ phiên đó theo cùng
cách. Sản phẩm không thấy gì khác: lần `/connect/authorize` sau khi mở lại trình duyệt đơn giản là cần đăng nhập (`prompt=none` →
`login_required`).

Thẻ đã cấp vẫn có hiệu lực tới hạn (≤ 15 phút); chính sách mới có tác dụng ở lần làm mới kế tiếp. Lý do mới `blocked_by_policy`
của API mật khẩu ứng dụng là **thêm** giá trị: sản phẩm phải coi giá trị `reason` lạ như `invalid` (mục 1).

### 4.5. Ứng dụng bên thứ ba: gán, SAML IdP, đẩy SCIM (1.10)

Quản trị viên tenant thêm phần mềm khác đăng nhập bằng BlueID. Với **sản phẩm** (ứng dụng OIDC) chỉ một điều mới:

| Điểm | Quy định |
|---|---|
| Ứng dụng OIDC "chỉ người được gán" (`assignmentRequired`) | Người không được gán (trực tiếp hoặc qua nhóm, bắc cầu) → authorize trả `access_denied` về client; làm mới thẻ của người đã bị bỏ gán → `invalid_grant`. Mặc định tắt: ứng dụng có sẵn không đổi hành vi |
| SAML 2.0 IdP | Metadata `/saml/{tenantId}/metadata` (entityID = `{issuer}/saml/{tenantId}`), SSO `/saml/{tenantId}/sso` (AuthnRequest HTTP-Redirect hoặc HTTP-POST, không cần ký), phản hồi HTTP-POST tới **đúng ACS đã đăng ký** (AuthnRequest nêu ACS khác → từ chối). Response và Assertion đều ký (RSA-SHA256, exc-c14n, enveloped); NameID = tên đăng nhập (emailAddress) hoặc mã BlueID (persistent); `AuthnContextClassRef` = PasswordProtectedTransport hoặc `…/multipleauthn` khi phiên có MFA; thuộc tính theo cấu hình ứng dụng. IdP-initiated: `/saml/{tenantId}/apps/{appId}/start`. Cùng cổng như OIDC: phiên hợp lệ của tenant, truy cập có điều kiện (ứng dụng = entity ID của SP), quy tắc gán |
| Chứng chỉ ký SAML | Riêng từng tenant, RSA 3072, 3 năm; xoay → chứng chỉ mới ký ngay, chứng chỉ cũ vẫn trong metadata 30 ngày |
| (1.21) Yêu cầu có ký | Ứng dụng đăng ký **chứng chỉ ký** → mọi AuthnRequest và LogoutRequest của nó phải ký bằng chứng chỉ đó (HTTP-Redirect: `SigAlg` + `Signature` trên chuỗi truy vấn gốc; HTTP-POST: chữ ký enveloped ở gốc); chỉ RSA-SHA256/512. Thiếu/sai → trang lỗi `saml_request_unsigned`. Không đăng ký chứng chỉ → AuthnRequest như trước (không cần ký) |
| (1.21) Assertion mã hoá | Ứng dụng đăng ký **chứng chỉ mã hoá** → Assertion (đã ký) được mã hoá thành `EncryptedAssertion` rồi Response được ký: AES-256-GCM (mặc định) hoặc AES-256-CBC (`encryptionMethod`), khoá AES bọc RSA-OAEP (SHA-1/MGF1-SHA1, `rsa-oaep-mgf1p`) |
| (1.21) Đăng xuất một lần (SLO) | `/saml/{tenantId}/slo`, HTTP-Redirect và HTTP-POST, có trong metadata. LogoutRequest của ứng dụng **phải ký** (ứng dụng không có chứng chỉ ký thì không yêu cầu đăng xuất được), `Destination` đúng địa chỉ, chưa hết hạn, dùng một lần; NameID (+ SessionIndex nếu có) chọn phiên BlueID → phiên kết thúc (đăng xuất kênh sau OIDC và phiên khách như mọi lần đăng xuất), BlueID gửi LogoutRequest có ký tới các ứng dụng SAML khác của phiên (có `sloUrl`) và IdP liên kết (mục 4.3) lần lượt qua trình duyệt, cuối cùng trả LogoutResponse có ký (`Success`, hoặc `PartialLogout` khi bên nào trả lỗi) về `sloUrl` của ứng dụng kèm `RelayState`. `SessionIndex` BlueID phát = `_` + mã phiên. Đăng xuất ở BlueID (`/logout`, `/connect/logout`) cũng đi qua các ứng dụng SAML này trước khi về trang đích |
| Đẩy SCIM | BlueID là máy khách SCIM 2.0 của ứng dụng (bearer token của ứng dụng): mỗi 5 phút người được gán được tạo (hoặc nhận lại theo `userName`), cập nhật (PUT), mất quyền → `active=false` (không xoá). `externalId` = mã BlueID |

API: `GET /me/v1/launch` (ứng dụng SAML người đang đăng nhập mở được: `{ id, name, launchUrl }`; (1.80) thêm `kind = product`, mục 3.1; (1.40) thêm `kind` `saml\|oidc` và ứng dụng OIDC của tổ chức có trang chủ — `PUT /admin/v1/applications/{id}/home-page { homePageUrl }`, https, null = bỏ khỏi trình chạy; theo gán nếu ứng dụng bắt gán, bỏ ứng dụng bị chặn); quản trị (quyền `apps.read`/`apps.write`):
`GET /admin/v1/enterprise-apps`, `POST|PUT|DELETE …/saml[/{id}]`, `PUT …/oidc/{id}/assignment-required`, `GET|POST …/{appId}/assignments`,
`DELETE …/assignments/{id}`, `PUT|DELETE …/{appId}/provisioning` (token chỉ ghi), `POST …/saml-certificate/rotate`.
(1.21) `POST|PUT …/saml` nhận thêm `metadataXml` (metadata SP: entityID, ACS HTTP-POST, SLO HTTP-Redirect, chứng chỉ `signing`/`encryption`;
trường gửi kèm thắng; `entityId`/`acsUrl` rỗng lấy từ metadata), `sloUrl`, `signingCertificate`, `encryptionCertificate` (base64 DER hoặc PEM,
RSA ≥ 2048; `null` giữ nguyên, `""` gỡ), `encryptionMethod` (`aes256-gcm` | `aes256-cbc`); trả thêm `sloUrl`, `signingCertificate`/
`encryptionCertificate` `{ thumbprint, subject, notAfter }` | null, `encryptionMethod`; `idp.sloUrl`.

### 4.4. Nhận người dùng: SCIM 2.0 và BlueID Connect (1.9)

Hệ thống của **khách** (không phải sản phẩm Blue) đẩy người dùng và nhóm vào một tenant. Sản phẩm chỉ thấy kết quả như mọi
người dùng khác: `source` = `SCIM` hoặc `LDAP_SYNC`, sự kiện `user.created`/`user.updated`/`user.disabled`/`group.*` như thường.

**SCIM 2.0** (RFC 7643/7644) tại `/scim/v2/{tenantId}`: `Users`, `Groups` (GET danh sách/lọc/phân trang `startIndex`+`count` tối đa
200, GET một, POST, PUT, PATCH, DELETE), `ServiceProviderConfig`, `Schemas`, `ResourceTypes`. Trả lời và lỗi theo khuôn SCIM
(`application/scim+json`, `scimType`), không theo khuôn `{ success, data }` của API riêng.

| Điểm | Quy định |
|---|---|
| Xác thực | `Authorization: Bearer bidp_…` (token của client cấp phát kiểu token, quản trị viên tạo, chỉ hiện một lần) — hoặc yêu cầu ký của tác tử (dưới) |
| Phạm vi | Client kiểu token quản lý đối tượng `source = SCIM`; tác tử quản lý `LDAP_SYNC`. Đối tượng khác (người tạo tay, khách mời…) **không tồn tại** với client: GET → 404, `userName` trùng → 409 `uniqueness` |
| User | `userName` = tên đăng nhập (phải thuộc tên miền đã xác minh của tenant), `externalId`, `active`, `displayName`, `name.givenName/familyName`, `title`, `phoneNumbers` (`mobile`/`work`), `locale`/`preferredLanguage`, `timezone`; mở rộng Enterprise: `employeeNumber`, `department`, `manager.value`. `emails` chỉ đọc (= `userName`). **Mật khẩu gửi qua SCIM bị bỏ qua** |
| Group | `displayName`, `externalId`, `members[].value` (người/nhóm của cùng client; mã lạ → 400 `invalidValue`) |
| PATCH | `add`/`replace`/`remove` (tên thao tác không phân biệt hoa thường), có/không `path`, value path `emails[type eq "work"].value`, `members[value eq "…"]`, URN của Enterprise làm path; `active: "False"` dạng chuỗi được chấp nhận. PATCH nhóm trả 204 |
| DELETE | Xoá mềm (quản trị viên khôi phục được trong thời hạn), như xoá ở API quản trị |
| Lọc | `eq ne co sw ew gt ge lt le pr`, `and or not`, ngoặc, value path; thuộc tính: `id`, `externalId` (phân biệt hoa thường), `userName`, `displayName`, `name.*`, `title`, `active`, `emails(.value)`, `meta.created/lastModified`, Enterprise `department`/`employeeNumber`; nhóm: `displayName`, `externalId`, `members(.value)`. `changePassword` = không hỗ trợ (ghi trong `ServiceProviderConfig`); (1.42) `bulk` có, xem dòng Bulk |
| (1.21) Phiên bản | `meta.version` và tiêu đề `ETag` (thẻ yếu `W/"…"`) trên mọi tài nguyên; đổi khi tài nguyên hiển thị khác đi (kể cả thành viên, tên nhóm/thành viên hiện ra). `GET` + `If-None-Match` khớp → 304. `PUT`/`PATCH`/`DELETE` + `If-Match` lệch → 412, không đổi gì (kiểm nguyên tử); `*` khớp mọi phiên bản. `If-Match` **không bắt buộc**. PATCH nhóm (204) trả `ETag` mới |
| (1.21) Sắp xếp | `sortBy` + `sortOrder` (`ascending` mặc định / `descending`) trên danh sách và `.search`; người: `id`, `userName` (`emails`), `displayName`, `name.givenName/familyName`, `externalId`, `title`, Enterprise `department`/`employeeNumber`, `meta.created/lastModified`; nhóm: `id`, `displayName`, `externalId`, `meta.created/lastModified`. Khác → 400 `invalidValue`. Không có `sortBy` → theo `id` |
| (1.42) Mở rộng HR | `urn:blueid:params:scim:schemas:extension:hr:1.0:User` (docs/00 D116): `hireDate`, `leaveDate` (`yyyy-MM-dd`; dateTime đầy đủ thì chỉ giữ ngày; rỗng/`null` = xoá) = `employeeHireDate`/`employeeLeaveDate` của người (mốc quy trình vòng đời, mục 8.7); `managerEmployeeNumber` (chỉ ghi, không trả về): quản lý là **đúng một** người của cùng client có `employeeNumber` đó, ưu tiên hơn `manager.value`, không tìm được → 400 `invalidValue` và không tạo/sửa gì. Tài nguyên **không có** khối này (PUT của IdP không biết nó) thì ngày giữ nguyên; có khối thì nó thay cả hai ngày. PATCH nhận URN này làm path như Enterprise |
| (1.42) Bulk | `POST /scim/v2/{tenantId}/Bulk` (RFC 7644 3.7): `schemas` chứa `urn:ietf:params:scim:api:messages:2.0:BulkRequest`, `Operations` 1–100 (quá → 413), thân ≤ 1 MB, `failOnErrors` tuỳ chọn. Mỗi thao tác `{ method: POST\|PUT\|PATCH\|DELETE, path: /Users\|/Groups[/{id}], bulkId (bắt buộc với POST), version (= If-Match), data }` chạy **theo thứ tự**, riêng rẽ (không tất cả hoặc không gì). `bulkId:x` (trong path, hoặc là nguyên giá trị chuỗi trong data — thành viên, quản lý) chỉ trỏ tới tài nguyên một thao tác **trước đó** của cùng yêu cầu tạo ra; khác → 400. **POST /Users trong Bulk** với `externalId` mà một người của chính client đã có → thay người đó (200) thay vì 409 — hệ thống nhân sự gửi cả hồ sơ mà không cần biết mã BlueID; POST ngoài Bulk vẫn là tạo. Trả lời 200 `BulkResponse`: mỗi thao tác `{ method, bulkId, location, version, status: "201"…, response: lỗi SCIM khi hỏng }`; dừng sau `failOnErrors` lỗi (các thao tác sau không có trong trả lời) |

**Yêu cầu ký của tác tử** (BlueID Connect, mỗi yêu cầu một JWT, `Authorization: Bearer <JWT>`): tiêu đề `kid` = mã client; claim
`iss` = `sub` = mã client, `aud` = `{issuer}/scim/v2/{tenantId}` hoặc `{issuer}/agent/v1/{tenantId}`, `htm` = phương thức, `htu` =
đường dẫn + chuỗi truy vấn, `bh` = base64url(SHA-256(thân yêu cầu), thân rỗng cũng băm), `jti` (dùng một lần), `exp` ≤ 5 phút; RS256,
PS256 hoặc ES256 với khoá công khai đã đăng ký (RSA ≥ 2048 hoặc EC P-256; xác thực chuyển tiếp cần RSA).

**Kênh tác tử** `/agent/v1/{tenantId}` (chỉ yêu cầu ký): `GET pass-through/next?wait=≤25` (long-poll; 204 khi không có việc; 200
`{ id, userName, externalId, jwe }`), `POST pass-through/{id}` `{ "result": "valid" | "invalid" | "error" }`, `POST sync-report` (JSON
≤ 16 KB). `jwe` là JWE compact (RSA-OAEP, A256CBC-HS512) tới khoá của tác tử, nội dung `{ rid, upn, pwd }`; tác tử **PHẢI** kiểm
`rid` = `id` và `upn` = `userName`. Bản mã bị xoá ở BlueID ngay khi tác tử nhận việc; quá 12 giây không trả lời → đăng nhập thất bại.

API quản trị (quyền `policies.read` để đọc, `tenant.domains.write` để sửa): `GET /admin/v1/provisioning`, `POST
/admin/v1/provisioning/clients` (`{ name, kind: "token" }` → token một lần; `{ name, kind: "agent", publicKeyJwk, passThrough }`),
`PATCH …/clients/{id}` (`enabled`, `passThrough`, `publicKeyJwk`), `POST …/clients/{id}/token` (token mới), `DELETE …/clients/{id}`.

### 4.3. Đăng nhập liên kết — IdP của tổ chức khách (1.8)

Tổ chức có thể chuyển một tên miền đã xác minh sang nhà cung cấp định danh (IdP) riêng, SAML 2.0 hoặc OpenID Connect. Người
dùng của tên miền đó đăng nhập ở IdP ấy rồi quay về BlueID; sản phẩm **không làm gì khác**: vẫn chỉ nói chuyện với BlueID, nhận
thẻ BlueID, `sub` là người dùng BlueID (không phải định danh ở IdP).

| Điều sản phẩm thấy | Giá trị |
|---|---|
| `amr` của phiên liên kết | `["fed"]`; `["fed", "mfa"]` khi tổ chức tin MFA của IdP và IdP báo đã dùng nhiều yếu tố; IdP không đủ mà chính sách/`acr_values` đòi MFA → người dùng làm thêm bước hai của BlueID, `amr` gộp (ví dụ `["fed", "otp", "mfa"]`) |
| `acr` | Như mục 5.3.1: `fed` một mình là `urn:blueid:acr:1fa`; có `mfa` là `urn:blueid:acr:mfa` |
| Người dùng tạo lúc đăng nhập lần đầu (JIT) | `source` = `JIT` (đã có trong enum từ 1.0); sự kiện `user.created` như mọi người dùng mới |
| Mật khẩu BlueID của tên miền đã liên kết | Không dùng được nữa (kể cả mật khẩu cũ) |

API quản trị mới (quyền `policies.read` để đọc, `tenant.domains.write` để sửa): `GET /admin/v1/federation` (các IdP và địa chỉ cần
khai ở IdP: `oidcRedirectUri`, `samlEntityId`, `samlAcsUrl`; (1.21) `samlSloUrl`, `samlCertificates`), `POST /admin/v1/federation/providers`, `PUT|DELETE
/admin/v1/federation/providers/{id}`, `PUT /admin/v1/federation/domains/{domainId}` với `{ "providerId": … | null }`. Bí mật
của máy khách OIDC chỉ ghi, không bao giờ đọc lại (`hasClientSecret`).

(1.21) IdP SAML: `sloUrl` và `signAuthnRequests` (lấy từ `SingleLogoutService` HTTP-Redirect và `WantAuthnRequestsSigned` của metadata,
hoặc đặt tay; `sloUrl: ""` tắt SLO). BlueID có **một** chứng chỉ SP cho cả hệ thống (trong metadata SP `/federation/saml/metadata`,
dùng ký AuthnRequest/LogoutRequest và nhận Assertion mã hoá). Assertion mã hoá chỉ được giải mã **sau khi** chữ ký của Response được
kiểm (không thì `saml_encrypted_assertion_unsigned`); chỉ RSA-OAEP (không `rsa-1_5`), AES-GCM/CBC. SLO ở `/federation/saml/slo`:
LogoutRequest của IdP phải ký bằng chứng chỉ của IdP đó → các phiên BlueID đến từ IdP với NameID (+ SessionIndex) đó kết thúc, BlueID
đăng xuất các ứng dụng SAML của các phiên ấy rồi trả LogoutResponse có ký về IdP. Sản phẩm không làm gì khác: phiên kết thúc như mọi
lần đăng xuất (đăng xuất kênh sau OIDC tới sản phẩm).

| **Bị từ chối** (có phép thử âm) | Mã lỗi |
|---|---|
| Implicit (`response_type=token`, `id_token`, `id_token token`) | `unsupported_response_type` |
| Hybrid trả thẻ ở front-channel | `unsupported_response_type` |
| ROPC (`grant_type=password`) | `unsupported_grant_type` |
| Thiếu PKCE, PKCE `plain` | `invalid_request` |
| Redirect URI không khớp **chính xác** từng ký tự | Không chuyển hướng; trang lỗi của BlueID |
| Dùng lại mã uỷ quyền | `invalid_grant` + thu hồi mọi thẻ đã cấp từ mã đó |

Chữ ký `private_key_jwt`: `RS256`, `PS256`, `ES256`; tiêu đề **`typ: client-authentication+jwt`**
(draft-ietf-oauth-rfc7523bis; assertion `typ: JWT` bị từ chối); `aud` của assertion là **issuer** (cũng chấp nhận URL token
endpoint trong v1); `jti` dùng **một lần** (dùng lại → `invalid_client`) trong thời hạn `exp` (tối đa 5 phút).

### 4.6. Truy cập bên ngoài và kết nối trực tiếp (1.26)

Yêu cầu R6 của BlueChat (`docs/00` D63), cùng ý như *external access* và *B2B direct connect* của Teams: người của hai tổ chức làm việc với
nhau **bằng tài khoản của chính mình** (không thành khách).

- Cài đặt liên tenant (mục 4.1) có thêm bốn giá trị: `externalAccessInbound`, `externalAccessOutbound` (trò chuyện, gọi với người tổ chức khác),
  `directConnectInbound`, `directConnectOutbound` (kênh chia sẻ liên tenant). `PUT /admin/v1/policies/cross-tenant` nhận chúng (tuỳ chọn; không
  gửi = giữ nguyên); `GET` trả chúng ở `default` (luôn `true`/`false`) và ở từng đối tác (`null` = theo `default`). **Chưa đặt = tắt.**
  Cho tất cả: bật ở `default`. Danh sách cho phép: `default` tắt, bật ở dòng của từng đối tác (`partnerDomain` hoặc `partnerTenantId`). Danh sách
  chặn: `default` bật, tắt ở dòng của đối tác. Đổi chỉ cài đặt khách vẫn giữ nguyên bốn giá trị này.
- Hai bên phải cùng cho: `outbound` của A với B = A cho người mình ra **và** B cho người của A vào; `inbound` ngược lại.
- Sản phẩm đọc (thẻ ứng dụng `directory.read.all`, kể cả `tenant=<tid>` của mục 3.4, hoặc thẻ uỷ quyền đọc danh bạ):
  `GET /directory/v1/crossTenantAccess/{đối tác}` (mã tenant hoặc tên miền đã xác minh) → `{ "partnerTenantId", "partnerName",
  "externalAccess": { "outbound", "inbound" }, "directConnect": { "outbound", "inbound" } }`. Đối tác không có → 404 `partner_not_found`;
  chính tenant → 400 `partner_is_self`; một trong hai tenant không hoạt động → mọi giá trị `false`.
- Tìm người tổ chức khác theo e-mail: `GET /directory/v1/external/users/by-address?address=` → `{ "id", "tenantId", "displayName", "mail",
  "userPrincipalName", "accountType": "MEMBER", "access": { như trên } }` — chỉ khi `externalAccess.outbound` hoặc `directConnect.outbound` là
  `true` (không thì 403 `cross_tenant_blocked`, trước khi tìm ai); chỉ thành viên đang hoạt động (không khách, không tài khoản tài nguyên),
  không có → 404 `user_not_found`.
- Thẻ của người tổ chức B gửi tới sản phẩm (đa tenant) được kiểm **như mọi thẻ** (mục 5.2): cùng issuer, `aud` = sản phẩm, `tid` = B. Sản phẩm
  **PHẢI** kiểm thêm cặp (tenant của mình, B) bằng API trên trước khi cho hai người gặp nhau, và đọc lại khi nhận
  `tenant.cross_tenant_changed` (mục 7.2) cho mọi cặp có tenant của sự kiện (và `partnerTenantId` nếu có).

---

## 5. Thẻ (tokens)

### 5.1. Chung

- JWT ký `RS256` (mặc định) hoặc `ES256`; tiêu đề `kid` trỏ tới JWKS. **Không** có thẻ ký `HS*`, **không** `alg: none`.
  (1.5) Thuật toán chọn **theo ứng dụng** khi đăng ký (mặc định RS256); JWKS luôn có cả khoá RSA và EC (P-256), sản phẩm
  phải nhận cả hai. Logout token và SET luôn RS256. (1.19) Ứng dụng của sản phẩm Blue (`BID_PRODUCT_CLIENTS_FILE`, kể cả máy
  khách công khai) mặc định **ES256** (khai `"tokenSigningAlgorithm": "RS256"` để giữ RS256); ứng dụng do tenant đăng ký vẫn mặc
  định RS256 (OIDC Core 3.1.3.7).
- Access token theo **RFC 9068**: tiêu đề `typ: at+jwt`. ID token: `typ: JWT`. Logout token: `typ: logout+jwt`.
  SET: `typ: secevent+jwt`.
- Khoá ký xoay định kỳ (90 ngày): khoá kế tiếp công bố trong JWKS **≥ 48 giờ** trước khi dùng; khoá cũ ở lại JWKS tới
  khi mọi thẻ nó ký đã hết hạn. Sản phẩm **NÊN** đệm JWKS ≤ 24 giờ và **PHẢI** tải lại JWKS khi gặp `kid` lạ (tối đa
  một lần mỗi 5 phút để không bị lợi dụng).

### 5.2. Kiểm access token ở sản phẩm (bắt buộc)

1. `alg` ∈ {`RS256`, `ES256`}; `typ` = `at+jwt`; chữ ký hợp lệ theo khoá `kid` trong JWKS.
2. `iss` = issuer đã cấu hình (so khớp nguyên chuỗi).
3. `aud` chứa identifier của sản phẩm.
4. `exp`, `nbf` với độ lệch đồng hồ tối đa **60 giây**.
5. `tid`: tenant phải đang hoạt động ở phía sản phẩm (sản phẩm biết qua sự kiện `tenant.*`).
6. Người dùng/phiên không nằm trong danh sách thu hồi đã nhận qua sự kiện (mục 7.5).
7. Quyền: `scp` (thẻ người dùng) hoặc `roles` (thẻ ứng dụng) theo yêu cầu của endpoint; giấy phép theo `lic`.

Gói `BlueID.AspNetCore` làm sẵn cả 7 bước (mục 11).

### 5.3. Claims

| Claim | ID token | Access token | Kiểu | Ý nghĩa |
|---|---|---|---|---|
| `iss` | ✓ | ✓ | string | Issuer |
| `aud` | ✓ (`client_id`) | ✓ (identifier tài nguyên) | string | Đích |
| `exp`, `iat`, `nbf` | ✓ | ✓ | number (giây Unix) | |
| `jti` | ✓ | ✓ | string | Mã thẻ, duy nhất |
| `sub` | ✓ | ✓ | string | Mã người dùng **ổn định vĩnh viễn**, không đổi khi đổi tên/địa chỉ, không tái sử dụng; với thẻ ứng dụng là mã service principal |
| `tid` | ✓ | ✓ | string | Tenant nơi phiên đăng nhập diễn ra (với khách mời: tenant **mời**, nơi họ đang làm việc) |
| `home_tid` | khách | khách | string | Tenant gốc của khách mời; (1.87) cũng có khi `acct = partner` |
| `acct` | ✓ | ✓ | `member` \| `guest` \| (1.87) `partner` | Chỉ thẻ của người dùng (thẻ ứng dụng `idtyp = app` không có). (1.87) `partner` = người của đối tác đang quản trị tổ chức này (mục 8.7 "Quan hệ đối tác"); **chỉ** có trong thẻ cấp cho BlueAdmin, sản phẩm khác không bao giờ nhận |
| `bid_partner` | (1.87) `partner` | (1.87) `partner` | object | `{ "id": "<mã quan hệ>", "tid": "<tổ chức đối tác>", "name": "<tên đối tác>", "sub": "<sub của người đó ở tổ chức đối tác>" }`. `sub` của thẻ là mã riêng trong tổ chức khách |
| `idtyp` | — | ✓ | `user` \| `app` | |
| `app_displayname` | — | (1.37) thẻ `idtyp = app` | string | Tên đã đăng ký của ứng dụng lúc cấp thẻ (R8 của BlueChat), để sản phẩm **hiện** ai đã làm thay đổi. Chỉ là nhãn: tên do tổ chức đăng ký tự đặt, có thể trùng hay đổi — nhận diện và phân quyền luôn theo `sub`/`client_id` và `roles`. Thẻ người dùng không có |
| `department`, `job_title`, `employee_id`, `office_location`, `bid_ext` | (1.41) tuỳ chọn | — | string; `bid_ext` object | Chỉ khi tổ chức chọn cho **ứng dụng của chính tổ chức** (`PUT /admin/v1/applications/{id}/optional-claims`, docs/00 D108), người đăng nhập thuộc tổ chức đó và có phạm vi `profile`; trường trống thì không có. `bid_ext` = `{ "<tên>": giá trị }` các thuộc tính mở rộng đã chọn (mục 8.3, kiểu như trong danh bạ). Ứng dụng của Blue (first-party) không bao giờ nhận; access token không có |
| `sid` | ✓ | ✓ (thẻ người dùng) | string | Mã phiên đăng nhập BlueID (Back-Channel Logout, sự kiện) |
| `auth_time` | ✓ | ✓ | number | Lúc xác thực |
| `amr` | ✓ | ✓ | string[] | RFC 8176: `pwd`, `otp`, `hwk` (khoá phần cứng/passkey), `swk`, `mfa`, `fed` (qua IdP của khách), `user` (UV); (1.18) `support` (phiên hỗ trợ, xem `act`). (1.18, sửa) `amr`, `roles`, `lic`, `groups`, `xms_cc` **luôn** là mảng JSON, kể cả một phần tử — trước đó một giá trị bị ghi thành chuỗi (BUG-056); bên nhận cũ đọc được cả hai nên **NÊN** chấp nhận cả hai tới bản lớn kế |
| `acr` | ✓ | ✓ | string | `urn:blueid:acr:1fa`, `urn:blueid:acr:mfa`, `urn:blueid:acr:phr` (chống lừa đảo: passkey) |
| `nonce` | ✓ (khi có) | — | string | |
| `azp`, `client_id` | `azp` | `client_id` | string | Ứng dụng đã xin thẻ |
| `scp` | — | thẻ người dùng | string (cách nhau dấu cách) | Phạm vi đã cấp, chỉ của tài nguyên `aud` |
| `scope` | — | ✓ | string (cách nhau dấu cách) | RFC 9068: mọi phạm vi đã cấp (cả phạm vi OIDC) — thêm ở 1.1 |
| `bid_admin_roles` | ✓ (1.22) | ✓ (1.22, mọi tài nguyên) | string[] | Mã vai trò quản trị BlueID **toàn tenant** của người dùng (vd. `GLOBAL_ADMIN`, `USER_ADMIN`; (1.27) vai trò quản trị sản phẩm `MAIL_ADMIN`, `CHAT_ADMIN`, `DRIVE_ADMIN`, `OFFICE_ADMIN`, mục 3.1; danh sách và mô tả: `GET /admin/v1/admin-roles`, mục 8.7). Vai trò giới hạn theo đơn vị tổ chức **không** có ở đây ((1.42, B-32) đọc chúng bằng `GET /admin/v1/me/admin-access`, mục 8.7). Không có vai trò → không có claim. Mã lạ: bỏ qua (mục 1 quy tắc 2). (1.23, ghi rõ) Có cả trong ID token của lần đăng nhập không xin `resource`; người điều hành nền tảng (tenant nền tảng) có `PLATFORM_ADMIN` (B-07); vai trò quản trị gán cho **người**; (1.86) hoặc cho nhóm tạo riêng cho việc đó, thì người trong nhóm có vai trò ở đây như gán thẳng (mục 8.7 "Nhóm giữ vai trò quản trị"). (1.85, ghi rõ, BUG-216) Vai trò tổ chức tự tạo (`CUSTOM_…`) và vai trò kích hoạt đã hết hạn **không** có ở đây. Danh sách đổi giữa hai lần làm mới thẻ: sự kiện `user.admin_roles_changed` (mục 7.2) |
| `roles` | ✓ (vai trò của ứng dụng đăng nhập) | ✓ | string[] | Vai trò ứng dụng **của chính tài nguyên `aud`** đã gán cho người dùng/ứng dụng (trực tiếp hoặc qua nhóm) |
| `lic` | — | ✓ | string[] | Giấy phép của tài nguyên `aud` đã gán cho người dùng, ví dụ `["mail.standard"]`. (1.29) Tenant bật tự cấp giấy phép (mục 8.7): thẻ đầu tiên của người chưa có giấy phép của tài nguyên này có thể đã mang SKU vừa được tự gán |
| `plans` | — | ✓ | string[] | (1.54) Ứng dụng con đang bật của các SKU người dùng có (`servicePlans`, mục 3.1). **Vắng** = tài nguyên không khai ứng dụng con cho SKU nào người đó có; `[]` = tắt hết |
| `managed_device` | ✓ | ✓ | bool | (1.56) Trình duyệt đăng nhập có chạy trên thiết bị của tổ chức không (dưới bảng 8.7 "Thiết bị của tổ chức"). **Vắng = không biết**, khác với `false`; sản phẩm hạn chế thiết bị lạ thì coi vắng như `false` |
| `groups` | theo `groupClaims` | theo `groupClaims` | string[] | Mã nhóm (bắc cầu qua nhóm lồng); chỉ khi tài nguyên bật |
| `hasgroups` | | | `true` | Thay cho `groups` khi quá **200** nhóm: sản phẩm gọi `GET /directory/v1/users/{sub}/transitiveMemberOf` |
| `act` | (1.18) phiên hỗ trợ | sau Token Exchange; (1.18) phiên hỗ trợ | object | (1.5) `{ "sub": "<mã ứng dụng của sản phẩm gọi>", "client_id": "<client_id của nó>" }` — sản phẩm đang hành động thay người dùng (RFC 8693 §4.1, mục 9). (1.18) **Phiên hỗ trợ**: `{ "sub": "<mã người điều hành nền tảng>", "bid_support": true }` và `amr = ["support"]` — người điều hành BlueID đang đăng nhập thay người dùng, có thời hạn, có lý do, đã báo quản trị viên tenant. Sản phẩm **NÊN** hiện điều đó và **CÓ THỂ** từ chối thao tác nhạy cảm. Thẻ đổi (Token Exchange) từ phiên hỗ trợ: `{ sub, client_id, act: { sub: <người điều hành>, bid_support: true } }` (RFC 8693 §4.1, BUG-065) |
| `xms_cc` | — | ✓ (khi máy khách khai báo) | string[] | `["cp1"]`: máy khách hỗ trợ thách thức lại (mục 7.6). Máy khách khai bằng tham số `claims={"access_token":{"xms_cc":{"values":["cp1"]}}}` |
| `name` | `profile` | `profile` | string | Tên hiển thị (`display_name`) |
| `given_name`, `family_name` | `profile`, khi có | `profile`, khi có (1.17, ghi rõ) | string | Không bắt buộc, không giả định thứ tự |
| `preferred_username` | `profile` | `profile` | string | Tên đăng nhập (UPN, dạng email) — **có thể đổi**, không dùng làm khoá |
| `email`, `email_verified` | `email` | `email` | string, bool | Địa chỉ chính |
| `locale` | `profile` / `bid.locale` | `profile` / `bid.locale` | string BCP 47 | Ví dụ `vi`, `en-GB` |
| `zoneinfo` | như trên | như trên | string IANA | Ví dụ `Asia/Ho_Chi_Minh` |
| `hour_cycle` | như trên | như trên | `h12` \| `h23` | Cài đặt 12/24 giờ chung cho mọi sản phẩm |
| `ver` | ✓ (1.17, ghi rõ) | ✓ | `"1.0"` | Phiên bản hợp đồng claims của thẻ |

Claim có tiền tố `oi_` (ví dụ `oi_prst`, `oi_au_id`, `oi_tkn_id`) là dữ liệu nội bộ của máy chủ cấp thẻ: sản phẩm **KHÔNG
ĐƯỢC** dựa vào chúng (có thể đổi hoặc biến mất bất cứ lúc nào, mục 1 quy tắc 1). Ngoài `scp`, access token còn có `scope` theo
RFC 9068 (mọi phạm vi được cấp, kể cả `openid`…); sản phẩm dùng `scp` hay `scope` đều được.

Ví dụ access token của BlueMail (đã giải mã):

```json
{ "typ": "at+jwt", "alg": "RS256", "kid": "2026-11-a" }
{
  "iss": "https://id.example.com", "aud": "https://api.mail.example.com",
  "exp": 1795000900, "iat": 1795000000, "nbf": 1795000000, "jti": "b3c2…",
  "sub": "6f1c2a7e-6c0e-4b0e-9a55-0c1c8f3d2b11", "tid": "0b9f3c1e-…", "acct": "member", "idtyp": "user",
  "sid": "e4a1…", "auth_time": 1794999990, "amr": ["pwd", "otp", "mfa"], "acr": "urn:blueid:acr:mfa",
  "client_id": "bluemail-web", "scp": "mail.read mail.send", "roles": ["Mail.Admin"], "lic": ["mail.standard"],
  "name": "Nguyễn Thị Lan", "preferred_username": "lan@acme.vn", "email": "lan@acme.vn",
  "locale": "vi", "zoneinfo": "Asia/Ho_Chi_Minh", "hour_cycle": "h23", "ver": "1.0"
}
```

#### 5.3.1. Mức đảm bảo: `amr`, `acr`, `acr_values` (thêm ở 1.2)

`amr` liệt kê **mọi** cách người dùng đã chứng minh trong lần đăng nhập của phiên (RFC 8176):

| Cách đăng nhập | `amr` | `acr` |
|---|---|---|
| Chỉ mật khẩu | `["pwd"]` | `urn:blueid:acr:1fa` |
| Mật khẩu + mã ứng dụng xác thực (TOTP), mã qua thư hoặc mã khôi phục | `["pwd", "otp", "mfa"]` | `urn:blueid:acr:mfa` |
| Mật khẩu + passkey/khoá bảo mật | `["pwd", "hwk", "mfa"]` (+ `"user"` khi khoá xác minh người dùng) | `urn:blueid:acr:phr` |
| Passkey không mật khẩu (luôn có xác minh người dùng) | `["hwk", "user", "mfa"]` | `urn:blueid:acr:phr` |
| (1.40) Mã truy cập tạm do quản trị viên cấp (docs/00 D91) | `["tap", "mfa"]` | `urn:blueid:acr:mfa` |
| (1.42) Chứng chỉ người dùng (thẻ thông minh, chứng chỉ cài sẵn; docs/00 D117) | `["swk"]`; `["swk", "mfa"]` khi tổ chức tính chứng chỉ là hai yếu tố; có bước hai thì gộp (`["swk", "otp", "mfa"]`) | `1fa`; `mfa` khi có `mfa`; `phr` khi có thêm `hwk` |

- Thứ bậc: `phr` ⊃ `mfa` ⊃ `1fa`. Discovery liệt kê cả ba trong `acr_values_supported`.
- Ứng dụng cần mức cao hơn gửi `acr_values=urn:blueid:acr:mfa` (hoặc `…:phr`) ở `/connect/authorize`. Phiên hiện có thấp
  hơn mức đó → BlueID cho người dùng đăng nhập lại ở mức ấy (người chưa có phương thức thứ hai sẽ đăng ký ngay); `prompt=none`
  → `login_required`. `acr_values` là danh sách **theo thứ tự ưu tiên** (OIDC Core 3.1.2.1): giá trị BlueID **đầu tiên**
  quyết định (giá trị lạ bị bỏ qua); `1fa` đứng đầu nghĩa là phiên nào cũng được.
- `acr_values` là **yêu cầu, không phải bảo đảm**: thẻ luôn mang `acr` **thật sự đạt được** (ví dụ người dùng bỏ ngang và
  đăng nhập lại chỉ bằng mật khẩu). Ứng dụng cần mức đảm bảo **PHẢI** tự kiểm `acr` trong id token/access token.
- "Nhớ thiết bị này" (chính sách tenant) bỏ qua bước hai ở lần đăng nhập sau trên cùng trình duyệt: phiên đó có `amr` =
  `["pwd"]`, `acr` = `1fa` — đúng sự thật; ứng dụng cần `mfa` vẫn nhận được nhờ `acr_values`.

### 5.4. Thời hạn mặc định (cấu hình theo tenant và theo tài nguyên)

| Thẻ | Mặc định | Giới hạn cấu hình |
|---|---|---|
| Access token | 15 phút | 5–60 phút |
| ID token | 15 phút | |
| Refresh token | hết hạn sau **14 ngày không dùng**, tối đa **90 ngày** từ lần đăng nhập | 1–90 ngày |
| Mã uỷ quyền | 60 giây, dùng một lần | |
| Mã thiết bị | 10 phút | |
| Phiên trình duyệt BlueID | theo chính sách truy cập (mặc định 14 ngày trượt) | |

Cấu hình (1.17): tenant — `GET|PUT /admin/v1/policies/tokens` `{ "accessTokenMinutes": 5–60|null, "refreshTokenDays": 1–90|null }`
(quyền `policies.read`/`policies.write`; `null` = mặc định; ngoài giới hạn → 400 `policy_value_out_of_range`); tài nguyên — người
vận hành khai cùng hai trường cho sản phẩm trong `BID_PRODUCT_CLIENTS_FILE` (D36). Khi cả hai có giá trị, **giá trị ngắn hơn** được
dùng. (1.19) Tài nguyên có thể khai thêm `publicClientRefreshTokenDays` (1–90) trên ứng dụng bí mật của sản phẩm: thời hạn refresh
token cấp cho **máy khách công khai** của sản phẩm (desktop, di động) thay cho `refreshTokenDays` của tài nguyên; giá trị của tenant
vẫn thắng khi ngắn hơn, mốc 90 ngày từ lần đăng nhập vẫn giữ. Đọc lại ở mỗi lần cấp thẻ (kể cả làm mới). Thẻ ứng dụng (client credentials) theo tenant của ứng dụng (1.19: với `tenant`, theo tenant đó — mục 3.4); thẻ đổi (mục 9) không
quá 15 phút và không quá thẻ gốc. Sản phẩm **KHÔNG ĐƯỢC** giả định thời hạn cố định: đọc `expires_in`/`exp`.

Đổi mật khẩu, khoá tài khoản, thu hồi phiên, xoá người dùng → **mọi refresh token và phiên** của người đó mất hiệu lực
ngay; access token đang cầm bị sản phẩm từ chối qua sự kiện (mục 7).

---

## 6. Đăng xuất

- **RP-Initiated Logout 1.0**: `GET/POST /connect/logout?id_token_hint=…&post_logout_redirect_uri=…&state=…`;
  `post_logout_redirect_uri` phải khớp chính xác danh sách đã đăng ký. (1.18, BUG-107) Không có `id_token_hint` hợp lệ → BlueID không
  kết thúc gì mà đưa người dùng tới trang đăng xuất của BlueID để xác nhận; sản phẩm **NÊN** luôn gửi `id_token_hint`.
- **Back-Channel Logout 1.0**: khi phiên BlueID kết thúc (người dùng đăng xuất, quản trị viên thu hồi, khoá tài khoản),
  BlueID `POST` `logout_token` (form `application/x-www-form-urlencoded`) tới `backchannel_logout_uri` của **mọi ứng dụng
  đã dùng phiên đó**. Logout token có `iss`, `aud` (= `client_id`), `iat`, `exp` (2 phút), `jti`, `sub`, `sid`, `tid`,
  `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`, **không** có `nonce`. Ứng dụng trả `200`; lỗi
  hoặc quá 5 giây → thử lại theo lịch ở mục 7.3 (`5xx`, `408`, `429`, hết thời gian, lỗi mạng; các `4xx` khác không thử lại).
`backchannel_logout_session_required = true`.

---

## 7. Sự kiện (Security Event Token) và thu hồi liên tục

### 7.1. Định dạng SET (RFC 8417)

```json
{ "typ": "secevent+jwt", "alg": "RS256", "kid": "2026-11-a" }
{
  "iss": "https://id.example.com",
  "aud": "https://api.mail.example.com",
  "iat": 1795000000,
  "jti": "0c5d9f0a-…",
  "toe": 1794999999,
  "txn": "8a2b…",
  "sub_id": { "format": "opaque", "id": "6f1c2a7e-…" },
  "tid": "0b9f3c1e-…",
  "bid_subject_type": "user",
  "bid_seq": 42,
  "events": {
    "urn:blueid:event:user.disabled:v1": { "reason": "admin_action", "actor": { "type": "user", "id": "…" } }
  }
}
```

- **Một SET mang đúng một sự kiện** (một khoá trong `events`).
- `jti`: duy nhất; bên nhận **PHẢI** chống trùng theo `jti` (giữ ít nhất 7 ngày).
- `bid_seq`: số thứ tự **tăng dần trong từng đối tượng** (`bid_subject_type` + `sub_id.id`), bắt đầu từ 1, không lặp,
  có thể có khoảng trống. Bên nhận **PHẢI** bỏ qua sự kiện có `bid_seq` nhỏ hơn hoặc bằng số đã xử lý của đối tượng đó.
- `toe`: lúc sự kiện xảy ra; `txn`: mã giao dịch (nhiều sự kiện từ cùng một thao tác có cùng `txn`).
- Sự kiện chỉ gửi cho tài nguyên **liên quan**: tài nguyên đã bật sự kiện, có `eventTypes` khớp, và là sản phẩm của nền tảng
  (nhận sự kiện của **mọi** tenant, PROMPT 2.4) hoặc tài nguyên của chính tenant đó. Sản phẩm **PHẢI** bỏ qua sự kiện của tenant
  mà nó không phục vụ (mục 1). `eventTypes` rỗng = mọi loại; một giá trị là tên loại (`user.disabled`) hoặc mẫu tiền tố theo
  đoạn (`user.*` khớp `user.disabled`, `user.credentials_changed`…; `use.*` không khớp `user.…`).

### 7.2. Loại sự kiện v1

Định danh: `urn:blueid:event:<loại>:v1`. Payload chỉ chứa **thứ đã đổi** và ngữ cảnh tối thiểu; sản phẩm cần đầy đủ thì
gọi API danh bạ.

| Loại | `bid_subject_type` | Payload |
|---|---|---|
| `user.created` | user | `{ "upn", "mail", "displayName", "accountType", "source" }` — (1.17, ghi rõ) giá trị **chữ thường** trong sự kiện: `accountType` `member \| guest \| resource` (`resource` từ 1.19), `source` `local \| scim \| ldap_sync \| jit` (API mục 8.3 dùng chữ hoa). (1.19) Tài khoản tài nguyên có thêm `"resourceKind"`: `shared_mailbox \| room \| equipment` |
| `user.updated` | user | `{ "changed": ["displayName", "mail", …] }` (tên trường của đối tượng User mục 8.3) |
| `user.disabled` | user | `{ "reason": "admin_action \| policy \| tenant_suspended \| sync" }` — **thu hồi ngay** |
| `user.enabled` | user | `{}` |
| `user.deleted` | user | `{ "restoreUntil": "2026-12-25T00:00:00Z", "permanent": false }` — xoá mềm thì `permanent=false`; xoá hẳn gửi lần nữa với `permanent=true` |
| `user.restored` | user | `{}` |
| `user.converted` | user | (1.24) `{ "accountType": "resource", "resourceKind": "shared_mailbox", "previousAccountType": "member" }` — người (thường là người nghỉ việc) **thành hộp thư dùng chung**, giữ nguyên `sub` và mọi địa chỉ (mục 8.6). **Không phải xoá người**: sản phẩm giữ dữ liệu (hộp thư…) và coi đối tượng là tài khoản tài nguyên từ đây. Đi sau nó, cùng giao dịch: `user.sessions_revoked` (`reason = user_converted`), `user.credentials_changed` (mật khẩu ứng dụng), `role.assignment_changed`, `user.license_changed` — sản phẩm chưa biết `user.converted` vẫn thu hồi ngay |
| `user.sessions_revoked` | user | `{ "reason": "admin_action \| user_action \| password_reset \| refresh_token_reuse \| risk", "sessionIds": ["…"] \| null }` — `null` = mọi phiên. (1.17, ghi rõ) Phiên **khách** kết thúc theo phiên gốc mang lý do của phiên gốc: `user_disabled`, `user_deleted`, `password_changed`, `mfa_reset`, `tenant_suspended`; (1.24) `user_converted` — người thành hộp thư dùng chung (cả phiên của chính họ). (1.87) `partner_access_ended`: quyền của người đối tác hết (gỡ vai trò, gỡ người, kết thúc, hết hạn), `sessionIds` chỉ gồm phiên của họ ở tổ chức khách |
| `user.credentials_changed` | user | `{ "kind": "password \| mfa_added \| mfa_removed \| app_password_revoked", "appPasswordId"?: "…" }` |
| `user.admin_roles_changed` | user | (1.85) `{ "adminRoles": ["USER_ADMIN"] }` — vai trò quản trị của người này vừa đổi (gán, gỡ, kích hoạt, hết hạn); danh sách là **toàn bộ** vai trò còn lại, đúng như claim `bid_admin_roles` sẽ ghi lúc này (mục 5.3), rỗng = không còn. Sản phẩm giữ vai trò trong phiên **NÊN** thay bằng danh sách này ngay. Vai trò theo đơn vị hoặc tự tạo đổi thì sự kiện cũng tới dù danh sách không đổi: hỏi lại `GET /admin/v1/me/admin-access` (mục 8.7) (1.87) Cũng phát cho người của đối tác, `tid` là tổ chức **khách**, `sub` là mã của họ ở đó |
| `user.license_changed` | user | `{ "added": ["mail.standard"], "removed": [] }` — chỉ SKU của tài nguyên nhận |
| | | (1.54) Tài nguyên có khai `servicePlans`: thêm `"plans": ["mail.webmail"]` — các ứng dụng con **đang bật** sau thay đổi. Chỉ đổi ứng dụng con thì `added` và `removed` đều rỗng |
| `group.created` | group | `{ "name", "type", "mail" }`; (1.84) thêm `"visibility"`, `"allowGuests"` (null trừ nhóm cộng tác) |
| `group.updated` | group | `{ "changed": [...] }` |
| `group.deleted` | group | `{}`; (1.25) `{ "restoreUntil": "…", "permanent": false }` — xoá có thể khôi phục trong 30 ngày (mục 8.7); hết hạn hoặc quản trị viên xoá hẳn: gửi lần nữa với `restoreUntil = null`, `permanent = true`; (1.28) nhóm bị xoá vì hết hạn dùng có thêm `"reason": "expired"` |
| `group.restored` | group | (1.25) `{}` — nhóm đã xoá được khôi phục, cùng `id`; theo sau là `group.membership_changed` (thành viên trở lại, và ở nhóm cha), `role.assignment_changed`, `user.license_changed` khi có |
| `group.expiring` | group | (1.28) `{ "expiresAt": "…", "daysLeft": 30 }` — nhóm sắp hết hạn theo chính sách hạn dùng nhóm (mục 8.7); gửi khi còn 30, 15 và 1 ngày (mỗi mốc một lần cho mỗi ngày hết hạn). Hết hạn mà chưa gia hạn: `group.deleted` với `"reason": "expired"` (xoá mềm, khôi phục được 30 ngày) |
| `group.renewed` | group | (1.28) `{ "expiresAt": "…" \| null }` — nhóm được gia hạn (chủ sở hữu, quản trị viên hoặc sản phẩm thay mặt họ); `null` = nhóm hiện không thuộc diện hết hạn |
| `group.membership_changed` | group | `{ "added": [{ "type": "user\|group", "id" }], "removed": [...] }` (trực tiếp; nhóm lồng sản phẩm tự tính hoặc gọi API) |
| `tenant.suspended` | tenant | `{ "reason" }` — mọi người trong tenant coi như bị thu hồi |
| `tenant.resumed` | tenant | `{}` |
| `tenant.slug_changed` | tenant | (1.80) `{ "slug": "acme", "previousSlug": "acme-old" }` — tên ngắn của tổ chức đổi (mục 13.53); `tid` không đổi |
| `tenant.domain_verified` | tenant | `{ "domain": "acme.vn" }`; (1.21) thêm `"supportedServices": ["email"]` |
| `tenant.domain_updated` | tenant | (1.21) `{ "domain": "acme.vn", "supportedServices": [] }` — tên miền đã xác minh đổi dịch vụ nó mang (quản trị viên bật/tắt **Thư**, D53) |
| `tenant.domain_removed` | tenant | `{ "domain": "acme.vn" }` |
| `tenant.subscription_changed` | tenant | (1.19) `{ "sku", "live": true\|false, "seats", "validFrom", "validTo"\|null, "trial", "limits": { … } }` (`limits` từ 1.20, mục 3.1) — gói của tenant được tạo, gia hạn, đổi (số ghế, ngày) hoặc hết hạn; **chỉ** tới sản phẩm sở hữu SKU đó. `live = true` lần đầu ⇒ tenant bắt đầu dùng sản phẩm (khởi tạo không chờ người đăng nhập đầu tiên) |
| `org_unit.created`, `org_unit.updated` | org_unit | (1.19) `{ "id", "parentId"\|null, "name" }` — đơn vị tổ chức mới / đổi tên hoặc chuyển chỗ (cả cây đọc ở `GET /directory/v1/orgUnits`); người đổi đơn vị: `user.updated` với `changed` có `orgUnitId` |
| `org_unit.deleted` | org_unit | (1.19) `{ "id" }` |
| `tenant.deleted` | tenant | (1.18) `{ "deletedAt": "…" }` — tenant đã kết thúc (hết thời gian chờ sau khi người điều hành lên lịch xoá; trước đó tenant ở trạng thái tạm ngừng, đã có `tenant.suspended` với `reason = deletion_scheduled`). Sản phẩm **PHẢI** xoá mọi dữ liệu của tenant này; BlueID không gửi `user.deleted` cho từng người. Sự kiện cũ của tenant mất các trường cá nhân như mục 7.5a |
| `app.consent_revoked` | user hoặc tenant | `{ "clientId", "scopes": [...] }` — (1.6) phát khi người dùng gỡ quyền ở "Tài khoản của tôi" (subject = user) hoặc quản trị viên rút đồng ý cho cả tổ chức (subject = tenant); refresh token của ứng dụng cho những người đó thôi hiệu lực ngay |
| `tenant.cross_tenant_changed` | tenant | (1.26) `{ "partnerTenantId": "…" \| null }` — tenant đổi hoặc xoá cài đặt liên tenant (khách, truy cập bên ngoài, kết nối trực tiếp — mục 4.1, 4.6); `null` = cài đặt mặc định (mọi đối tác có thể đổi). Sản phẩm đọc lại `/directory/v1/crossTenantAccess` cho các cặp có tenant này |
| `tenant.collaboration_groups_changed` | tenant | (1.89) `{ "guestsMayAccess": true\|false }` — tổ chức bật/tắt khách ở **mọi** nhóm cộng tác (mục 8.7 "Nhóm cộng tác"): đọc lại `guestAccess` của các nhóm đang giữ. Không có `group.updated` cho từng nhóm |
| `app.preauthorization_changed` | tenant | (1.26) `{ "applicationId", "clientId", "api": "api://…", "enabled", "preAuthorizedResources": ["https://api.chat…"] }` — ứng dụng của tenant đổi API của nó hoặc danh sách sản phẩm được uỷ quyền trước (mục 9.1); sản phẩm không còn trong danh sách bỏ thẻ tab đang giữ |
| `role.assignment_changed` | user \| group \| app | `{ "added": ["Mail.Admin"], "removed": [] }` (vai trò của tài nguyên nhận) |

`actor` (tuỳ chọn, mọi loại): `{ "type": "user \| app \| system", "id" }`.

### 7.3. Giao bằng đẩy (RFC 8935)

- `POST {eventEndpoint}`, `Content-Type: application/secevent+jwt`, thân là SET; `Authorization: Bearer <token>` nếu
  tài nguyên cấu hình `eventAuth.type = bearer`.
- Bên nhận **PHẢI** kiểm chữ ký (JWKS của BlueID), `iss`, `aud` = identifier của mình, rồi trả **`202 Accepted`** (cả khi
  trùng `jti`). Lỗi theo RFC 8935 §2.3: `400` + `{ "err": "invalid_request \| invalid_key \| invalid_issuer \|
  invalid_audience \| authentication_failed \| access_denied", "description": "…" }` — BlueID **không** thử lại lỗi 400,
  và (1.17, ghi rõ) cả `401`, `403`, `404` (cấu hình sai của bên nhận: ghi lỗi, báo quản trị viên nền tảng).
- `5xx`, `429`, hết thời gian (10 giây), lỗi mạng → thử lại: 1 s, 2 s, 4 s, … tối đa 10 phút một lần, trong 72 giờ;
  `Retry-After` được tôn trọng. Sau 72 giờ: sự kiện chuyển trạng thái `FAILED`, quản trị viên nền tảng được báo, sự kiện
  vẫn lấy được bằng kéo (mục 7.4) thêm 7 ngày.
- **Giao ít nhất một lần, theo thứ tự trong từng đối tượng**: sự kiện sau của cùng một đối tượng không được gửi trước
  khi sự kiện trước đã giao xong (hoặc `FAILED`). Đối tượng khác nhau gửi song song.
- Mục tiêu: từ lúc thao tác (ví dụ khoá tài khoản) tới lúc mọi tài nguyên nhận: **p95 < 5 giây**.
  Mục tiêu này tính cho **từng tài nguyên**: mỗi tài nguyên được giao trên một làn riêng, tài nguyên trả lời chậm hay không trả lời (chờ tới 10 giây rồi thử lại) chỉ làm chậm sự kiện của chính nó (ghi rõ 2026-12-12, R15 của BlueDrive, BUG-130; không đổi nghĩa — sản phẩm không cần kéo song song với đẩy để đạt 5 giây).

### 7.4. Giao bằng kéo (RFC 8936) — dự phòng

`POST /events/v1/poll` với `Authorization: Bearer <access token>` — thẻ client credentials (`private_key_jwt`) của
ứng dụng first-party **gắn với tài nguyên** (mục 3.1), `aud = {issuer}/directory`, phạm vi `events.poll` (1.4: ghi rõ
cách xác thực). Sự kiện trả về là của tài nguyên gắn với ứng dụng gọi. Thân JSON theo RFC 8936:
`{ "ack": ["jti…"], "setErrs": { "jti": { "err", "description" } }, "maxEvents": 100, "returnImmediately": false }` →
`{ "sets": { "jti": "<SET>" }, "moreAvailable": true }`. Kéo dài tối đa 30 giây khi không có sự kiện. Trả về sự kiện
chưa giao và sự kiện `FAILED` vì đẩy không tới được (trong 72 giờ + 7 ngày). Sự kiện đã `ack` ở kéo cũng được coi là đã giao cho đẩy,
và ngược lại; `setErrs` chuyển sự kiện sang `FAILED` và (1.18, BUG-100) **không trả lại nữa** — bên nhận đã đọc và từ chối nó, trả lại
sẽ chặn các sự kiện mới hơn. Ứng dụng không gắn tài nguyên nhận sự kiện → `403
{ "err": "access_denied" }`.

### 7.5. Bên nhận phải làm gì khi thu hồi

| Sự kiện | Sản phẩm PHẢI |
|---|---|
| `user.disabled`, `user.deleted`, `user.sessions_revoked` (sessionIds = null), `user.credentials_changed` (kind = password) | Từ chối mọi access token của `sub` có `iat` **≤ `toe`** của sự kiện; đóng kết nối đang mở (IMAP IDLE, WebSocket…) |
| `user.sessions_revoked` với `sessionIds` | Từ chối thẻ có `sid` trong danh sách |
| `tenant.suspended` | Từ chối mọi thẻ có `tid` này tới khi `tenant.resumed` |
| `tenant.deleted` | (1.18) Từ chối mọi thẻ có `tid` này, mãi mãi; xoá dữ liệu của tenant |
| `user.credentials_changed` (kind = app_password_revoked) | Đóng kết nối dùng mật khẩu ứng dụng đó |

Giữ mục "đã thu hồi" ít nhất bằng thời hạn access token tối đa (60 phút).

(1.69, ghi rõ) Sản phẩm có **phiên trình duyệt riêng** (cookie của BFF) PHẢI kết thúc cả phiên đó khi thu hồi, theo cùng bảng trên với `sub`,
`sid`, `tid` và `iat` của lần đăng nhập. Nếu làm bằng cách kiểm cookie với mục "đã thu hồi" thì mục đó PHẢI được giữ, qua cả khởi động lại,
ít nhất bằng thời gian một cookie không dùng tới vẫn còn hiệu lực (cookie 14 ngày → giữ hơn 14 ngày); không thì người bị vô hiệu hoá chỉ
cần chờ là vào lại được. Cách khác: xoá phiên phía máy chủ ngay khi nhận sự kiện.

### 7.5a. Người bị xoá vĩnh viễn (1.11)

Khi một người bị xoá vĩnh viễn (hết hạn khôi phục), sự kiện `user.deleted` cuối cùng vẫn tới sản phẩm như cũ; các sự kiện **cũ hơn**
của người đó còn chưa giao (hoặc kéo lại qua `/events/v1/poll`) không còn các trường dữ liệu cá nhân `upn`, `mail`,
`displayName` (của `user.created`); mọi trường khác giữ nguyên (`docs/00` D27). Sản phẩm xoá người đó khi nhận `user.deleted`.

### 7.6. Thách thức lại (tương tự Continuous Access Evaluation)

Khi sản phẩm từ chối một thẻ còn hạn vì thu hồi, trả `401` với:

```
WWW-Authenticate: Bearer error="insufficient_claims",
  error_description="token revoked: user_disabled",
  claims="eyJhY2Nlc3NfdG9rZW4iOnsibmJmIjp7ImVzc2VudGlhbCI6dHJ1ZSwgInZhbHVlIjoiMTc5NTAwMDAwMCJ9fX0"
```

`claims` là base64url của `{"access_token":{"nbf":{"essential":true,"value":"<toe>"}}}`. Máy khách có `xms_cc = cp1`
chuyển người dùng tới `/connect/authorize` với tham số `claims` đó (giải base64url), BlueID buộc đăng nhập lại.
Lý do (`error_description` sau dấu `:`): `user_disabled`, `user_deleted`, `sessions_revoked`, `password_changed`,
`tenant_suspended`, `policy`.

Ở BlueID (1.4, ghi rõ): phiên đăng nhập bắt đầu **trước** `value` của `nbf` thì không thoả yêu cầu → trang đăng nhập;
phiên bắt đầu sau → cấp mã ngay. `xms_cc` có `cp1` được giữ qua mọi lần làm mới của chuỗi refresh token đó. Phần khác
của tham số `claims` bị bỏ qua (OIDC Core 5.5); JSON hỏng cũng bị bỏ qua.

### 7.7. Tình trạng tenant ở sản phẩm (1.18)

Mỗi sản phẩm **PHẢI** có `GET {identifier của tài nguyên}/blueid/tenants/{tid}/status` để trang tenant của người điều hành nền tảng
hiện tình trạng ở từng sản phẩm (chưa có thì trang ghi "không báo").

- BlueID gọi kèm `Authorization: Bearer <JWT>`: ký bằng khoá của BlueID (JWKS ở discovery, như SET), `typ = blueid-status+jwt`,
  `iss` = issuer (có `/` cuối), `aud` = identifier của tài nguyên, `tid` = tenant được hỏi (phải trùng `{tid}` trên đường dẫn),
  `exp` − `iat` ≤ 2 phút, `jti`. Sai bất kỳ điều gì → `401`. Không có thẻ nào khác được chấp nhận ở endpoint này.
- Trả `200 { "provisioned": true|false, "activeUsers": n|null, "storageBytes": n|null }` — `provisioned`: sản phẩm đã khởi tạo
  tenant chưa; `null` = sản phẩm không đếm số đó. BlueID chờ tối đa 5 giây; mã khác 200, thân sai dạng, quá giờ → "không báo".
- Gói `BlueID.AspNetCore`: `app.MapBlueIdTenantStatus("/blueid/tenants/{tid}/status")` + một `IBlueIdTenantStatusProvider`
  (ứng dụng mẫu: `samples/SampleProduct`).
- (1.19) Ứng dụng bí mật của sản phẩm khai `tenantStatusBaseUrl` (mục 3.1) thì BlueID gọi `{tenantStatusBaseUrl}/blueid/tenants/{tid}/status`
  thay cho `{identifier}/…`; `aud` của JWT **vẫn là identifier**. Dùng khi identifier không trỏ tới máy chạy sản phẩm (dev).

---

## 8. API danh bạ `/directory/v1`

Xác thực: `Authorization: Bearer` access token với `aud = {issuer}/directory`. Dữ liệu luôn trong tenant `tid` của thẻ.

### 8.1. Khuôn trả lời (API riêng của BlueID; SCIM và OIDC theo chuẩn của chúng)

```json
{ "success": true, "data": { … }, "message": null, "errors": [] }
{ "success": false, "data": null, "message": "Người dùng không tồn tại.", "errors": [ { "code": "user_not_found", "field": null } ] }
```

- `message` đã dịch theo `Accept-Language` (chỉ để hiển thị); máy **PHẢI** dựa vào `errors[].code` (ổn định, mục 12).
- (1.29) Thân yêu cầu không đọc được (JSON hỏng, sai kiểu, `null` ở trường không nhận `null`): 400 `bad_request` như trước, nay mỗi trường
  sai một mục `{ "code": "bad_request", "field": "visibility" }` (đường dẫn JSON không có `$.`, vd. `naming.prefix`, `items[0].sku`); không
  xác định được trường thì một mục `field = null` như trước.
- Mã HTTP: 200/201/204, 400 (kiểm dữ liệu), 401, 403 (`insufficient_scope` / `forbidden`), 404, 409 (xung đột duy nhất,
  `If-Match` lệch), 412, 422, 429 (`Retry-After`), 5xx.
- Ngày giờ: ISO 8601 UTC có `Z`. Tên trường: camelCase.

### 8.2. Danh sách, lọc, chọn trường, phân trang

- `GET /directory/v1/users?filter=…&select=id,displayName,mail&orderBy=displayName&top=100&cursor=…`
- Trả `{ "items": [...], "nextCursor": "…" | null, "count"?: n }`; `count` chỉ khi `count=true`, đếm **cùng tập dòng**
  với danh sách.
- Phân trang bằng con trỏ mờ; thứ tự luôn có **`id` ở cuối** làm khoá phân xử nên không lặp/mất dòng.
- `filter`: biểu thức `attr op value` nối `and`/`or`, ngoặc; `op` ∈ `eq ne sw co gt ge lt le in`; chuỗi trong `"…"`.
  Thuộc tính lọc được ghi trong OpenAPI. Ví dụ: `department eq "Kế toán" and accountEnabled eq true`.
- `top` tối đa 999 (mặc định 100).
- (1.3) Thêm `not` và chữ không phân biệt hoa thường ở mọi phép so sánh chữ; `ne` khớp cả giá trị rỗng; `null` chỉ đi với
  `eq`/`ne`. `orderBy` ∈ `displayName` (mặc định), `userPrincipalName`. Thuộc tính lọc được:
  - User: `id`, `userPrincipalName`, `displayName`, `givenName`, `familyName`, `mail`, `jobTitle`, `department`, `office`,
    `employeeId`, `usageLocation`, `locale`, `externalId`, `managerId`, `orgUnitId`, `accountType`, `source`, `status`,
    `accountEnabled`, `createdAt`, `updatedAt`; (1.19) `resourceKind` (ví dụ `resourceKind eq "ROOM"`, `accountType eq "RESOURCE"`).
  - (1.59, D137) User: thuộc tính mở rộng của tổ chức, viết `extensions.<tên>` (`extensions.costCenter eq "CC-42"`, `extensions.level ge 3`,
    `extensions.contractor eq true`, `extensions.startDate lt "2026-01-01"`). Kiểu theo định nghĩa: chuỗi mọi phép; số nguyên và ngày `eq ne gt ge lt le in`;
    đúng/sai `eq ne in`; `null` = không có giá trị. Tên chưa định nghĩa → `filter_invalid`. Thuộc tính bảo mật (1.41) **không** lọc được.
  - Group: `id`, `displayName`, `mail`, `externalId`, `type`, `membership`, `visibility`, `source`, `createdAt`.
- Lỗi cú pháp/thuộc tính lạ: 400 `filter_invalid` (`message` nói lý do). Luật nhóm động dùng cùng ngôn ngữ, trừ `id` và ngày (`createdAt`, `updatedAt`); (1.59) dùng được `extensions.<tên>`. Thuộc tính
  đang có trong luật nhóm động thì không xoá được định nghĩa: 409 `extension_in_use`.

- (1.90, B-62) `GET /directory/v1/groups?hasOwner=false|true`: nhóm không có / có chủ (chủ đã xoá không tính). Cũng có ở `GET /admin/v1/groups`; với thẻ uỷ
  quyền nên dùng ở đó, vì `/directory/v1` chỉ cho thấy những nhóm người đó được thấy (8.4), nhóm riêng tư khác vắng mặt mà không báo.
  `GET /directory/v1/users?withoutLicense=<tài nguyên>` (vd. `https://api.mail.bluestar.com.vn`): người mà `licenses` không có SKU nào của tài nguyên
  đó, kể cả qua nhóm; gói hết hạn không tính là có; không gồm tài khoản tài nguyên. Kết hợp được với `filter`, phân trang và `count=true`. Tài nguyên
  không có hoặc không dùng giấy phép → 400 `license_resource_unknown` (field `withoutLicense`); `hasOwner` khác `true`/`false` → 400 `bad_request`.

### 8.3. Đối tượng

**User**

```json
{
  "id": "6f1c2a7e-…", "tenantId": "0b9f…", "userPrincipalName": "lan@acme.vn", "displayName": "Nguyễn Thị Lan",
  "givenName": "Lan", "familyName": "Nguyễn", "mail": "lan@acme.vn",
  "addresses": [ { "address": "lan@acme.vn", "type": "PRIMARY" }, { "address": "lan.nguyen@acme.vn", "type": "ALIAS" } ],
  "jobTitle": "Kế toán trưởng", "department": "Kế toán", "office": "HN-3", "mobilePhone": null, "businessPhone": null,
  "employeeId": "E000123", "managerId": "…", "orgUnitId": "…",
  "accountType": "MEMBER", "homeTenantId": null, "source": "LOCAL", "externalId": null,
  "status": "ACTIVE", "accountEnabled": true,
  "locale": "vi", "timeZone": "Asia/Ho_Chi_Minh", "hourCycle": "h23", "usageLocation": "VN",
  "licenses": ["mail.standard"], "photo": { "etag": "…" } ,
  "createdAt": "…", "updatedAt": "…", "lastSignInAt": "…", "deletedAt": null, "restoreUntil": null
}
```

`status` ∈ `ACTIVE`, `DISABLED`, `DELETED` (mở rộng được, mục 1). `source` ∈ `LOCAL`, `SCIM`, `LDAP_SYNC`, `JIT`.
`accountType` ∈ `MEMBER`, `GUEST`, `RESOURCE` (1.19). (1.19) Trường `resource`: `null` với người; với tài khoản tài nguyên
`{ "kind": "SHARED_MAILBOX" | "ROOM" | "EQUIPMENT", "capacity": 12 | null, "location": "HN-3, tầng 5" | null }` (mục 8.6).
(1.30) `pronouns` (danh xưng, ≤ 40 ký tự, vd. "chị", "she/her") và `namePronunciation` (cách đọc tên, ≤ 100) — chỉ khi tenant bật trường
đó (`policies/profile-fields`, mục 8.7); tắt thì luôn `null` và gửi giá trị → 400 `profile_field_disabled`. Ghi bằng `PATCH users/{id}`
(`/directory/v1` với quyền ghi người dùng, `/admin/v1`) hoặc chính người đó ở cổng "Tài khoản của tôi"; chuỗi rỗng = xoá; đổi thì
`user.updated` có `changed` chứa `pronouns` / `namePronunciation`.
(1.41, docs/00 D107) `extensions`: thuộc tính mở rộng do tổ chức định nghĩa (`/admin/v1/extension-attributes`, mục 8.7) — object
`{ "<tên>": giá trị }` (tên camelCase; giá trị chuỗi, số nguyên, `true|false` hoặc ngày `yyyy-MM-dd` theo kiểu), `null` khi người đó
không có giá trị nào. Ghi bằng `PATCH users/{id}` `{ "extensions": { "costCenter": "CC-42", "contractor": null } }` (`null` = xoá
giá trị đó; tên không nêu giữ nguyên); tên chưa định nghĩa → lỗi trường `extension_not_found`, sai kiểu → `extension_value_invalid` (400).
Đổi thì `user.updated` có `changed` chứa `extensions`; xoá một định nghĩa xoá giá trị của mọi người (mỗi người một `user.updated`).
Bên nhận **PHẢI** bỏ qua tên không biết. Không có trong thẻ, SCIM hay bộ lọc.
(1.42, docs/00 D115) `employeeHireDate`, `employeeLeaveDate`: ngày vào làm, ngày nghỉ việc (`yyyy-MM-dd` hoặc `null`) — mốc của quy trình vòng đời
(mục 8.7). Ghi bằng `PATCH users/{id}` (`/admin/v1`, `/directory/v1` với quyền ghi người dùng); chuỗi rỗng = xoá; sai dạng → 400 `employee_date_invalid`;
đổi thì `user.updated` có `changed` chứa tên trường. Không có trong thẻ, SCIM hay bộ lọc.

**Group**: `{ id, displayName, description, mail, type: SECURITY|DISTRIBUTION|MAIL_SECURITY|COLLABORATION, membership:
ASSIGNED|DYNAMIC, dynamicRule, visibility: PUBLIC|PRIVATE, source, externalId, createdAt, updatedAt, addresses }`
(1.44, B-36) `addresses`: mọi địa chỉ của nhóm `[{ "address", "type": "PRIMARY"|"ALIAS" }]`, địa chỉ chính (= `mail`) đứng đầu; `[]` với nhóm
không có thư. Thư tới địa chỉ nào cũng là của nhóm. Có ở mọi nơi trả Group, kể cả `/groups/delta`.
(1.84, B-59) `type = COLLABORATION`: **nhóm cộng tác**, và `allowGuests` (true/false; null với loại khác) — mục 8.7 "Nhóm cộng tác". (1.89) `guestAccess` (true/false; null với loại khác): khách đang ở trong nhóm có được xem nội dung nhóm hay không, theo thiết lập chung của tổ chức.
(1.86, B-57) `isAssignableToRole` (true/false): nhóm tạo riêng để giữ vai trò quản trị — mục 8.7 "Nhóm giữ vai trò quản trị".

**Domain**: `{ name, verified, verifiedAt, isDefault, federated }` — `name` dạng A-label (Punycode) chữ thường, kèm
`unicodeName`.

**License**: `{ sku, resource, assignedVia: [ "direct" | "<groupId>" ] }`, (1.54) `plans: [{ id, name, enabled }]` (rỗng = SKU không có ứng dụng con), `disabledPlans` (phần lượt gán trực tiếp tắt; null = không gán trực tiếp)

### 8.4. Endpoint

| Phương thức | Đường dẫn | Phạm vi | Mục đích |
|---|---|---|---|
| GET | `/users`, `/users/{id}` | `directory.read` | Danh sách / một người (`{id}` = `sub`, hoặc `upn:<địa chỉ>`) |
| GET | `/users/{id}/manager`, `/users/{id}/directReports` | `directory.read` | Quản lý trực tiếp / cấp dưới |
| GET | `/users/{id}/memberOf`, `/users/{id}/transitiveMemberOf` | `directory.read` | Nhóm trực tiếp / bắc cầu |
| GET | `/users/{id}/photo?size=48\|96\|240` | `directory.read` | Ảnh (`ETag`, `Cache-Control: private, max-age=3600`); 404 nếu không có |
| GET | `/users/{id}/theme` | `directory.read` | (1.51) Màu và logo sản phẩm hiện cho người này (mục 8.7 "Chủ đề theo nhóm"); giữ được 5 phút. Thẻ uỷ quyền: của chính mình, hoặc người có quyền đọc mọi nhóm; người khác → 403 |
| GET | `/users/{id}/releaseTrack` | `directory.read` | (1.83) `{ "track": "STANDARD" \| "TARGETED" }`: người này có được dùng tính năng mới sớm không (mục 8.7 "Kênh phát hành"); giữ được 5 phút. Quyền đọc như `/theme` |
| GET | `/users/{id}/card` | `directory.read` | (1.52) Thẻ hồ sơ: các trường tổ chức chọn hiện, có giá trị, đúng thứ tự (mục 8.7 "Thẻ hồ sơ") |
| GET | `/users/{id}/licenses` | `directory.read` | Giấy phép |
| POST / DELETE | `/users/{id}/licenses` `{ "sku" }`, `/users/{id}/licenses/{sku}` | `directory.readwrite[.all]` | (1.19) Gán / gỡ giấy phép trực tiếp (quyền `licenses.write` của chính người dùng với thẻ uỷ quyền); trả danh sách giấy phép mới; SKU lạ → 400 `license_sku_unknown`, hết ghế → 409 `license_seats_exhausted`, tài khoản tài nguyên → 422 `resource_account_unlicensed` |
| PUT | `/users/{id}/licenses/{sku}` `{ "disabledPlans": [] }` | `directory.readwrite[.all]` | (1.54) Ứng dụng con mà lượt gán trực tiếp tắt (thay cả danh sách; mục 8.7); `POST` cũng nhận `disabledPlans` |
| GET | `/orgUnits` | `directory.read` | (1.19) Cả cây đơn vị tổ chức `{ items: [{ "id", "parentId", "name" }], nextCursor: null }` |
| GET | `/orgUnits/delta` | `directory.delta` | (1.20) Delta của cây đơn vị (mục 8.5): đơn vị mới/đổi tên/chuyển chỗ như ở `/orgUnits`, đơn vị bị xoá `{ "id", "@removed": { "reason": "deleted" } }` |
| POST / PATCH / DELETE | `/users`, `/users/{id}` | `directory.readwrite[.all]` | Ghi (kiểm vai trò quản trị); `PATCH` cần `If-Match: <etag>` |
| GET | `/groups`, `/groups/{id}` | `directory.read` | |
| GET | `/groups/{id}/members`, `/groups/{id}/transitiveMembers`, `/groups/{id}/owners` | `directory.read` | |
| POST / DELETE | `/groups/{id}/members[/{memberId}]` | `directory.readwrite[.all]` | |
| POST | `/groups/{id}/renew` | `directory.readwrite[.all]` | (1.28) Gia hạn nhóm (8.7 chính sách nhóm): thẻ uỷ quyền của chủ sở hữu nhóm, hoặc như ghi nhóm (quyền `groups.write`; thẻ ứng dụng `.all`) |
| POST | `/groups/{id}/ownerClaims` | `directory.groups.owner_claims` | (1.53) Đường dẫn để thành viên nhận làm chủ nhóm không chủ (8.7); chỉ thẻ ứng dụng của BlueAdmin |
| GET | `/domains` | `directory.read` | Tên miền **đã xác minh** của tenant: `name`, `unicodeName`, `verified`, `verifiedAt`, `isDefault`, `federated`, (1.21) `supportedServices` — dịch vụ tên miền mang: `["email"]` = thư của tên miền ở các sản phẩm Blue, `[]` = chỉ định danh, thư ở nơi khác; giá trị chưa biết **PHẢI** bỏ qua (D53); (1.55) `isPlatform` = do nền tảng cấp, `isFallback` = tên miền dự phòng |
| GET | `/tenant` | `directory.read` | `{ id, name, defaultLocale, defaultTimeZone, dataRegion, status }`; (1.80) `slug` — tên ngắn, đổi được (mục 13.53); (1.30) `helpdesk { title, phone, email, url }` \| `null` — liên hệ hỗ trợ của tổ chức (8.7), để sản phẩm hiện "liên hệ bộ phận hỗ trợ của tổ chức" |
| GET | `/users/delta`, `/groups/delta` | `directory.delta` | Truy vấn delta (8.5); (1.20) `/orgUnits/delta` |

(1.90, B-54) `POST /users` nhận thêm `office`, `mobilePhone`, `usageLocation` (hai chữ cái in hoa) ngay lúc tạo. Trường không có trong hợp đồng vẫn bị **bỏ
qua** như trước; ai muốn được báo thì gửi `Prefer: handling=strict` (RFC 7240) ở lời gọi ghi bất kỳ của `/directory/v1`: thân có trường lạ → 400, mỗi trường
một mục `{ "code": "field_unknown", "field": "managerId" }`, không ghi gì; câu trả lời có `Preference-Applied: handling=strict`.

Ghi rõ ở 1.3:
- Các danh sách quan hệ (`directReports`, `memberOf`, `members`, `owners`, `licenses`…) trả cùng khuôn `{ items, nextCursor }`.
  Thành viên nhóm: `{ type: "user" | "group", id, displayName, mail }`; thêm thành viên: `POST …/members` thân
  `{ "type": "user" | "group", "id": "…" }`.
- `GET /users/{id}` trả tiêu đề `ETag`; `PATCH` không có `If-Match` → 412 `if_match_required`, lệch → 412 `etag_mismatch`.
- `DELETE /users/{id}` = **xoá mềm** (204): người dùng biến khỏi danh sách, khôi phục được trong 30 ngày (sự kiện
  `user.deleted` có `restoreUntil`); sau đó xoá hẳn (`user.deleted` lần nữa, `permanent: true`).
- Thẻ uỷ quyền (`directory.read`): thấy mọi người dùng của tenant, nhóm `PUBLIC` và nhóm `PRIVATE` mà người đó là thành
  viên (kể cả lồng) hoặc chủ; nhóm riêng khác trả 404. Thẻ ứng dụng `.all` thấy hết.
- Thẻ uỷ quyền chỉ dùng được khi phiên đăng nhập (`sid`) còn hiệu lực: thu hồi phiên/khoá tài khoản → 401 ngay.
- Ghi bằng `directory.readwrite` cần vai trò quản trị của chính người dùng (toàn tenant); `directory.readwrite.all` chỉ cho
  ứng dụng first-party hoặc được quản trị viên tenant đồng ý.

Ghi rõ ở 1.23 (B-15) — thân của `POST /users` (chỉ `userPrincipalName`, `displayName` bắt buộc; trường khác bỏ trống được):

| Trường | Ghi chú |
|---|---|
| `userPrincipalName` | Tên đăng nhập, dạng địa chỉ thuộc tên miền **đã xác minh** của tenant (`domain_not_verified`, `upn_taken`) |
| `displayName`, `givenName`, `familyName`, `jobTitle`, `department` | Văn bản |
| `locale`, `timeZone` | BCP 47 (`vi`, `en`), IANA (`Asia/Ho_Chi_Minh`); bỏ trống = mặc định của tenant |
| `password` | Mật khẩu ban đầu, theo chính sách mật khẩu của tenant (`password_*`). Bỏ trống = người dùng chưa đăng nhập được bằng mật khẩu (đặt sau bằng `/admin/v1/users/{id}/reset-password`, mục 8.7, hoặc đăng nhập liên kết) |
| `mustChangePassword` | Mặc định `true`: đổi mật khẩu ở lần đăng nhập đầu |
| `externalId` | Mã ở hệ thống nguồn |
| `accountType`, `resource` | (1.19) `MEMBER` (mặc định) hoặc `RESOURCE` với `{ kind, capacity, location }` (mục 8.6) |

`PATCH /users/{id}` (cần `If-Match`) ghi được: `displayName`, `givenName`, `familyName`, `jobTitle`, `department`, `office`, `mobilePhone`,
`businessPhone`, `locale`, `timeZone`, `hourCycle`, `employeeId`, `usageLocation`, (1.19) `capacity`, `location`; trường không gửi giữ nguyên.
Đổi tên đăng nhập, bí danh, quản lý, đơn vị, khoá/mở, mật khẩu, MFA: `/admin/v1` (mục 8.7). BlueID **không gửi mật khẩu qua thư** (D56):
mật khẩu do quản trị viên đặt hoặc do BlueID sinh chỉ trả về một lần trong trả lời.

### 8.5. Truy vấn delta

1. Lần đầu: `GET /directory/v1/users/delta` → trả các trang `{ "items": [...], "nextCursor": "…" }`; trang cuối có
   `"deltaToken": "…"` (không có `nextCursor`).
2. Lần sau: `GET /directory/v1/users/delta?deltaToken=…` → chỉ những đối tượng **đã đổi từ sau token**, mỗi đối tượng
   một lần (trạng thái mới nhất), đối tượng bị xoá có `"@removed": { "reason": "deleted" | "hardDeleted" }`; trang cuối
   có `deltaToken` mới.
   (Ghi rõ 1.89, BUG-219) `deleted` = còn khôi phục được, cùng `id`; `hardDeleted` = xoá hẳn, không bao giờ trở lại. Xoá hẳn là một thay đổi
   riêng: sản phẩm đã nhận `deleted` sẽ nhận thêm `hardDeleted` khi hết hạn khôi phục hoặc khi quản trị viên xoá hẳn.
3. Token hết hạn sau **30 ngày** không dùng → `410 Gone`, `code = delta_token_expired`: đồng bộ lại từ đầu. (Ghi rõ 1.69) Mã lỗi này cũng trả khi BlueID được phục hồi từ
   bản sao lưu cũ hơn token; khi đó `bid_seq` nhảy lên một khoảng lớn, không bao giờ lùi.
   (Ghi rõ 1.39, câu hỏi R11 của BlueMail) Vòng đầu chỉ liệt kê đối tượng **đang sống**: người/nhóm đã xoá mềm (còn khôi phục được) không có mặt, cũng không mang `@removed`. Một `sub` sản phẩm đang giữ mà vắng mặt trong một vòng đầu **đọc trọn** (tới trang có `deltaToken`) = không còn sống trong tenant đó: coi là đã xoá (giải phóng địa chỉ duy nhất), nhưng chưa chắc xoá hẳn — khôi phục thì trở lại cùng `sub` (`user.restored`); xoá hẳn có `user.deleted` với `permanent = true`.
4. Thay đổi thành viên nhóm nằm trong `groups/delta` với `"membersDelta": { "added": [...], "removed": [...] }`.

Delta đi theo `change_seq` tăng dần toàn tenant nên không mất thay đổi xảy ra trong lúc đang đọc.

Ghi rõ ở 1.3: vòng đầu của `groups/delta` mang toàn bộ thành viên hiện có trong `membersDelta.added`; ở các vòng sau,
`membersDelta` là **kết quả ròng** của cả vòng (thêm rồi bớt cùng một thành viên trong vòng thì không xuất hiện). Con trỏ
trang và `deltaToken` là chuỗi mờ, gắn với tenant và loại (`users`/`groups`); dùng nhầm → 400 `cursor_invalid` /
`delta_token_invalid`.

---

### 8.6. Tài khoản tài nguyên (1.19)

Hộp thư dùng chung, phòng họp, thiết bị — như Microsoft 365. Là **người dùng** của tenant với `accountType = "RESOURCE"` và
`resource.kind` ∈ `SHARED_MAILBOX`, `ROOM`, `EQUIPMENT`:

- **Danh tính và địa chỉ**: `sub` ổn định như mọi người dùng; địa chỉ chính (= `userPrincipalName`) và bí danh nằm trong **cùng
  không gian địa chỉ duy nhất** với người và nhóm (trùng → 409 `upn_taken` / `address_taken`), chỉ ở tên miền đã xác minh của tenant.
  `displayName`; `capacity` (chỉ phòng, 1–100 000) và `location` (tối đa 256 ký tự).
- **Chủ sở hữu** = `managerId` (một người — `MEMBER` hay `GUEST` — của tenant; tài khoản tài nguyên không làm quản lý/chủ của ai: 422
  `manager_not_a_person`). `GET /users/{id}/directReports` của người đó liệt kê cả tài khoản tài nguyên họ sở hữu.
- **Không bao giờ đăng nhập**, bằng mọi cách: mật khẩu, passkey, mã một lần, liên kết IdP (SAML/OIDC, kể cả JIT trùng địa chỉ),
  mật khẩu ứng dụng (`verify` → `invalid`), đặt lại mật khẩu. Không đặt được mật khẩu, yếu tố thứ hai, vai trò quản trị, liên kết
  IdP (422 `resource_account_no_sign_in`); không có phiên, không có thẻ.
- **Không tính ghế, không giữ giấy phép**: gán trực tiếp → 422 `resource_account_unlicensed`; giấy phép của nhóm có nó làm thành
  viên không áp lên nó; `licenses` luôn rỗng.
- **Quyền dùng** (ai đọc, ai gửi với tư cách, ai gửi thay, ai đặt phòng) là việc **của sản phẩm**; BlueID chỉ giữ danh tính, địa
  chỉ và chủ sở hữu.
- Danh bạ: có trong `/users` (lọc `accountType eq "RESOURCE"`, `resourceKind eq "ROOM"`), `/users/delta`, `/users/{id}`; sự kiện
  `user.*` như người dùng thường (`user.created` mang `accountType = "resource"`, `resourceKind`; `user.updated` với `changed`
  gồm `capacity`, `location`; `user.disabled`, `user.deleted`…). API nội bộ `by-address` trả thêm `accountType` và `resource`
  (mục 10).
- Tạo: `POST /admin/v1/resource-accounts` `{ "kind", "userPrincipalName", "displayName", "capacity"?, "location"?, "managerId"? }`
  → 201 User (quyền `directory.users.write` toàn tenant), cổng quản trị: **Tài khoản tài nguyên**; hoặc `POST /directory/v1/users`
  với `"accountType": "RESOURCE", "resource": { "kind", "capacity"?, "location"? }` (không kèm `password` → nếu có: 422
  `resource_account_no_sign_in`; `accountType` khác `MEMBER`/`RESOURCE` → 400 `account_type_invalid`). Sửa: `PATCH` người
  dùng như thường, thêm `capacity` (chỉ phòng; đổi được, không bỏ được) và `location` (`""` để bỏ) — sai → 400
  `resource_capacity_invalid` / `resource_location_invalid`. Đổi tên, bí danh, chủ sở hữu (`PUT …/manager`), khoá, xoá mềm, khôi
  phục, xoá hẳn: như người dùng.
- **Đổi người thành hộp thư dùng chung** (1.24, BlueMail R10, docs/00 D57): `POST /admin/v1/users/{id}/convert-to-shared-mailbox`
  `{ "managerId"? }` → 200 User (`accountType = "RESOURCE"`, `resource.kind = "SHARED_MAILBOX"`). Bước nghỉ việc *chuyển thành hộp thư
  dùng chung* của trung tâm quản trị. **Giữ nguyên**: `id`/`sub`, `userPrincipalName`, bí danh, tên, nhóm, đơn vị tổ chức, trạng thái.
  `managerId` = chủ sở hữu mới (một người); bỏ trống thì người quản lý cũ thành chủ sở hữu. **Mất hết**, cùng một giao dịch: mọi phiên
  (và thẻ làm mới của chúng), mật khẩu, yếu tố thứ hai, mã khôi phục, mật khẩu ứng dụng, liên kết IdP, vai trò quản trị, vai trò của sản
  phẩm gán trực tiếp, giấy phép (cả giấy phép theo nhóm thôi áp — ghế được trả lại). Sự kiện: `user.converted` rồi các sự kiện thu hồi
  (mục 7.2). **Không đổi ngược** được (muốn có lại người: tạo tài khoản mới). Quyền `directory.users.write` **toàn tenant** (như tạo tài
  khoản tài nguyên). Từ chối: chính mình 422 `cannot_convert_self`; khách hoặc đã là tài khoản tài nguyên 422 `user_not_convertible`;
  người do SCIM/LDAP đồng bộ 422 `user_source_managed` (hệ thống nguồn sẽ đẩy lại là người); còn quản lý người khác hay sở hữu tài khoản
  tài nguyên 422 `user_has_direct_reports`; tài khoản truy cập khẩn cấp 409 `user_is_emergency_account`; quản trị viên toàn cục cuối cùng
  409 `last_global_admin`. Quyền dùng hộp thư (ai đọc, ai gửi) sau khi đổi vẫn là việc của sản phẩm.

---

### 8.7. API quản trị `/admin/v1` (1.23, B-02, B-03)

API của cổng quản trị BlueID, mở cho **trung tâm quản trị BlueAdmin** gọi thay quản trị viên. Mô tả đầy đủ từng endpoint (tham số, thân,
trả lời): **OpenAPI 3** ở `GET /admin/v1/openapi.json` (công khai), cùng nội dung với `docs/openapi/admin-v1.json` trong kho mã — tài liệu
đó **là** phần hợp đồng của `/admin/v1`; mọi thay đổi của nó theo mục 1 (chỉ thêm trong v1, một dòng ở mục 14; phép thử
`AdminOpenApiTests` giữ hai bản như nhau).

**Xác thực.** `Authorization: Bearer <thẻ>` — thẻ uỷ quyền `aud = {issuer}/directory` của ứng dụng BlueAdmin (mục 3.5):

| Thẻ | Kết quả |
|---|---|
| `scp` có `admin.readwrite` | Mọi phương thức |
| `scp` có `admin.read` | `GET`, `HEAD` (và vài `POST` chỉ tính toán, như thử chính sách truy cập); ghi → 403 `insufficient_scope`, `WWW-Authenticate: Bearer error="insufficient_scope", scope="admin.readwrite"` |
| Không có hai phạm vi đó | 403 `insufficient_scope` |
| Thẻ ứng dụng (`idtyp = app`), thẻ hỏng/hết hạn, phiên (`sid`) đã kết thúc, người dùng bị khoá/xoá, khách, ứng dụng không còn first-party | 401 `unauthorized` (`WWW-Authenticate: Bearer error="invalid_token"`) |
| Tenant tạm ngừng | 403 `tenant_suspended` |

Sau đó **mỗi endpoint kiểm vai trò quản trị của chính người dùng** như ở cổng (thiếu → 403 `forbidden`; vai trò theo đơn vị tổ chức chỉ
với người và (1.48) nhóm trong đơn vị): thẻ không thêm quyền nào. Thẻ từ **phiên hỗ trợ** (mục 5.3 `act`) chỉ đọc (`support_session_read_only`). Nhật
ký kiểm toán ghi người dùng là người làm, kèm `via: <client_id>`. Không cần tiêu đề chống CSRF (chỉ cookie cần). `/admin/v1/platform/*`
(người điều hành nền tảng, `PLATFORM_ADMIN`) nhận cùng thẻ (B-07).

**Khuôn chung.** Trả lời như 8.1 (`{ success, data, message, errors }`), mã lỗi mục 12, enum dạng `UPPER_SNAKE`. Danh sách người dùng và
nhóm: `top` (≤ 999), `cursor`/`nextCursor`, `count=true` (thêm `count`, như 8.2), `search`, `filter` (ngôn ngữ của 8.2). Nhật ký đăng nhập và kiểm
toán: lọc theo thời gian (`from`, `to`), người (`userId` / `actorId`), thao tác/kết quả, trang tiếp theo bằng `before=<id của mục cuối>`
(mới nhất trước, `top` ≤ 500, mặc định 50). `/admin/v1` không dùng `ETag`/`If-Match` (khác `/directory/v1` 8.4), trừ (1.28) `policies/groups`: `ETag` ở `GET`/`PUT`, `If-Match` tuỳ chọn ở `PUT` (lệch → 412 `etag_mismatch`).

**Các nhóm BlueAdmin cần** (đường dẫn dưới `/admin/v1`, chi tiết trong OpenAPI):

| Nhóm | Endpoint |
|---|---|
| Người dùng | `GET users` (thêm 1.23: `isAdmin=true\|false` — có vai trò quản trị BlueID; `licensed=true\|false` — có giấy phép trực tiếp hoặc qua nhóm; khách: `filter=accountType eq "GUEST"`; bị chặn: `filter=accountEnabled eq false`; tài khoản tài nguyên: `filter=accountType eq "RESOURCE"`), `GET/POST/PATCH/DELETE users[/{id}]`, `POST users/{id}/disable\|enable\|revoke-sessions\|reset-mfa\|rename\|restore`, `POST users/{id}/reset-password` (1.23: bỏ `password` → BlueID sinh mật khẩu ≥ 20 ký tự, trả **một lần** ở `data.password`), `POST/DELETE users/{id}/aliases`, `PUT users/{id}/manager\|org-unit`, `GET users/{id}/member-of\|licenses`, (1.88) `GET users/{id}/manager` (404 `manager_not_found` khi không có, hoặc người đó ngoài đơn vị mình quản trị) và `GET users/{id}/direct-reports` (mảng Người dùng, tối đa 999; quản trị viên đơn vị chỉ thấy người trong đơn vị mình), `PUT/DELETE/GET users/{id}/photo`, `POST users/import\|bulk`, `GET users/export.csv`, (1.40) `GET users/{id}/devices`, `DELETE users/{id}/devices/{deviceId}` (`directory.users.security`: trình duyệt người đó đã đăng nhập; quên = lần sau tính là thiết bị mới, mất "nhớ thiết bị") |
| Đơn vị tổ chức | `GET/POST org-units` (`{ id, name, parentId }`), `PATCH org-units/{id}` (`name`, `parentId`, `moveToRoot`), `DELETE org-units/{id}`; người vào/ra đơn vị: `PUT users/{id}/org-unit` (`orgUnitId`, `null` = gỡ); (1.48) nhóm vào/ra đơn vị: `PUT groups/{id}/org-unit`. Đã có từ 1.23, nay ghi vào bảng (1.27) |
| Người đã xoá | `GET users/deleted` (`deletedAt`, `restoreUntil`), `POST users/{id}/restore`, `DELETE users/{id}/permanent` |
| Khách | `GET guests`, `POST guests/invitations`, `POST guests/{id}/review` |
| Tài khoản tài nguyên | `POST resource-accounts`, rồi như người dùng (`PATCH` với `capacity`, `location`; quản lý = chủ sở hữu) |
| Nhóm (B-14) | `GET/POST groups`, `GET/PATCH/DELETE groups/{id}` (`dynamicRule`, `membership`), `members`, `owners`, `licenses` (gán theo nhóm, B-12) |
| Hạn dùng nhóm (1.28, B-22) | `GET groups/{id}/expiration`, `POST groups/{id}/renew` → `{ groupId, covered, expiresAt, renewedAt }` — chi tiết dưới bảng |
| Nhóm đã xoá (1.25, B-19) | `GET groups/deleted` (`deletedAt`, `restoreUntil`, mới xoá trước), `POST groups/{id}/restore` → `{ group, skippedNestings }`, `DELETE groups/{id}/permanent` — chi tiết dưới bảng |
| Vai trò (B-10) | `GET admin-roles` (1.23): `{ code, source: "blueid" \| "product", displayName, description, permissions, scopes: ["TENANT", "ORG_UNIT"], assignableTo: ["USER"] \| ["USER", "GROUP"], resourceId, resource, product }`; vai trò BlueID: `GET/POST admin-role-assignments`, `DELETE admin-role-assignments/{id}` (cho người; (1.86) hoặc nhóm tạo riêng, dưới bảng); (1.42, B-32) `GET me/admin-access` — vai trò của chính người gọi (dưới bảng); vai trò sản phẩm: `GET/POST app-role-assignments`, `POST app-role-assignments/remove` (người hoặc nhóm) |
| Gói và giấy phép (B-11, B-12) | `GET subscriptions` (`sku`, `resource`, `seats`, `used` — BlueID đếm, `validFrom` (1.23), `validTo`, `status`, `isTrial`, `expiresSoon`, `limits`, (1.50) `scheduledChanges`), `POST/DELETE users/{id}/licenses[/{sku}]`, `POST/DELETE groups/{id}/licenses[/{sku}]`; (1.45, B-37) `GET license-errors` — được gán mà không có giấy phép (dưới bảng); (1.46, B-38) `license-requests` — người dùng xin giấy phép (dưới bảng); (1.54, B-46) `servicePlans` ở `GET subscriptions`, `PUT users\|groups/{id}/licenses/{sku}`, `GET groups/{id}/license-plans` — ứng dụng con (dưới bảng) |
| Tên miền | `GET/POST domains` (trả bản ghi TXT xác minh), `POST domains/{id}/verify\|default`, `PATCH domains/{id}` (`supportedServices`), `GET domains/{id}/usage` (1.23: `{ users, addresses }` còn dùng), `DELETE domains/{id}` (còn dùng → 409 `domain_in_use`); (1.55, B-48) `GET/POST domains/platform`, `POST domains/{id}/fallback`, `DELETE domains/{id}?useFallback=true` — tên miền nền tảng (dưới bảng) |
| Chính sách | `GET/PUT policies/password\|mfa\|tokens` ((1.40) `policies/password` có `bannedWords` — bỏ trường khi PUT = giữ nguyên, `[]` = xoá), (1.25, B-20) `GET/PUT policies/self-service-reset` (dưới bảng), (1.28, B-22) `GET/PUT policies/groups` (dưới bảng), (1.29, B-23) `GET/PUT policies/license-auto-claim` (dưới bảng), (1.30, B-24) `GET/PUT policies/profile-fields` (dưới bảng), (1.42) `GET/PUT policies/self-service-signup` (dưới bảng), (1.42) `GET/PUT policies/certificate-auth` và `certificate-authorities` (dưới bảng), `GET/PUT policies/cross-tenant`, `access/*` (truy cập có điều kiện) |
| Hồ sơ tổ chức | `GET/PATCH tenant` — `name`, `defaultLocale`, `defaultTimeZone`, `usersMayConsent`, (1.23) `profile { street, city, region, postalCode, country (ISO 3166-1 alpha-2), phone, technicalContactName, technicalContactEmail }` (gửi cả `profile`; trường bỏ trống = xoá); (1.30, B-25) `profile.helpdesk { title, phone, email, url }` (dưới bảng), `dataRegion` (chỉ đọc) |
| Thương hiệu | `GET/PUT branding` ((1.40) `localized: { "<ngôn ngữ>": { displayName, signInMessage } }` cho ngôn ngữ của BlueID; bỏ trường = giữ, `{}` = xoá), `PUT/DELETE branding/logo\|background`; (1.51) `PUT/DELETE branding/logo-dark`, `branding/themes` (dưới bảng) |
| Nhật ký, báo cáo (B-13) | `GET sign-in-logs`, `GET audit-logs`, `GET reports/*`, `GET overview`; (1.40) `GET sign-in-logs/export.csv`, `GET audit-logs/export.csv` (cùng bộ lọc, ≤ 100 000 dòng, UTF-8 có BOM), `GET\|PUT sign-in-logs/retention` `{ days }` (30..3650, null = giữ mãi; PUT cần `policies.write`); (1.40) `kind` của `sign-in-logs` và `export.csv`: `INTERACTIVE` (mặc định, như trước), `NON_INTERACTIVE` (làm mới thẻ; (1.58) và mỗi lần mở một ứng dụng bằng phiên đang có, gộp mỗi giờ, kể cả ứng dụng SAML — `clientId` là entity ID), `APPLICATION` (client credentials), `ALL`; mỗi dòng có `kind`; (1.58) `GET reports/application-usage?days=1..90` (mặc định 30) → `[{ clientId, name, kind: "oidc"\|"saml", people, lastUsedAt, lastOwnUseAt, refused }]`: số **người khác nhau**, lần cuối, lần cuối ứng dụng tự chạy (client credentials), số lần bị từ chối; có cả ứng dụng của tổ chức không ai dùng (`people` = 0), nhiều người trước, tối đa 500; dữ liệu có từ khi máy chủ lên 1.58. `GET reports/authentication-methods` → `{ members, phishingResistant, none, methods: [{ method, people, usedRecently }] }` với `method` = `PASSKEY`, `SECURITY_KEY`, `TOTP`, `EMAIL_OTP`, `RECOVERY_CODES` (thành viên đang hoạt động, phương thức đã xác nhận; `usedRecently` = 30 ngày) |
| Ứng dụng | `applications`, `consents`, (1.33, B-28) `consent-requests` (dưới bảng), (1.34, B-29) `applications/blocked` (dưới bảng), (1.35, B-30) `applications/catalog`, `applications/{id}/listing` (dưới bảng), `enterprise-apps`, `federation`, `provisioning`; (1.40) `POST applications/{id}/secret` nhận `keepPreviousDays` 0..30 (bí mật cũ còn dùng được tới `previousSecretExpiresAt`), `DELETE applications/{id}/secret/previous`, `PUT applications/{id}/redirect-uris` `{ redirectUris, postLogoutRedirectUris }` (ứng dụng có thêm `postLogoutRedirectUris`) |
| Nền tảng (B-07) | `platform/tenants…`, `platform/catalog`, `platform/exchange-rules`, (1.35) `platform/catalog-reviews` (chỉ `PLATFORM_ADMIN`) |


**Yêu cầu đồng ý của quản trị viên (1.33, B-28, docs/00 D73).** Khi người dùng không được tự đồng ý cho một ứng dụng bên thứ ba (tenant
đặt `usersMayConsent = false`, hoặc ứng dụng xin phạm vi cần quản trị viên đồng ý mà chưa được cấp), `/connect/authorize` không trả
`access_denied` ngay nữa mà đưa người đó tới trang đồng ý ở **chế độ yêu cầu**: người đó gửi yêu cầu kèm lý do (bắt buộc, ≤ 500 ký tự)
hoặc thấy yêu cầu đang chờ, rồi quay về ứng dụng với `access_denied` như trước. Với `prompt=none` lỗi giữ nguyên (`consent_required` /
`access_denied`). Đăng nhập thiết bị (device code) không có lối gửi yêu cầu: vẫn `access_denied`.

- `GET consent-requests?status=PENDING|APPROVED|DENIED` (bỏ trống = tất cả; mới trước, tối đa 500; `apps.read`) →
  `[{ id, applicationId, application, publisher, scopes[], requestedBy { userId, userPrincipalName }, reason, requestedAt, status,
  decidedAt, decidedBy, decisionReason }]`; `status` khác → 400 `status_invalid`.
- `POST consent-requests/{id}/approve` (`apps.write`): đồng ý cho cả tổ chức như `POST consents`, với phạm vi của yêu cầu **gộp** vào đồng
  ý sẵn có của quản trị viên (không bớt). Mọi yêu cầu đang chờ của ứng dụng đó mà phạm vi nay đã được cấp cũng thành `APPROVED`.
- `POST consent-requests/{id}/deny` `{ reason? }` (`apps.write`, lý do ≤ 500): quyết định theo **ứng dụng** — mọi yêu cầu đang chờ của ứng
  dụng đó thành `DENIED` với cùng lý do. Người dùng gửi lại được về sau (yêu cầu mới).
- Trả về yêu cầu `{id}` sau quyết định. Không có → 404 `consent_request_not_found`; đã quyết 409 `consent_request_decided`.
- Mỗi người một yêu cầu đang chờ cho mỗi ứng dụng: gửi lại thì gộp phạm vi, giữ lý do mới. Thư: quản trị viên toàn cục và quản trị viên
  ứng dụng của tenant nhận thư khi có yêu cầu **mới**; người gửi nhận thư khi được duyệt / bị từ chối (kèm lý do). Không có sự kiện cho
  sản phẩm. Có nhật ký kiểm toán (`app.consent_requested`, `app.consent_request_approved`, `app.consent_request_denied`).

**Chứng chỉ của ứng dụng (1.39, docs/00 D81).** Ứng dụng loại bí mật do tổ chức đăng ký xác thực bằng chứng chỉ (`private_key_jwt`) thay cho
hoặc cùng với bí mật:

- `POST applications/{id}/certificates` `{ certificate }` (`apps.write`; PEM hoặc DER base64, **chỉ phần công khai**) → 200 với ứng dụng.
  Có khoá riêng, không đọc được → 400 `app_certificate_invalid`; RSA < 2048 bit hay đường cong khác P-256/P-384 → 400 `app_certificate_weak`;
  đã hết hạn → 400 `app_certificate_expired`; đã có → 409 `app_certificate_exists`; quá 3 chứng chỉ → 409 `app_certificate_limit`; ứng
  dụng công khai hoặc first-party → 409 `app_certificate_not_allowed`.
- `DELETE applications/{id}/certificates/{certificateId}` (`apps.write`) → 200 với ứng dụng; không có → 404 `app_certificate_not_found`.
- `GET applications` và mọi câu trả lời về ứng dụng có thêm `certificates: [{ id, thumbprint, kid, subject, notAfter, expired, addedAt }]`
  (`thumbprint` = SHA-1 hex hoa, `kid` = x5t base64url).
- Assertion phải **gọi tên** chứng chỉ: tiêu đề `kid` = `kid` ở trên (hoặc thumbprint hex), hoặc `x5t#S256`; không gọi tên, khoá khác, chứng
  chỉ đã gỡ hay đã hết `notAfter` → `invalid_client` ở mọi endpoint (như bí mật hết hạn). `GET reports/expiring-secrets` có loại
  `client_certificate`.

**Manifest ứng dụng (1.41, docs/00 D111, docs/13 dòng 9g).** `GET applications/{id}/manifest` (`apps.read`) → `{ manifestVersion: 1, id, clientId, name, kind,
multiTenant, requirePar, tokenSigningAlgorithm, scopes, secretExpiresAt, certificates: [{ thumbprint, notAfter }], redirectUris, postLogoutRedirectUris,
homePageUrl, optionalClaims, api: { enabled, identifier, preAuthorizedResources, appRoles } }` (`appRoles` từ 1.42). `PUT applications/{id}/manifest` (`apps.write`) nhận cùng dạng (thường là
bản vừa đọc, đã sửa): ghi được `redirectUris`, `postLogoutRedirectUris`, `homePageUrl`, `optionalClaims`, `api.enabled`, `api.preAuthorizedResources`, `api.appRoles` (1.42) — theo
đúng luật của các endpoint riêng (cùng mã lỗi); trường không gửi giữ nguyên; trường chỉ đọc khác giá trị hiện tại → lỗi trường `manifest_read_only`, thuộc
tính lạ → `manifest_property_unknown`, sai dạng → `manifest_invalid`. Tất cả hoặc không gì cả (một giao dịch).

**Thuộc tính bảo mật tuỳ chỉnh (1.41, docs/00 D110, docs/13 dòng 7k).** Định nghĩa: `GET|POST security-attributes`, `PUT|DELETE security-attributes/{name}`
(cùng dạng, luật và không gian tên với `extension-attributes`; tên trùng → `extension_name_taken`). Giá trị: `GET users/{id}/security-attributes` → `{ "<tên>":
giá trị }`, `PATCH users/{id}/security-attributes` `{ "<tên>": giá trị | null }` (kiểm cả lô; lỗi trường `securityAttributes.<tên>`). Quyền mới
`directory.security_attributes.read|write`, chỉ có ở hai vai trò cố định mới `ATTRIBUTE_ASSIGNMENT_ADMIN` (đọc + ghi) và `ATTRIBUTE_ASSIGNMENT_READER` (đọc) —
`GLOBAL_ADMIN` **không** có (chỉ gán được vai trò). Giá trị không bao giờ có trong User, `/directory/v1`, sự kiện, thẻ (claim tuỳ chọn từ chối), SCIM hay
bản xuất tổ chức; nhật ký kiểm toán chỉ ghi tên thuộc tính.

**Bộ sưu tập ứng dụng (1.41, docs/00 D109, docs/13 dòng 3b).** `GET app-collections` (`apps.read`) → `[{ id, name, description, position,
applicationIds }]` (theo `position` rồi tên; id của ứng dụng đã xoá bị bỏ); `POST app-collections`, `PUT app-collections/{id}` `{ name, description?,
position, applicationIds }` (thay cả danh sách, giữ thứ tự, bỏ trùng), `DELETE app-collections/{id}` — ghi cần `apps.write`. Tối đa 50 bộ, 100 ứng
dụng mỗi bộ; ứng dụng là SAML hoặc OIDC của chính tổ chức. Người dùng: `GET /me/v1/launch/collections` — cùng dạng, chỉ còn ứng dụng có trong
`/me/v1/launch` của người đó, bộ trống bị bỏ. Mã lỗi `app_collection_*` (mục 12).

**Claim tuỳ chọn (1.41, docs/00 D108, docs/13 dòng 9i).** `PUT applications/{id}/optional-claims` `{ "claims": ["department", "job_title",
"employee_id", "office_location", "ext.<tên thuộc tính>"] }` (`apps.write`; tối đa 20; `[]` = tắt) — các claim đó vào ID token của ứng dụng (mục 5.3).
Ứng dụng trả về có `optionalClaims`. Tên lạ hay thuộc tính không có → lỗi trường `optional_claim_unknown`.

**Thuộc tính mở rộng (1.41, docs/00 D107, docs/13 dòng 7l).** `GET extension-attributes` (`directory.users.read`) → `[{ name, displayName, type,
description, inUse }]` (`inUse` = số người đang có giá trị); `POST extension-attributes` `{ name, displayName, type: STRING|INTEGER|BOOLEAN|DATE,
description? }`, `PUT extension-attributes/{name}` `{ displayName, description? }` (tên và kiểu không đổi), `DELETE extension-attributes/{name}`
(xoá cả giá trị của mọi người) — ghi cần `tenant.settings.write`. Tối đa 50 mỗi tổ chức; chuỗi ≤ 1000 ký tự. Giá trị: trường `extensions` của
User (mục 8.3). Mã lỗi `extension_*` (mục 12).

**Chủ ứng dụng (1.41, docs/00 D105, docs/13 dòng 9h).** Thành viên đang hoạt động của tổ chức được giao giữ cho một ứng dụng **do tổ chức
đăng ký** chạy được mà không cần vai trò quản trị:

- `GET applications/{id}/owners` (`apps.read`) → `[{ userId, userPrincipalName, displayName, addedAt }]`; `POST applications/{id}/owners`
  `{ userId }` (`apps.write`) → 200 với mục đó (đã là chủ → 200 như cũ); `DELETE applications/{id}/owners/{userId}` (`apps.write`) → 200.
  Tối đa 20 chủ. Khách, tài khoản tài nguyên, người bị tắt → 422 `app_owner_not_member`; ứng dụng sản phẩm Blue → 422
  `app_owner_not_allowed`; ứng dụng tổ chức không thấy → 404 `application_not_found`; không phải chủ → 404 `app_owner_not_found`.
- Người chủ dùng `/me/v1/owned-applications` (danh sách, cùng dạng `GET applications`) và `…/{id}/secret` (POST), `…/{id}/secret/previous`
  (DELETE), `…/{id}/home-page`, `…/{id}/redirect-uris` (PUT), `…/{id}/certificates` (POST), `…/{id}/certificates/{certificateId}` (DELETE):
  cùng thân, cùng câu trả lời, cùng mã lỗi với các đường `/admin/v1/applications/…` tương ứng. Không phải chủ (hoặc đã bị gỡ, bị tắt) → 404
  `application_not_found`. Chủ **không** xoá ứng dụng, không đổi API/phạm vi, danh mục, đồng ý, phân công, không thêm chủ.
- Nhật ký kiểm toán ghi người chủ là tác nhân (`app.secret_rotated`, …); thêm/gỡ chủ: `app.owner_added`, `app.owner_removed`. Xoá ứng dụng
  hoặc xoá người: các dòng chủ đi cùng. Sản phẩm không thấy gì mới.

**Ứng dụng bị chặn (1.34, B-29, docs/00 D74).** Tổ chức chặn một ứng dụng (của chính tổ chức, hoặc ứng dụng nhiều tổ chức của nhà phát
hành khác) theo `applicationId`:

- `GET applications/blocked` (`apps.read`) → `[{ applicationId, application, publisher, blockedAt, blockedBy, reason }]` (mới trước;
  `publisher`, `blockedBy` (uuid), `reason` có thể null).
- `POST applications/blocked` `{ applicationId, reason? }` (`apps.write`, lý do ≤ 500) → 200 với mục đó. Chặn lần nữa → 200, cập nhật
  lý do (bỏ trống = xoá lý do). Ứng dụng first-party của nền tảng (sản phẩm Blue, BlueAdmin) → 422 `app_not_blockable`; ứng dụng tổ
  chức không thấy → 404 `application_not_found`.
- `DELETE applications/blocked/{applicationId}` (`apps.write`) → 200; ứng dụng không bị chặn → 404 `app_not_blocked`.
- Khi chặn: refresh token và authorization của ứng dụng cho mọi người của tổ chức bị thu hồi ngay (thẻ truy cập hết hạn tự nhiên). Trong
  khi bị chặn: authorize (cả `prompt=none`), đổi mã, làm mới, device code, client credentials của ứng dụng trong tổ chức đó, Token Exchange
  (ứng dụng gọi hoặc API tab đích) đều trả `access_denied` với `error_description` "The application is blocked in this organisation.".
  Mã `app_blocked` chỉ có ở lỗi `/admin/v1` và lý do trong nhật ký đăng nhập (`failureCode`). Trang đồng ý báo ứng dụng bị chặn, không
  có nút đồng ý hay biểu mẫu yêu cầu; gửi yêu cầu đồng ý → 409 `app_blocked`.
- Đồng ý, gán người và yêu cầu đồng ý đang chờ được **giữ nguyên**: bỏ chặn là ứng dụng dùng lại như trước (người dùng đăng nhập lại để
  có refresh token mới). Ứng dụng SAML của tổ chức không thuộc mục này (đã có bật/tắt riêng). Không có sự kiện cho sản phẩm. Có nhật ký
  kiểm toán (`app.blocked`, `app.block_updated`, `app.unblocked`).

**Danh mục ứng dụng (1.35, B-30, docs/00 D75).** Nhà phát hành (tenant chủ một ứng dụng nhiều tổ chức) đưa ứng dụng vào danh mục chung
của nền tảng; người vận hành nền tảng **duyệt trước** khi tổ chức khác thấy (chống lừa đồng ý bằng ứng dụng giả danh).

- Nhà phát hành: `GET|PUT applications/{id}/listing` (`apps.read` / `apps.write`, chỉ ứng dụng của chính tổ chức; ứng dụng không nhiều
  tổ chức hoặc first-party → 422 `app_not_multitenant`). `PUT` `{ listed, description, category, homepageUrl, privacyUrl, termsUrl }`:
  `listed: true` cần `description` (≤ 1000), `category`, `homepageUrl`; URL là địa chỉ https tuyệt đối (sai → 400 `listing_url_invalid`).
  Trả `{ applicationId, listed, status, reviewReason, description, category, homepageUrl, privacyUrl, termsUrl, submittedAt, reviewedAt,
  visible }`. `status`: `PENDING_REVIEW` | `LISTED` | `REJECTED`, `null` khi chưa đưa vào hoặc đã rút (`listed: false`).
- Đưa vào, hoặc đổi mục đang có (mô tả, loại, URL), hoặc ứng dụng tự đổi sau khi duyệt (tên, nhà phát hành, phạm vi, redirect URI) →
  `PENDING_REVIEW`; bản **đã duyệt** vẫn hiện trong danh mục cho tới khi có quyết định. Bị từ chối → ẩn khỏi danh mục cho tới khi một bản
  mới được duyệt (`visible: false`). Rút rồi đưa lại → duyệt lại.
- `category` ∈ `PRODUCTIVITY`, `COMMUNICATION`, `FINANCE`, `HR`, `SALES`, `IT`, `SECURITY`, `EDUCATION`, `OTHER` (không phân biệt hoa
  thường khi gửi, trả về chữ hoa); khác → 422 `category_invalid`. Thêm loại sau là MINOR.
- Duyệt (`PLATFORM_ADMIN`): `GET platform/catalog-reviews?status=PENDING_REVIEW|LISTED|REJECTED` (bỏ trống = tất cả; khác → 400
  `status_invalid`; mới gửi trước, tối đa 500) → `data [{ applicationId, clientId, application, publisher, publisherTenantId,
  publisherDomain, verifiedPublisher, description, category, logoUrl, homepageUrl, privacyUrl, termsUrl, scopes[], redirectUris[],
  submittedAt, status, reviewReason, previous }]` — giá trị **hiện tại** của ứng dụng và mục; `previous` là bản đã duyệt gần nhất
  `{ application, publisher, description, category, homepageUrl, privacyUrl, termsUrl, scopes[], redirectUris[] }` khi mục đang chờ hoặc
  bị từ chối (null khi chưa từng duyệt hoặc đang `LISTED`). `POST platform/catalog-reviews/{applicationId}/approve`, `POST …/reject
  { reason }` (lý do bắt buộc ≤ 500) → 200 với mục đó; không chờ duyệt → 409 `catalog_review_decided`; không có / đã rút → 404
  `catalog_review_not_found`. Quản trị viên toàn cục và quản trị viên ứng dụng của nhà phát hành nhận thư kết quả.
- Xem: `GET applications/catalog?search=&category=&cursor=` (`apps.read`) → `data { items, nextCursor }` (theo tên, 50 mục một trang;
  `cursor` sai → 400 `cursor_invalid`). Chỉ mục đang hiện, không có ứng dụng của chính tổ chức, ứng dụng bị tắt hay nhà phát hành không
  hoạt động. Mục `{ applicationId, clientId, application, publisher, publisherDomain, verifiedPublisher, description, category, logoUrl,
  homepageUrl, privacyUrl, termsUrl, scopes[], adminConsentScopes[], added, blocked, consented }` lấy từ **bản đã duyệt**. `search` tìm
  trong tên, nhà phát hành, mô tả.
  - `publisherDomain`: tên miền mặc định của nhà phát hành; `verifiedPublisher` = tên miền đó đã xác minh và không phải tên miền khởi tạo
    nền tảng cấp sẵn (`{slug}.{BID_PLATFORM_DOMAIN}`). `logoUrl`: logo thương hiệu của nhà phát hành (`{issuer}/branding/{tenantId}/logo`)
    hoặc null. `adminConsentScopes`: phạm vi cần quản trị viên đồng ý. `added`: tổ chức đã thêm; `blocked`: tổ chức đã chặn (1.34);
    `consented`: có đồng ý của quản trị viên cho cả tổ chức.
- Thêm: vẫn `POST applications/external { clientId }`; ứng dụng bị tổ chức chặn → 409 `app_blocked`. Đồng ý là bước riêng (`POST consents`
  hoặc yêu cầu đồng ý 1.33). Có nhật ký kiểm toán (`app.catalog_listing_saved`, `app.catalog_listing_approved`, `app.catalog_listing_rejected`).

**Nhóm đã xoá (1.25, B-19, docs/00 D59).** `DELETE groups/{id}` (và mọi đường xoá nhóm) giữ nhóm **30 ngày** (`restoreUntil`). Khôi
phục (`groups.write`) trả lại đúng những gì mất **lúc xoá**: địa chỉ thư, thành viên trực tiếp, chủ sở hữu, chỗ trong nhóm cha, nhóm con,
giấy phép theo nhóm, vai trò sản phẩm; liên kết đã gỡ trước khi xoá thì không. Một liên kết lồng nhau mà nay tạo vòng hay quá sâu thì bỏ
qua và nêu trong `skippedNestings` (id nhóm bên kia). Từ chối: không có / chưa xoá 404 `group_not_found`; quá hạn hoặc đã xoá hẳn 409
`group_restore_window_passed`; địa chỉ đã thuộc đối tượng khác 409 `group_mail_taken` (không khôi phục gì); nhóm do SCIM/LDAP đồng bộ
422 `group_source_managed`; hết ghế 409 `license_seats_exhausted`; trả lại vai trò sản phẩm, chỗ trong nhóm đặc quyền hay chính sách
truy cập cần quản trị viên toàn cục (403 `group_is_privileged`, như sửa nhóm đặc quyền). Xoá hẳn: hết hạn thì tự động, hoặc
`DELETE groups/{id}/permanent`; sự kiện `group.deleted` `permanent = true` (mục 7.2). Nhóm xoá trước 1.25 không khôi phục được.

**Tự đặt lại mật khẩu (1.25, B-20, docs/00 D60).** `GET|PUT policies/self-service-reset` (đọc `policies.read`, ghi `policies.write`):

```json
{ "enabled": true, "appliesTo": "ALL", "groupIds": [], "emailMethods": ["ALTERNATE_EMAIL", "PRIMARY_EMAIL"], "secondFactor": "IF_REGISTERED" }
```

- Mặc định (chưa đặt) là như trước 1.25: bật cho mọi người, liên kết tới thư phụ hoặc địa chỉ chính, yếu tố thứ hai nếu người đó có.
- `appliesTo`: `ALL` hoặc `GROUPS` — thành viên (mọi cấp lồng) của 1–20 nhóm `groupIds`.
- `emailMethods` (thử theo thứ tự): `ALTERNATE_EMAIL` = địa chỉ thư người đó đăng ký làm cách đăng nhập (mã qua thư); `PRIMARY_EMAIL` =
  địa chỉ chính của họ. Bật mà không có phương thức nào → 400 `policy_value_invalid`.
- `secondFactor`: `IF_REGISTERED` (người có ứng dụng xác thực hay passkey phải qua nó) hoặc `REQUIRED` (chỉ người có một trong hai mới
  tự đặt lại được, và phải qua nó).
- Gửi cả khối; trường bỏ trống lấy mặc định. Sai giá trị → 400 `policy_value_invalid`; nhóm không có → 400 `group_not_found`.
- Mỗi lần lưu **huỷ mọi liên kết đặt lại đang chờ** của tenant; liên kết đã gửi còn bị kiểm lại theo chính sách lúc mở. Trang quên mật
  khẩu luôn trả lời như nhau (không lộ ai được phép). Thư mời quản trị viên đầu tiên của tenant mới không theo chính sách này.

**Chính sách nhóm: đặt tên và hạn dùng (1.28, B-22, docs/00 D67).** `GET|PUT policies/groups` (đọc `policies.read`, ghi `policies.write`):

```json
{ "naming": { "prefix": "GRP-", "suffix": "", "blockedWords": ["ceo", "luong thuong"] },
  "expiration": { "enabled": true, "days": 365, "appliesTo": "ALL", "groupIds": [], "since": "2026-12-07T08:00:00Z" } }
```

- Mặc định (chưa đặt): không tiền tố, hậu tố, từ cấm; hạn dùng tắt (`days` 365). Gửi cả khối; trường bỏ trống lấy mặc định. `since`
  chỉ đọc. `GET`/`PUT` trả `ETag`; `PUT` có `If-Match` lệch → 412 `etag_mismatch` (không gửi `If-Match` thì ghi đè như các chính sách khác).
- **Đặt tên** áp cho nhóm tạo hoặc đổi tên qua `/admin/v1`, `/directory/v1` và cổng quản trị — **không** cho nhóm do SCIM/LDAP đồng bộ
  (tên do hệ thống nguồn giữ; sửa ở đó). Tên người gửi được thêm `prefix` ở đầu (nếu chưa bắt đầu bằng nó) và `suffix` ở cuối (nếu chưa
  kết thúc bằng nó), không phân biệt hoa thường; tên lưu và trả lại là tên đã thêm. Chỉ là chữ cố định (không có biến như phòng ban).
  Tên đã thêm quá 256 ký tự → 400 `group_name_policy`. `blockedWords`: tên người gửi có **trọn một từ** (hoặc một cụm từ liên tiếp) trong
  danh sách, không phân biệt hoa thường → 400 `group_name_blocked` (ở `errors[].field = displayName`). Tên sẵn có không bị đổi cho tới
  lần đổi tên sau. Giới hạn: `prefix`, `suffix` ≤ 50 ký tự; `blockedWords` ≤ 1000 mục, mỗi mục 1–64 ký tự.
- **Hạn dùng** (`enabled`): nhóm thuộc diện = nhóm tạo trong BlueID (không phải SCIM/LDAP) của cả tenant (`appliesTo = ALL`) hoặc của
  1–500 nhóm `groupIds` (`GROUPS`), **trừ nhóm đặc quyền** (giữ vai trò sản phẩm hoặc có trong chính sách truy cập có điều kiện —
  tự xoá chúng sẽ đổi quyền hoặc phạm vi chính sách). `days` 30–3650. Ngày hết hạn = lần gia hạn cuối (hoặc lúc tạo) + `days`, nhưng
  không sớm hơn `since` + 30 ngày (`since` = lần cuối đổi phần hạn dùng: bật, đổi `days` hoặc phạm vi) — nhóm cũ không mất ngay.
- Trước hạn 30, 15 và 1 ngày: thư nhắc **chủ sở hữu** của nhóm (không có chủ sở hữu → quản trị viên toàn cục), sự kiện
  `group.expiring` (mục 7.2). Tới hạn chưa gia hạn: nhóm bị **xoá mềm** như `DELETE groups/{id}` (khôi phục 30 ngày, mục trên),
  `group.deleted` có `reason = expired`. Khôi phục nhóm cũng là gia hạn nó.
- **Gia hạn**: `POST /admin/v1/groups/{id}/renew` (`groups.write`), `POST /me/v1/groups/{id}/renew` (chủ sở hữu; cổng "Tài khoản của
  tôi" có thẻ "Nhóm tôi sở hữu", `GET /me/v1/groups/owned`), `POST /directory/v1/groups/{id}/renew` (mục 8.4). Trả `{ groupId, covered,
  expiresAt, renewedAt }`; nhóm không thuộc diện vẫn ghi lần gia hạn, `covered = false`, `expiresAt = null`. Sự kiện `group.renewed`.
  `GET groups/{id}/expiration` đọc cùng khối. Sai giá trị chính sách → 400 `policy_value_invalid`; nhóm không có → 400 `group_not_found`.

**Tự cấp giấy phép (1.29, B-23, docs/00 D68).** `GET|PUT policies/license-auto-claim` (đọc `policies.read`, ghi `policies.write`):

```json
{ "enabled": true, "rules": [ { "resource": "https://api.chat.blue.test", "sku": "chat.standard" } ] }
```

- Mặc định (chưa đặt): tắt, không quy tắc — như trước 1.29. Gửi cả khối. `resource` trong thân để đọc cho rõ; BlueID lấy tài nguyên từ
  `sku` (mỗi SKU thuộc đúng một tài nguyên, mục 3.1) và trả lại đúng `resource` đó. ≤ 50 quy tắc, **một SKU mỗi tài nguyên**.
- Khi bật: lúc BlueID cấp thẻ của **một người thuộc tenant** (`accountType = member`; không cho khách, tài khoản tài nguyên) cho một tài
  nguyên có quy tắc, mà người đó chưa có giấy phép nào của tài nguyên ấy (trực tiếp hay qua nhóm), BlueID gán SKU của quy tắc cho người đó
  **như `POST users/{id}/licenses`**: kiểm ghế trong khoá tenant, sự kiện `user.license_changed`, nhật ký kiểm toán `license.assigned`
  (người làm = hệ thống, `reason = auto_claim`). Chính thẻ đó đã mang SKU trong `lic` (mục 5.3).
- **Mỗi người mỗi SKU một lần**: ai đã từng có giấy phép trực tiếp SKU đó (kể cả đã bị gỡ) thì không tự nhận lại — quản trị viên gỡ
  giấy phép là quyết định của họ. Hết ghế hoặc gói không còn hiệu lực: không gán, thẻ vẫn cấp (không có SKU), lần sau thử lại.
- Sai: SKU không có → 400 `license_sku_unknown` (trường `rules[i].sku`); `resource` không khớp SKU, hai quy tắc cùng tài nguyên, quá 50
  → 400 `policy_value_invalid`.

**Người dùng xin giấy phép (1.46, B-38, docs/00 D124).**

- Người dùng (cổng "Tài khoản của tôi", `/me/v1`): `GET license-requests` → `{ requestable: [{ sku, product }], requests: [{ id, sku, reason, requestedAt, status,
  decidedAt, decisionMessage }] }` (20 yêu cầu mới nhất); `POST license-requests` `{ "sku", "reason" }` (lý do bắt buộc, ≤ 500 ký tự). Chỉ thành viên, chỉ SKU tổ
  chức có gói còn hiệu lực (không thì 422 `license_not_requestable`) và người đó chưa có (409 `license_already_assigned`). Mỗi người mỗi SKU một yêu cầu
  chờ: xin lại thì cập nhật lý do. Còn ghế hay không thì vẫn xin được.
- Quản trị viên: `GET license-requests?status=PENDING|APPROVED|DENIED` (`licenses.read`; mới nhất trước, tối đa 500; không có người đã xoá) →
  `{ id, userId, userPrincipalName, displayName, sku, reason, requestedAt, status, decidedAt, decidedBy, decisionMessage }`;
  `POST license-requests/{id}/approve|deny` `{ "message"? }` (`licenses.write`; lời nhắn ≤ 500 ký tự) → 200, trả yêu cầu.
- Duyệt = gán trực tiếp ngay trong cùng giao dịch (`user.license_changed` như gán tay). Hết ghế → 409 `license_seats_exhausted`, yêu cầu **vẫn chờ**. Người đã có
  giấy phép theo đường khác → duyệt mà không gán thêm. Đã quyết định → 409 `license_request_decided`; không có → 404 `license_request_not_found`.
- Thư: quản trị viên toàn cục và quản trị viên người dùng của cả tổ chức nhận một thư cho mỗi yêu cầu mới; người xin nhận thư khi có quyết định (kèm lời nhắn).
- **Quy trình riêng của tổ chức (1.57, B-49, docs/00 D135)**: `GET/PUT policies/license-requests` (`policies.read`/`policies.write`) → `{ "ownProcess": false, "message": null, "url": null }`.
  `message` bắt buộc khi bật, ≤ 1000 ký tự, văn bản thuần, giữ xuống dòng (400 `license_request_policy_message_invalid`); `url` tuỳ chọn, chỉ https, ≤ 2048 (400 `license_request_policy_url_invalid`).
  Tắt mà vẫn gửi `message`, `url` thì BlueID giữ lại cho lần bật sau. Khi bật: `POST /me/v1/license-requests` → 422 `license_requests_own_process` (kể cả sửa yêu cầu đang chờ);
  `GET /me/v1/license-requests` trả `requestable: []` và `ownProcess: { "message", "url" }` (null khi tắt, hoặc khi người đó không có gì để xin). Yêu cầu đã gửi vẫn hiện và vẫn duyệt được.

**Kênh phát hành (1.83, B-60, docs/00 D166).** Ai trong tổ chức được dùng tính năng mới của các sản phẩm sớm hơn người khác.

- `GET/PUT policies/release-track` (`policies.read`/`policies.write`) → `{ "track", "groupIds" }`. `track`: `STANDARD` (mặc định: không ai sớm), `TARGETED_ALL` (mọi người),
  `TARGETED_SELECTED` (người trong `groupIds`, tính bắc cầu; 1–20 nhóm). Hai giá trị đầu đòi `groupIds` rỗng hoặc bỏ trống. Lỗi: 400 `release_track_invalid`,
  `release_track_groups_invalid`. Nhóm đã xoá không hiện trong `groupIds`; khôi phục nhóm thì nó tính lại.
- **Sản phẩm đọc** `GET /directory/v1/users/{id}/releaseTrack` → `{ "track": "STANDARD" | "TARGETED" }`. Thẻ uỷ quyền: của chính mình, hoặc người có quyền đọc mọi nhóm; người
  khác → 403. Giữ được 5 phút; **không có sự kiện** khi đổi. BlueID chỉ nói ai thuộc kênh nào: tính năng nào mở sớm do sản phẩm quyết. KHÔNG ĐƯỢC dùng nó để cấp quyền;
  không đọc được, hoặc BlueID cũ hơn 1.83 (404) thì coi là `STANDARD`.

**Nhóm cộng tác (1.84, B-59, docs/00 D167).** Những người làm việc cùng nhau, như nhóm Microsoft 365: một nhóm, và mỗi sản phẩm tự mở phần của mình (hộp thư chung, phòng chat, thư mục).

- `POST groups` nhận `type: "COLLABORATION"` (bắt buộc `mail`) và `allowGuests` (mặc định `false`); `PATCH groups/{id}` nhận `allowGuests`. Loại chọn lúc tạo, không đổi được.
- Thành viên là **người**: thêm nhóm khác vào → 422 `group_nesting_not_allowed`. Nhóm cộng tác vẫn làm thành viên của nhóm khác được. Khách chỉ vào được khi `allowGuests = true`
  (422 `group_guests_not_allowed`, ở mọi đường thêm người). Tắt đi thì khách đang có **vẫn ở lại** tới khi được gỡ; riêng nhóm động gỡ họ ngay theo luật.
- `visibility`, chủ nhóm, địa chỉ phụ, hạn dùng, xin vào nhóm, xoá và khôi phục: như mọi nhóm. Claim `groups` với `groupClaims = SECURITY` **không** gồm nhóm này (như nhóm phân phối).
- **Sản phẩm** mở phần của mình khi nhận `group.created` có `type = COLLABORATION` (nhóm có sẵn: `GET /directory/v1/groups?filter=type eq "COLLABORATION"`), theo `id` của nhóm, làm lại
  nhiều lần vẫn chỉ có một. Thành viên và chủ đọc từ danh bạ, đổi theo `group.membership_changed` và `group.updated` (`changed` có `owners`, `mail`, `visibility`, `allowGuests`).
  `group.deleted` có `permanent = false`: đóng lại nhưng **giữ dữ liệu** tới `restoreUntil`, vì nhóm khôi phục được (`group.restored`).
- **Thiết lập chung về khách (1.89, B-61, docs/00 D171)**: `GET|PUT /admin/v1/policies/collaboration-groups` `{ "guestsMayAccess": true }` (chưa đặt = `true`; bỏ trống khi ghi → 400 `policy_value_invalid`).
  `false`: không thêm được khách vào nhóm cộng tác **nào** (422 `group_guests_not_allowed`, ở mọi đường thêm người, dù nhóm có `allowGuests = true`); khách đang có vẫn là thành viên, kể cả ở nhóm
  động. Sản phẩm PHẢI quyết việc cho khách trong nhóm xem nội dung theo `guestAccess`; thiếu trường này (BlueID cũ hơn 1.89) thì coi là `true`. `guestAccess` **không** phụ thuộc `allowGuests`:
  `allowGuests` chỉ nói có thêm được khách mới không, tắt nó thì khách cũ của nhóm vẫn dùng nhóm như trước. Bật lại thì khách xem được như
  cũ, và nhóm động nhận những khách khớp luật trong lúc tắt. `allowGuests` của từng nhóm không đổi khi bật hay tắt thiết lập này.
- Sản phẩm chưa làm phần này coi nó là loại nhóm lạ (mục 1, quy tắc 2): không lỗi, không cần làm gì.

**Nhóm giữ vai trò quản trị (1.86, B-57, docs/00 D169).** Như `isAssignableToRole` của Entra ID.

- `POST groups` nhận `isAssignableToRole: true`: chỉ người có `roles.write` (`GLOBAL_ADMIN`) tạo được (403 `group_is_privileged`), chỉ nhóm `SECURITY` + `ASSIGNED`. Đặt lúc tạo, **không đổi được** về sau.
- Từ lúc tạo, mọi thay đổi nhóm (tên, thành viên, chủ, xoá, khôi phục) chỉ `GLOBAL_ADMIN` làm được (403 `group_is_privileged`), kể cả khi nhóm chưa giữ vai trò nào. Chủ nhóm không tự sửa
  thành viên, không ai xin vào hay tự vào được. Thành viên là người của tổ chức: không nhóm khác, không khách, không tài khoản tài nguyên.
- Tìm các nhóm này: `GET groups?filter=isAssignableToRole eq true` (cả `/directory/v1`).
- `POST admin-role-assignments` nhận `groupId` **thay** `userId` (đúng một trong hai). Người trong nhóm có vai trò ngay; ra khỏi nhóm, gỡ vai trò khỏi nhóm hoặc xoá nhóm thì hết ngay.
  Mỗi người đổi vai trò có một `user.admin_roles_changed` (mục 7.2).
- `GET admin-role-assignments`: mỗi dòng thêm `groupId`, `groupName`. `userId` rỗng = nhóm giữ; có cả hai = người này có vai trò **qua** nhóm (`DELETE` dòng đó → 409 `role_from_group`).
  `GET me/admin-access`: mỗi vai trò thêm `groupId`, `groupName` (`null` = gán thẳng); cùng một vai trò có thể có hai dòng.
- `bid_admin_roles` và mọi phép kiểm quyền coi vai trò qua nhóm như gán thẳng. Riêng **người quản trị toàn cục cuối cùng** và **tài khoản khẩn cấp** chỉ tính người được gán thẳng: sửa nhóm không
  bao giờ làm tổ chức mất người quản trị. `PLATFORM_ADMIN` không gán được cho nhóm; vai trò kích hoạt khi cần (eligible) vẫn chỉ cho người.

**Quan hệ đối tác (1.87, B-58, docs/00 D170).** Một tổ chức (đối tác) quản trị tổ chức khác (khách) bằng các vai trò khách đã nhận, tới ngày khách đã nhận. Đọc cần `roles.read`, thay đổi cần `roles.write`.

- **Phía đối tác.** `GET customers/delegable-roles` → mã các vai trò uỷ thác được (không có vai trò nào cấp được vai trò). `POST customers/invitations`
  `{ "name": "1–128 ký tự", "roles": ["USER_ADMIN"], "days": 1–730 }` → `{ "id", "code", "expiresAt" }`: `code` chỉ có trong trả lời này, dùng một lần, 30 ngày. `GET customers/invitations` →
  `[{ "id", "name", "roles", "days", "status": "PENDING"|"EXPIRED"|"DECLINED"|"WITHDRAWN", "createdAt", "expiresAt" }]`. `DELETE customers/invitations/{id}` rút lại.
- `GET customers`, `GET customers/{id}` → `{ "id", "name", "customerTenantId", "customerName", "customerDomain", "status": "ACTIVE"|"ENDED"|"EXPIRED", "roles", "days", "people", "acceptedAt", "endsAt",
  "endedAt", "endedBy": "CUSTOMER"|"PARTNER"|"EXPIRY"|null }`; `people` = `[{ "userId", "displayName", "userPrincipalName", "roles", "lastSignInAt" }]`. Tên miền là tên miền đã xác minh, `null` nếu chỉ có
  tên miền của nền tảng. `PUT customers/{id}/people` `{ "people": [{ "userId", "roles" }] }` là **cả danh sách** (≤ 100 người, thành viên đang hoạt động). `POST customers/{id}/end` rút lui.
- **Phía khách.** `POST partners/invitations/look` `{ "code" }` → `{ "name", "partnerName", "partnerDomain", "roles", "days", "expiresAt" }`. `POST partners/invitations/accept` `{ "code", "roles" }`: `roles` là
  một phần hoặc cả các vai trò của lời mời; phiên phải có MFA (403 `partner_mfa_required` → đăng nhập lại với `acr_values=mfa`). `POST partners/invitations/decline` `{ "code" }`.
- `GET partners`, `GET partners/{id}`: như `customers` với `partnerTenantId`, `partnerName`, `partnerDomain`; `people[].userId` luôn `null`. `DELETE partners/{id}/roles/{role}` gỡ một vai trò (vai trò cuối
  cùng = kết thúc), `POST partners/{id}/end` kết thúc. Có hiệu lực ngay: phiên và thẻ của người đối tác bị từ chối ở yêu cầu kế tiếp.
- **Vào tổ chức khách**: đưa trình duyệt tới `{issuer}/partner/{id}/start?returnUrl=…` (`returnUrl`: trang của BlueID, hoặc địa chỉ cùng gốc với một redirect URI đã đăng ký của BlueAdmin; khác thì về cổng).
  BlueID đòi đăng nhập ở nhà và MFA, rồi mở phiên ở tổ chức khách; BlueAdmin xin thẻ như bình thường và nhận `tid` của khách, `acct = partner`. Một trình duyệt mỗi lúc ở **một** tổ chức; về nhà:
  `{issuer}/switch?tenant=<tid nhà>&ReturnUrl=…` (`ReturnUrl` theo cùng luật với `returnUrl` ở trên). Mọi đường `/admin/v1` theo đúng vai trò đã nhận, như quản trị viên của khách.
- **Đăng nhập lại** (`prompt=login`, `max_age`) luôn là ở tổ chức **nhà**. Muốn trở lại đúng khách sau đó, gửi kèm `bid_tenant=<tid khách>` và `acr_values=urn:blueid:acr:mfa` trong cùng yêu cầu authorize: BlueID đưa
  người đó vào lại và thẻ có `tid` của khách, `auth_time` là lần đăng nhập vừa xong. Không gửi `bid_tenant` thì thẻ là của tổ chức nhà — BlueAdmin **PHẢI** so `tid` trước khi làm tiếp. `/switch?tenant=<tid khách>` cũng vào được như vậy.
- Người của đối tác không có trong `users`, `/directory/v1`, SCIM, nhóm, giấy phép; `/directory/v1` trả 403 `guest_directory_limited`; authorize của sản phẩm khác trả `access_denied`. Trong
  `GET admin-role-assignments` họ là dòng có `partnershipId`, `partnerName` (`DELETE` → 409 `role_from_partner`). Nhật ký ghi `partner: <tên người> (<tên đối tác>)`.
- `GET /me/v1` thêm `partnerHomeTenantId` (chỉ với phiên đối tác). Quản trị viên toàn cục của khách nhận thư khi còn 30, 7 và 1 ngày; không tự gia hạn.

**Nhóm trong đơn vị (1.48, B-40, docs/00 D126).** Một nhóm thuộc nhiều nhất một đơn vị; đơn vị chỉ quyết định **ai quản lý** nhóm, không đổi thành viên.

- Group có thêm `orgUnitId` (null = không thuộc đơn vị), cũng ở `/directory/v1`; lọc: `filter=orgUnitId eq "<id>"` (đúng đơn vị đó, không gồm đơn vị con). `POST groups` nhận
  `orgUnitId`; `PUT groups/{id}/org-unit` `{ "orgUnitId": "…"|null }` → 200, trả nhóm. Sản phẩm nhận `group.updated` với `changed` có `orgUnitId`.
- Vai trò theo đơn vị có quyền nhóm (`GROUPS_ADMIN`, `USER_ADMIN`; chỉ đọc: `SECURITY_ADMIN`…; vai trò tự tạo chỉ gồm quyền người và nhóm) dùng được mọi đường `groups…` với
  nhóm của đơn vị mình và đơn vị con: danh sách và nhóm đã xoá chỉ gồm nhóm đó, nhóm khác → 404 `group_not_found`.
- Quản trị viên theo đơn vị: tạo nhóm hoặc chuyển nhóm chỉ vào đơn vị trong phạm vi (không thì 403 `org_unit_outside_scope`); thêm thành viên, chủ sở hữu, nhóm con chỉ từ
  người (404 `user_not_found`) và nhóm (404 `group_not_found`) trong phạm vi; gỡ thì ai cũng được; xem đủ thành viên của nhóm mình, kể cả người ngoài đơn vị. Không
  dùng được quy tắc động (403 `group_rule_tenant_wide`), không gán giấy phép hay vai trò ứng dụng cho nhóm (cần quyền toàn tenant). Nhóm đặc quyền vẫn 403 `group_is_privileged`.
- (Ghi rõ ở 1.51) Để hiện biểu mẫu nhóm, vai trò theo đơn vị có `directory.users.read` (mọi vai trò dựng sẵn nêu trên) đọc được `GET domains` (mọi tên miền, có `verified`) và
  `GET org-units` (**cả cây**, có tên) — lọc theo `orgUnitIds` của `me/admin-access`. Vai trò tự tạo chỉ có quyền nhóm mà thiếu `directory.users.read` → 403.
- Đơn vị còn nhóm thì không xoá được (409 `org_unit_not_empty`). Khôi phục nhóm khi đơn vị đã bị xoá → nhóm trở lại không thuộc đơn vị nào.

**Nhóm không chủ: thành viên nhận làm chủ (1.53, B-45, docs/00 D131).** Bên gọi xin đường dẫn cho từng thành viên rồi tự gửi (BlueID không gửi thư); thành viên mở đường dẫn,
đăng nhập, đồng ý và thành chủ sở hữu.

- `POST groups/{id}/owner-claims` (`directory.groups.write`, cả vai trò theo đơn vị) hoặc, khi không có ai đăng nhập, `POST /directory/v1/groups/{id}/ownerClaims` (thẻ ứng dụng của
  BlueAdmin, `directory.groups.owner_claims`, `tenant=<tid>`): `{ "userIds": [1–100], "expiresInDays": 1–30 }` (mặc định 7) → 200
  `{ "links": [{ "userId", "url", "expiresAt" }], "skipped": [{ "userId", "code" }] }`. `url` là địa chỉ đầy đủ ở cổng BlueID.
- `code` của người bị bỏ qua: `not_member` (không là thành viên trực tiếp), `not_eligible` (khách, tài khoản tài nguyên, đang khoá), `declined` (đã từ chối nhóm này trong 90 ngày
  qua), `out_of_scope` (ngoài đơn vị của quản trị viên). Mở rộng được.
- Mỗi đường dẫn chỉ dùng được bởi **đúng người đó**, một lần, tới `expiresAt`; xin lại thì đường dẫn trước của người đó hết hiệu lực. `url` chỉ có trong trả lời này: đừng ghi nhật ký.
- Nhóm đã có chủ (tài khoản còn tồn tại, kể cả đang khoá) → 409 `group_has_owner`. Nhóm động, đồng bộ → 422 `group_managed_elsewhere`; nhóm đặc quyền → 422 `group_privileged`.
- Người đồng ý đầu tiên thành chủ; người sau thấy "nhóm đã có chủ". Sản phẩm nhận `group.updated` với `changed` có `owners`. Nhật ký: `group.owner_links_issued`,
  `group.owner_added` (có `link`), `group.owner_claim_declined`.
- Cổng dùng `POST /me/v1/owner-claims/view|accept|decline` `{ "code" }`; đường dẫn sai, hết hạn, của người khác, hoặc người đã rời nhóm → 404 `owner_claim_invalid`.

**Tổ chức duyệt phiên hỗ trợ (1.47, B-39, docs/00 D125).** Mặc định tắt: phiên hỗ trợ của người điều hành nền tảng (mục 9) mở ngay như trước.

- `GET|PUT /admin/v1/policies/support-access` `{ "approvalRequired": bool }`. Đọc: `policies.read`; bật/tắt và quyết định: `roles.write` (quản trị viên toàn cục).
- `GET policies/support-access/requests` (`policies.read`; mới nhất trước, tối đa 200) → `{ id, userId, userPrincipalName, operatorName, reason, minutes,
  requestedAt, expiresAt, status, decidedAt, decidedBy, startedAt }`, `status` = `PENDING` | `APPROVED` | `DENIED` | `EXPIRED` (hết hạn mà chưa mở phiên);
  `startedAt` khác null = phiên đã được mở. `POST policies/support-access/requests/{id}/approve|deny` (không thân) → 200, trả yêu cầu.
- Yêu cầu hết hạn 12 giờ sau khi gửi, dù đã duyệt hay chưa. Sai: 404 `support_request_not_found`, 409 `support_request_decided` / `support_request_expired`.
- Quản trị viên toàn cục nhận thư khi có yêu cầu; người điều hành nhận thư khi có quyết định. Nhật ký kiểm toán của **cả hai** bên: `support.requested`,
  `support.request_approved`, `support.request_denied`, rồi `support.granted` (có `requestId`) khi mở; `policy.support_access_changed` ở tổ chức.

**Lỗi giấy phép (1.45, B-37, docs/00 D123).** `GET license-errors?sku=&userId=&groupId=&top=50&cursor=&count=true` (`licenses.read`) → trang
`{ userId, userPrincipalName, displayName, sku, groupId|null, groupName|null, code, since }`: mỗi lượt gán đang **không cho người đó giấy phép**
(`groupId` null = gán trực tiếp). Một người có thể có nhiều dòng (nhiều SKU, nhiều nhóm). Xếp theo tên đăng nhập.

| `code` | Nghĩa | Hết khi |
|---|---|---|
| `license_subscription_missing` | Tổ chức chưa có gói của SKU | Có gói |
| `license_subscription_expired` | Gói hết hạn (`since` = lúc hết hạn, hoặc lúc gán nếu gán sau đó) | Gia hạn |
| `license_subscription_suspended`, `license_subscription_not_started` | Gói đang ngưng / chưa tới ngày bắt đầu | Gói chạy |
| `resource_account_unlicensed` | Tài khoản tài nguyên ở trong nhóm có giấy phép | Đưa nó ra khỏi nhóm, hoặc bỏ qua (không ảnh hưởng gì) |

- Tính từ dữ liệu lúc gọi, không lưu: **không có lệnh "thử lại"** — nguyên nhân hết là giấy phép có hiệu lực ngay và dòng biến mất. Kiểm lại một
  người: gọi với `userId`.
- **Hết ghế không nằm ở đây.** BlueID không bao giờ để người vượt ghế: gán, thêm vào nhóm, đổi luật nhóm động, khôi phục mà vượt ghế thì cả thao tác bị
  từ chối 409 `license_seats_exhausted` (tham số `sku`), không ai ở trạng thái chờ. Số ghế còn lại: `GET subscriptions` (`seats` − `used`).

**Thay đổi gói đã hẹn (1.50, B-41, docs/00 D128).** Mỗi gói ở `GET subscriptions` (và chi tiết tenant của người điều hành) có `scheduledChanges`, sắp theo ngày:

```json
[{ "id": "…", "kind": "SEATS", "effectiveAt": "2027-01-01T00:00:00Z", "seats": 50, "toSku": null, "status": "PENDING", "failureCode": null },
 { "id": "…", "kind": "SKU", "effectiveAt": "2027-02-01T00:00:00Z", "seats": null, "toSku": "mail.premium", "status": "PENDING", "failureCode": null },
 { "id": null, "kind": "END", "effectiveAt": "2027-12-31T17:00:00Z", "seats": null, "toSku": null, "status": "PENDING", "failureCode": null }]
```

- `END` = `validTo` của gói (không gia hạn), không có `id`: đổi bằng `PUT` gói. `kind` có thể thêm giá trị ở bản sau; gặp giá trị lạ thì chỉ hiện ngày.
- Chỉ người điều hành nền tảng hẹn và huỷ (`platform.subscriptions.write`): `POST /admin/v1/platform/tenants/{id}/subscriptions/{sku}/changes`
  `{ "effectiveAt", "seats"?, "toSku"? }` → 201; `DELETE …/subscription-changes/{changeId}` huỷ thay đổi đang chờ hoặc bỏ dòng `FAILED`. Quản trị viên của tổ chức chỉ xem.
- Có hiệu lực trong vòng một phút sau `effectiveAt`. `toSku` là SKU khác của **cùng sản phẩm** mà tổ chức chưa có: mọi lượt gán (người, nhóm), yêu cầu giấy phép đang
  chờ, thay đổi hẹn sau, chính sách tự nhận và quy trình vòng đời chuyển theo; `limits` riêng của gói cũ bị bỏ. Sản phẩm nhận `tenant.subscription_changed` (SKU cũ `live: false`,
  SKU mới `live: true`) và `user.license_changed` như mọi thay đổi khác.
- Không thực hiện được (`license_seats_in_use`, `subscription_not_active`, `subscription_exists`) → gói giữ nguyên, dòng thành `FAILED` kèm `failureCode`, quản trị viên toàn cục
  và người điều hành nhận thư; không tự thử lại.

**Tên miền nền tảng và tên miền dự phòng (1.55, B-48, docs/00 D133).** Tên miền nền tảng là `{tên}.{BID_PLATFORM_DOMAIN}`, do BlueID cấp nên dùng được ngay, không cần DNS. Mỗi tổ
chức có sẵn `{slug}` và thêm được, tối đa 5; một trong số đó là **dự phòng**: tên miền tổ chức luôn giữ. Quyền: đọc như `GET domains`, ghi `tenant.domains.write`.

- `GET domains/platform` → `{ "suffix": "blue.example"|null, "max": 5, "used": 1 }`. `suffix` null = hệ thống không cấp: ẩn nút thêm.
- `POST domains/platform` `{ "name": "acme-group" }` → như một dòng `GET domains` (đã `verified`). Tên: chữ thường, số, gạch nối, ≤ 63. Sai → 400 `slug_invalid`, tên hệ thống dùng →
  400 `slug_reserved` (trường `name`); đang hoặc **từng** thuộc tổ chức khác → 409 `domain_taken`; đã có → 409 `domain_exists`; đủ số → 409 `platform_domain_limit`; không cấp → 422
  `platform_domain_unavailable`.
- `GET domains` có thêm `isPlatform`, `isFallback` (nhiều nhất một). `POST domains/{id}/fallback` → 200; tên miền riêng của tổ chức → 422 `domain_not_platform`.
- `DELETE domains/{id}`: tên miền dự phòng → 409 `domain_is_fallback`. Tên miền mặc định vẫn 409 `domain_is_default`, trừ khi gửi `?useFallback=true`: bỏ được, và tên miền dự phòng
  thành mặc định. Còn người hay địa chỉ dùng → 409 `domain_in_use` như trước: BlueID không tự đổi tên đăng nhập của ai.
- Sản phẩm nhận `tenant.domain_verified` khi thêm, `tenant.domain_removed` khi bỏ. Nhật ký: `tenant.domain_added`, `tenant.domain_fallback`, `tenant.domain_default`.

**Bật tắt ứng dụng trong gói (1.54, B-46, docs/00 D132).** Quyền như gán giấy phép (`licenses.write`); `GET groups/{id}/license-plans` như đọc nhóm.

- `GET subscriptions` có thêm `servicePlans: [{ "id", "name" }]` (rỗng = SKU không tách ứng dụng con: đừng hiện công tắc).
- Lúc gán: `POST users/{id}/licenses` và `POST groups/{id}/licenses` nhận thêm `disabledPlans` (không gửi = bật hết).
- Sau đó: `PUT users/{id}/licenses/{sku}` → như `GET users/{id}/licenses`; `PUT groups/{id}/licenses/{sku}` → như `GET groups/{id}/license-plans`; thân `{ "disabledPlans": [] }`,
  **thay cả danh sách** của lượt gán đó. Không có lượt gán → 404 `license_not_assigned`; `id` SKU không khai → 400 `service_plan_unknown` (trường `disabledPlans`).
- `GET groups/{id}/license-plans` → `[{ "sku", "plans": [{ "id", "name" }], "disabledPlans": [] }]`. `GET groups/{id}/licenses` giữ nguyên (danh sách SKU).
- Nhiều lượt gán cùng SKU (trực tiếp, qua nhóm), hay nhiều SKU có cùng `id`: ứng dụng con bật khi **ít nhất một** lượt gán bật nó. `plans[].enabled` của giấy phép một người tính
  theo mọi lượt gán của SKU đó; `disabledPlans` chỉ là của lượt gán trực tiếp.
- Tắt hết ứng dụng con vẫn chiếm một ghế và `lic` vẫn có SKU. Tổ chức chuyển SKU (1.50): phần tắt theo sang, `id` nào SKU mới không khai thì bỏ qua.
- Có hiệu lực ở thẻ kế tiếp; sản phẩm biết ngay qua `user.license_changed`. Nhật ký: `license.assigned` (thêm `disabledPlans`), `license.plans_changed`.

**Chủ đề theo nhóm và logo nền tối (1.51, B-43, docs/00 D129).** Quyền: đọc như `GET branding`, ghi `tenant.settings.write`. Ảnh logo: PNG, 16–1024 px mỗi cạnh, ≤ 256 KB, base64
trong `{ "png" }`, như `PUT branding/logo`.

- `PUT/DELETE branding/logo-dark`: logo của tổ chức cho nền tối. `GET branding` có thêm `hasDarkLogo`, `darkLogoVersion`. Trang đăng nhập tự dùng logo này khi trình duyệt ở chế
  độ tối; không có thì dùng `logo` ở cả hai chế độ.
- `GET branding/themes` → `[{ id, name, accentColor, groups: [{ id, displayName }], hasLogo, hasDarkLogo, logoVersion }]`, theo thứ tự ưu tiên; nhóm đã xoá không còn trong `groups`.
  `POST branding/themes` (201) và `PUT branding/themes/{id}` nhận `{ "name", "accentColor", "groupIds" }`: tên 1–64 ký tự, không trùng; màu theo luật của `branding`
  (`#rrggbb`, tương phản với trắng ≥ 4,5); 1–20 nhóm. Tối đa **năm** chủ đề (409 `theme_limit`). `DELETE branding/themes/{id}`,
  `PUT/DELETE branding/themes/{id}/logo|logo-dark`.
- `PUT branding/themes/order` `{ "ids": [mọi chủ đề, trước tới sau] }`: người thuộc nhóm (tính bắc cầu) của nhiều chủ đề nhận chủ đề đứng trước.
- **Sản phẩm đọc** `GET /directory/v1/users/{id}/theme` (cổng: `GET /me/v1/theme`):

```json
{ "themeId": "…", "name": "Công ty Acme", "accentColor": "#0b4f2a", "logoUrl": "https://id.example.com/branding/…/logo?v=3", "logoDarkUrl": null }
```

  `themeId` null = thương hiệu của tổ chức. `name` luôn là tên tổ chức. `accentColor` null = màu của sản phẩm. `logoUrl` null = không có logo; `logoDarkUrl` null = dùng `logoUrl`
  cho cả nền tối. Hai địa chỉ ảnh là công khai (không cần thẻ), giữ được 5 phút, `v` đổi khi ảnh đổi. Chủ đề không có logo nào thì nhận logo của tổ chức; chủ đề chỉ có logo sáng
  thì `logoDarkUrl` null chứ không lấy logo tối của tổ chức.
- Không có sự kiện khi chủ đề đổi: sản phẩm đọc lại sau 5 phút. Trang đăng nhập luôn dùng thương hiệu của tổ chức, vì lúc đó chưa biết người đăng nhập là ai.

**Địa chỉ phụ của nhóm (1.44, B-36, docs/00 D122).** `POST groups/{id}/aliases` `{ "address" }`, `DELETE groups/{id}/aliases/{address}`
(`directory.groups.write`; nhóm đặc quyền cần quản trị viên toàn cục như mọi thay đổi nhóm đó) → 200, trả Group.

- Địa chỉ ở tên miền đã xác minh của tổ chức (422 `domain_not_verified`), duy nhất với mọi người và nhóm (409 `address_taken`). Nhóm `SECURITY` không có thư → 400
  `group_mail_not_allowed` (trường `address`). Gỡ: không có 404 `address_not_found`; địa chỉ chính 422 `address_is_primary`.
- Đổi địa chỉ chính: `PATCH groups/{id}` `{ "mail" }`. Đã có chủ → 409 `group_mail_taken`, không đổi gì. Địa chỉ chính cũ **không được giữ** (ai cũng dùng lại
  được ngay; muốn giữ thì thêm nó làm địa chỉ phụ sau khi đổi); địa chỉ phụ giữ nguyên. `mail` là một địa chỉ phụ của chính nhóm → địa chỉ đó thành địa chỉ chính.
- Xoá nhóm thả mọi địa chỉ của nó; khôi phục trả lại đủ, một địa chỉ đã có chủ mới → 409 `group_mail_taken`, không khôi phục gì (như 1.25).
- Sự kiện: thêm/gỡ địa chỉ phụ → `group.updated` `changed: ["addresses"]`; đổi địa chỉ chính → `changed: ["mail"]` như cũ (đọc lại `addresses` cả khi thấy
  `mail`). BlueMail nhận thư ở mọi địa chỉ qua `by-address` (mục 10) hoặc `addresses` của delta.

**Khôi phục người đã xoá (1.43, ghi rõ, B-33, B-47, docs/00 D121).** Trong 30 ngày chờ xoá hẳn, tên đăng nhập và **mọi** địa chỉ của người đã xoá vẫn là của
họ: tạo người, đổi tên, thêm địa chỉ phụ hay đặt địa chỉ nhóm trùng → 409 `upn_taken`/`address_taken`/`group_mail_taken`. Vì vậy `POST users/{id}/restore` (không thân)
**không bao giờ gặp trùng tên hay địa chỉ** và trả lại đúng tên, địa chỉ cũ; không cần tên thay thế. Muốn dùng lại tên ngay: `DELETE users/{id}/permanent`
người đã xoá (không hoàn tác được). Muốn khôi phục dưới tên khác: khôi phục rồi `rename` (tên cũ thành địa chỉ phụ, gỡ được).

- Từ chối, không đổi gì: không có / chưa xoá 404 `user_not_found`; quá 30 ngày 409 `user_restore_window_passed`; hết ghế 409 `license_seats_exhausted`
  (kèm `sku`); `externalId` nay thuộc người khác (SCIM) 409 `external_id_taken`.
- Người trở lại ở trạng thái **đang bật**, kể cả khi bị chặn trước lúc xoá. Đơn vị đã bị xoá trong lúc đó → người trở lại không thuộc đơn vị nào.

**Xoá trường và tạo người theo đơn vị (1.43, ghi rõ, B-35).**

- `PATCH users/{id}`: vắng mặt hoặc `null` = giữ nguyên; `""` = xoá, với `givenName`, `familyName`, `jobTitle`, `department`, `office`, `mobilePhone`,
  `businessPhone`, `locale`, `timeZone`, `hourCycle`, `employeeId`, `usageLocation`, `pronouns`, `namePronunciation`, `location`, `employeeHireDate`,
  `employeeLeaveDate`. `displayName` không xoá được (`""` → 400 `display_name_invalid`); `capacity` chỉ đổi được.
- `POST users` với `orgUnitId`: người chỉ có `USER_ADMIN` theo đơn vị tạo được người trong đơn vị của mình và mọi đơn vị con; thiếu `orgUnitId`, đơn vị
  ngoài phạm vi hoặc không có → 403 `org_unit_outside_scope`. Vai trò toàn tenant: đơn vị không có → 404 `org_unit_not_found`. Cả hai: không tạo ai.
  Để hiện biểu mẫu, người đó đọc được `GET domains` (mọi tên miền, có `verified`) và `GET org-units` (**cả cây** của tổ chức, có tên) — lọc theo
  `orgUnitIds` của `me/admin-access`.
- `POST users` bắt buộc `userPrincipalName`, `displayName`, `password` (thiếu → 400 `bad_request`, `field` chỉ trường); khác `POST /directory/v1/users`, nơi `password`
  bỏ trống được (mục 8.4).
- `USER_ADMIN` (cả tổ chức hay theo đơn vị) **không** đặt lại mật khẩu, MFA hay thu hồi phiên: `directory.users.security` thuộc `HELPDESK_ADMIN`, `SECURITY_ADMIN`,
  `GLOBAL_ADMIN`. Người cần cả hai thì gán thêm `HELPDESK_ADMIN` ở cùng phạm vi.

**Ảnh của người dùng (1.43, ghi rõ, B-34, docs/00 D120).** `PUT users/{id}/photo` (`directory.users.write`, người trong phạm vi của người gọi; dùng được
cả cho khách và tài khoản tài nguyên; người dùng tự đổi ảnh của mình bằng `PUT /me/v1/photo` cùng thân):

```json
{ "sizes": { "48": "<base64>", "96": "<base64>", "240": "<base64>" } }
```

- Phải có **đủ và chỉ** ba khoá `48`, `96`, `240` (viết đúng như vậy) — thiếu, thừa, khoá khác → 400 `photo_sizes_required` (trường `sizes`), không đổi gì.
- Mỗi giá trị là base64 thường (RFC 4648 mục 4, **không** phải `data:` URL) của một ảnh **PNG hoặc JPEG, vuông, đúng số pixel của khoá, tối đa 256 KB
  (262 144 byte, tính trên ảnh, không tính base64)**; ba ảnh có thể khác loại. Sai một ảnh → 400 `photo_invalid` (trường `sizes.<cỡ>`), ảnh cũ giữ nguyên.
  WebP, GIF, SVG không nhận.
- BlueID **không thu nhỏ, không mã hoá lại**: phía gửi cắt vuông, thu nhỏ và bỏ siêu dữ liệu (EXIF, vị trí chụp) trước khi gửi — vẽ lại qua canvas của
  trình duyệt là đủ.
- Xong → 200, `data = null`; `photo.etag` của người đó đổi, sản phẩm nhận `user.updated` với `changed: ["photo"]`; nhật ký `user.photo_set` (không có nội dung ảnh).
- Gỡ ảnh: `DELETE users/{id}/photo` (200 kể cả khi không có ảnh; `user.photo_removed`). **Lưu ý:** `PUT` có `sizes` vắng mặt hoặc `null` cũng là gỡ ảnh.
- Đọc: `GET users/{id}/photo?size=48|96|240` (mặc định 96; `directory.users.read`) trả chính byte đã gửi; không có ảnh hoặc cỡ khác → 404 `photo_not_found`.

**Vai trò của chính người gọi (1.42, B-32, docs/00 D114).** `GET me/admin-access` (mọi người có phiên, kể cả không có vai trò nào; thẻ
`admin.read` của BlueAdmin hoặc cookie cổng):

```json
{ "tenantPermissions": [], "orgUnitPermissions": ["directory.users.read", "directory.users.write"],
  "roles": [ { "role": "USER_ADMIN", "scope": "ORG_UNIT", "orgUnitId": "…", "orgUnitName": "Phòng Kinh doanh", "orgUnitIds": ["…", "…"],
               "permissions": ["directory.users.read", "directory.users.write"], "expiresAt": null } ] }
```

- Mỗi lượt gán còn hiệu lực một dòng (vai trò kích hoạt đúng lúc có `expiresAt`). `scope` `TENANT` hoặc `ORG_UNIT`; với `ORG_UNIT`, `orgUnitIds` = đơn vị
  đó **và mọi đơn vị con** (phạm vi luôn gồm cây con), `permissions` = chỉ những quyền vai trò theo đơn vị được dùng — quản lý người
  (`directory.users.read|write|security`) và (1.48) nhóm (`directory.groups.read|write`). Lượt gán ở đơn vị đã xoá không hiện (không với tới ai). `tenantPermissions` = quyền toàn tenant;
  `orgUnitPermissions` = quyền chỉ có theo đơn vị (không lặp quyền đã có toàn tenant). Vai trò quản trị sản phẩm có `permissions = []`.
- Người **chỉ** có vai trò theo đơn vị lấy được thẻ `admin.read`/`admin.readwrite` và gọi `/admin/v1` như mọi người: `GET users` chỉ trả người của
  các đơn vị trong phạm vi (cây con), người ngoài phạm vi → 404 `user_not_found` ở mọi đường `users/{id}…`; (1.48) nhóm cũng vậy, xem "Nhóm trong đơn vị"; việc cần quyền toàn tenant
  (chính sách, ứng dụng, vai trò…) → 403 `forbidden`. BlueID vẫn tự kiểm mọi lần gọi; câu trả lời này chỉ để BlueAdmin hiện đúng phần được làm.

**Tự đăng ký (1.42, docs/00 D113, docs/13 dòng 15f).** `GET|PUT policies/self-service-signup` (đọc `policies.read`, ghi `policies.write`):

```json
{ "enabled": true, "domains": ["acme.vn"], "groups": [ { "id": "…", "displayName": "Nhân viên mới" } ] }
```

- PUT gửi `{ "enabled", "domains": string[], "groupIds": uuid[] }` (cả khối; bỏ danh sách = rỗng). Mặc định (chưa đặt): tắt. `domains`: tên miền
  **đã xác minh** của tenant, **không** chuyển đăng nhập sang IdP của tổ chức (mục 9), tối đa 50; bật mà không có tên miền nào → lỗi. `groupIds`:
  nhóm **tĩnh** quản lý trong BlueID (không nhóm động, không nhóm SCIM/LDAP), tối đa 10, **không** nhóm đặc quyền (cấp vai trò sản phẩm hoặc có tên
  trong chính sách truy cập có điều kiện). Tenant nền tảng không bật được.
- Người dùng: trang `/signup` (liên kết "Chưa có tài khoản?" ở trang đăng nhập chỉ hiện khi có tổ chức bật) → gõ địa chỉ thư → nếu tên miền thuộc
  tenant đã bật và địa chỉ chưa thuộc tài khoản nào, BlueID gửi **đến chính địa chỉ đó** một liên kết dùng một lần (1 giờ; tối đa 3 lần/giờ mỗi
  địa chỉ). Trang trả lời giống hệt nhau và cùng thời gian dù có gửi hay không. Mở liên kết → chọn tên và mật khẩu (chính sách mật khẩu của tenant)
  → tài khoản `accountType = MEMBER`, `source = LOCAL`, UPN = địa chỉ thư, vào các nhóm của chính sách; **không** giấy phép, **không** vai trò.
  Không tạo phiên: người đó đăng nhập như mọi người (bắt đăng ký yếu tố thứ hai, truy cập có điều kiện…).
- Sự kiện: `user.created` như mọi người mới (`source = local`), `group.membership_changed` cho từng nhóm. Nhật ký: `user.signed_up`,
  `policy.self_service_signup_changed`. Tắt chính sách → liên kết đã gửi hết hiệu lực ngay; liên kết cũng hết hiệu lực khi tên miền bị gỡ khỏi
  chính sách, chuyển sang IdP, hoặc địa chỉ đã có tài khoản.
- Sai: tên miền → 400 `signup_domain_invalid` (trường `domains[i]` hoặc `domains`); nhóm → 400 `signup_group_invalid` (`groupIds[i]`), nhóm đặc quyền →
  400 `signup_group_privileged`; tenant nền tảng → 400 `policy_value_invalid` (`enabled`).

**Đăng nhập bằng chứng chỉ (1.42, docs/00 D117, docs/13 dòng 5i).** Đọc `policies.read`, ghi `policies.write`.

```json
GET policies/certificate-auth → { "available": true, "enabled": true, "userBinding": "UPN", "multiFactor": false }
GET certificate-authorities → [ { "id": "…", "name": "CA gốc", "subject": "CN=…", "thumbprint": "<sha256 hex>", "isRoot": true,
  "notAfter": "…", "crlUrl": "http://pki.acme.vn/root.crl", "crl": "CURRENT", "crlNextUpdate": "…", "createdAt": "…" } ]
```

- `available`: bản cài có đăng nhập bằng chứng chỉ (người vận hành đặt `BID_CERTAUTH_HOST`, docs/04); `false` thì chính sách vẫn ghi được nhưng không
  ai thấy cách đăng nhập này. PUT `policies/certificate-auth` gửi `{ "enabled", "userBinding": "UPN" | "EMAIL", "multiFactor" }`. Mặc định: tắt, `UPN`.
  `UPN` = tên người dùng chính (SAN otherName `1.3.6.1.4.1.311.20.2.3`), `EMAIL` = SAN rfc822Name; giá trị phải **bằng** tên đăng nhập của người
  (không phân biệt hoa thường). `multiFactor = true` chỉ khi khoá riêng nằm trên thẻ/token có PIN: khi đó `amr` có `mfa` và không hỏi bước hai.
  Bật mà không có CA gốc nào → 400 `certificate_auth_no_root`; `userBinding` khác → 400 `policy_value_invalid`.
- `POST certificate-authorities` `{ "name", "certificate": PEM hoặc base64 DER, "crlUrl": http(s) hoặc null }`; `PUT certificate-authorities/{id}`
  `{ "name", "crlUrl" }` (đổi địa chỉ thì bỏ danh sách đã tải); `DELETE certificate-authorities/{id}` (gỡ CA gốc cuối cùng → chính sách tự tắt).
  Chứng chỉ phải là CA (basic constraints), còn hạn, RSA ≥ 2048 hoặc EC; tự ký = CA gốc, còn lại là CA trung gian (chỉ dùng để dựng chuỗi).
  Tối đa 20 mỗi tenant. Lỗi: `certificate_authority_invalid`, `certificate_private_key` (dán cả khoá riêng), 409 `certificate_authority_exists`,
  `certificate_authorities_too_many`, 404 `certificate_authority_not_found`. `crl`: `NONE` (không có địa chỉ: không kiểm thu hồi), `PENDING` (chưa
  tải), `CURRENT` (đã tải, còn hạn tới `crlNextUpdate`).
- Người dùng: sau bước tên, trang mật khẩu có liên kết "Đăng nhập bằng chứng chỉ" (hiện theo **tên miền**, không lộ tài khoản có tồn tại hay không) →
  host riêng `BID_CERTAUTH_HOST`, nơi proxy hỏi trình duyệt chứng chỉ → BlueID dựng chuỗi chỉ tới CA gốc của **chính tenant** (không dùng kho tin cậy
  của máy, không tải chứng chỉ trung gian), kiểm hạn, Key Usage `digitalSignature`, EKU `clientAuth` hoặc đăng nhập thẻ thông minh, và danh sách thu
  hồi của từng CA có `crlUrl` (chữ ký của CA, `nextUpdate`; không tải được → **từ chối**). Đúng → quay về host chính bằng mã dùng một lần (2 phút)
  gắn với cookie của trình duyệt đã bắt đầu → tiếp như mọi lần đăng nhập (bước hai/đăng ký yếu tố theo chính sách, truy cập có điều kiện, trạng thái
  tài khoản). Tên miền chuyển sang IdP không dùng được cách này. Từ chối ghi nhật ký đăng nhập với mã `certificate_missing|invalid|untrusted|revoked|
  revocation_unknown|usage|user_mismatch|not_enabled`. Nhật ký quản trị: `certificate_authority.added|changed|removed`, `policy.certificate_auth_changed`.

**Thiết bị của tổ chức (1.56, R16 của BlueDrive, docs/00 D134).** Tổ chức tự cấp chứng chỉ của CA **dành cho thiết bị** cho máy của mình (GPO, công cụ quản lý máy…); trình duyệt
chứng minh nó giữ chứng chỉ đó. Đây không phải quản lý thiết bị: BlueID không biết máy nào, cấu hình ra sao.

- `POST certificate-authorities` thêm `forDevices` (mặc định `false`, không đổi được về sau; có trong `GET`). Hai loại CA tách hẳn: chứng chỉ thiết bị không đăng nhập được, chứng chỉ của
  người không chứng minh thiết bị. `GET/PUT policies/certificate-auth` thêm `checkDevices` (PUT bỏ trường = giữ nguyên); bật mà chưa có CA gốc cho thiết bị → 400
  `certificate_devices_no_root`; gỡ CA gốc cuối cùng cho thiết bị → tự tắt. Cần `available` = `true`.
- Khi bật: lần authorize đầu của mỗi phiên, trình duyệt đi qua `BID_CERTAUTH_HOST` rồi quay lại, yêu cầu tiếp tục **dù kết quả thế nào** (BlueID không chặn ai). `prompt=none` không đi
  qua đó nên có thể vắng claim. Trình duyệt chưa được cấu hình tự chọn chứng chỉ có thể hiện hộp chọn.
- Claim `managed_device` ở ID token và access token: `true` = chứng chỉ hợp lệ, chưa bị thu hồi; `false` = không có hoặc không hợp lệ; **vắng** = không biết (chưa hỏi, chưa bật, không tải được
  danh sách thu hồi, kết quả đã cũ, phiên hỗ trợ, thẻ của device flow — máy nhận thẻ không phải máy đã duyệt).
- Khách: kiểm theo CA của tổ chức **mời** (`tid` của thẻ). Token Exchange chép giá trị của thẻ nguồn.
- Giữa phiên **không có sự kiện**: đọc lại ở mỗi lần làm mới thẻ. `true` giữ 7 ngày (không quá hạn chứng chỉ), `false` 24 giờ, không biết 1 giờ; tắt kiểm tra hay gỡ CA có tác dụng từ thẻ
  kế tiếp. Thu hồi một chứng chỉ có tác dụng ở lần hỏi sau, muốn ngay thì thu hồi phiên. Hết hạn thì claim vắng: sản phẩm chuyển trình duyệt qua authorize (không `prompt=none`) để hỏi lại.

**Quy trình vòng đời (1.42, docs/00 D115, docs/13 dòng 18g).** Quyền `lifecycle.read` / `lifecycle.write` (vai trò `LIFECYCLE_WORKFLOWS_ADMIN`,
quản trị viên toàn cục). `GET|POST lifecycle-workflows`, `PUT|DELETE lifecycle-workflows/{id}`:

```json
{ "id": "…", "name": "Nhân viên mới", "description": null, "kind": "JOINER", "enabled": true, "offsetDays": -1, "orgUnitIds": [],
  "tasks": [ { "type": "ENABLE_ACCOUNT" }, { "type": "ADD_TO_GROUPS", "groupIds": ["…"] }, { "type": "ASSIGN_LICENSES", "skus": ["mail.standard"] } ],
  "createdAt": "…", "updatedAt": "…", "lastRunAt": null }
```

- `kind`: `JOINER` (mốc `employeeHireDate`) hoặc `LEAVER` (mốc `employeeLeaveDate`). `offsetDays` −60..60 (âm = trước mốc). `orgUnitIds`: đơn vị
  cùng cây con; rỗng = mọi thành viên (`accountType = MEMBER`). Tối đa 50 quy trình mỗi tenant, tên duy nhất (409 `lifecycle_workflow_name_taken`).
- Bước (1–10, không lặp, giữ thứ tự): JOINER `ENABLE_ACCOUNT`, `ADD_TO_GROUPS` (`groupIds`: 1–10 nhóm **tĩnh** quản lý trong BlueID, không nhóm đặc
  quyền → `lifecycle_group_privileged`), `ASSIGN_LICENSES` (`skus` 1–10), `SEND_WELCOME_MAIL`, `NOTIFY_MANAGER`; LEAVER `DISABLE_ACCOUNT`,
  `REMOVE_FROM_GROUPS` (mọi nhóm tĩnh quản lý trong BlueID), `REMOVE_LICENSES` (giấy phép gán trực tiếp), `NOTIFY_MANAGER`, `DELETE_ACCOUNT`
  (xoá mềm, khôi phục được 30 ngày; luôn là bước cuối). **Không bước nào gửi mật khẩu hay mã truy cập tạm** (D56). Sai → 400
  `lifecycle_workflow_invalid` / `lifecycle_task_invalid` (trường `tasks[i]…`).
- Chạy: mỗi giờ (tiến trình nền), ngày của tenant theo `defaultTimeZone`; đến hạn khi mốc + `offsetDays` ≤ hôm nay, chạy bù tối đa 7 ngày (quá
  hạn lâu hơn thì bỏ). Mỗi quy trình chạy **một lần** cho mỗi người và mỗi mốc (đổi mốc thì chạy lại). Người giữ vai trò quản trị bất kỳ:
  lượt `SKIPPED` (`admin_role_holder`), không bước nào chạy. Bước lỗi không dừng bước sau; sự kiện như ghi tay (`user.disabled` lý do
  `policy`, `user.deleted`, `group.membership_changed`, `license.*`). Nhật ký: `lifecycle.workflow_created|changed|deleted`, `lifecycle.run_completed`.
- `GET lifecycle-workflows/{id}/runs?top=` (mới nhất trước, ≤ 500): `{ id, workflowId, userId, userPrincipalName, displayName, triggerDate,
  onDemand, status: COMPLETED|FAILED|SKIPPED|RUNNING, results: [ { type, status: DONE|SKIPPED|FAILED, code } ], createdAt, completedAt }`.
- `POST lifecycle-workflows/{id}/run` `{ "userId" }`: chạy ngay cho một thành viên, không xét mốc (`triggerDate = null`, `onDemand = true`).

**Danh xưng, cách đọc tên (1.30, B-24, docs/00 D69).** `GET|PUT policies/profile-fields` (đọc `policies.read`, ghi `policies.write`):
`{ "pronouns": false, "namePronunciation": false }` — mặc định (chưa đặt) cả hai tắt. `ETag`/`If-Match` như `policies/groups` (412
`etag_mismatch`). Bật: trường có trong đối tượng User (8.3), người dùng và quản trị viên sửa được. **Tắt một trường thì xoá giá trị đó
của mọi người** trong tenant (bật lại bắt đầu từ trống), mỗi người có giá trị nhận `user.updated` — không giữ dữ liệu cá nhân tổ chức đã
chọn không dùng.

**Thẻ hồ sơ (1.52, B-44, docs/00 D130).** Tổ chức chọn trường nào hiện khi mở thẻ của một người ở các sản phẩm Blue. `GET|PUT policies/profile-card` (đọc `policies.read`, ghi
`policies.write`; `ETag`/`If-Match` chung với `policies/profile-fields`):

- `GET` → `{ "fields": ["jobTitle", "manager", "extensions.costCenter"], "isDefault": false, "available": [{ "name", "label"|null, "type" }] }`. `available` = mọi trường chọn được:
  `jobTitle`, `department`, `office`, `orgUnit`, `manager`, `mail`, `businessPhone`, `mobilePhone`, `timeZone`, `pronouns`, `namePronunciation`, `employeeId`,
  `employeeHireDate` và `extensions.<tên>` của mọi thuộc tính mở rộng (thuộc tính bảo mật tuỳ chỉnh thì không bao giờ).
- `PUT` `{ "fields": [...] }`: danh sách đầy đủ theo thứ tự; `[]` = chỉ tên và ảnh; `null` = về mặc định (danh xưng, cách đọc tên, chức danh, phòng ban, văn phòng, quản lý, thư,
  hai số điện thoại). Tên lạ hoặc lặp → 400 `profile_card_field_invalid`. Xoá một thuộc tính mở rộng thì nó tự rời danh sách.
- **Sản phẩm đọc** `GET /directory/v1/users/{id}/card` (`directory.read`; `id` như `/users/{id}`):

```json
{ "id": "…", "displayName": "Nguyễn Thị Lan", "accountType": "MEMBER", "photo": { "etag": "…" }, "fields": [
  { "name": "jobTitle", "label": null, "type": "TEXT", "value": "Kế toán trưởng" },
  { "name": "manager", "label": null, "type": "PERSON", "value": { "id": "…", "displayName": "Trần Minh" } },
  { "name": "extensions.costCenter", "label": "Trung tâm chi phí", "type": "TEXT", "value": "CC-42" } ] }
```

  `type` ∈ `TEXT`, `EMAIL`, `PHONE`, `DATE`, `TIME_ZONE` (IANA), `INTEGER`, `BOOLEAN`, `PERSON` (mở rộng được: gặp giá trị lạ thì bỏ trường đó). `label` null = sản phẩm tự đặt nhãn theo
  ngôn ngữ người xem. Trường không có giá trị thì vắng mặt. Đây là lựa chọn **hiển thị**, không phải quyền: đối tượng User (8.3) không đổi. Không có sự kiện khi danh sách đổi; đọc mỗi
  lần mở thẻ, hoặc giữ tối đa 5 phút.

**Liên hệ hỗ trợ, vùng dữ liệu (1.30, B-25, docs/00 D69).** `profile.helpdesk`: `{ "title": "Phòng CNTT", "phone": "+84 24 1234 5678",
"email": "it@acme.vn", "url": "https://it.acme.vn" }` — mọi trường tuỳ chọn; `title` ≤ 100, `phone` như `profile.phone`, `email` hợp
lệ, `url` tuyệt đối `https` ≤ 500 (sai → 400 `profile_url_invalid`). **Khác các trường khác của `profile`**: `PATCH` không có `helpdesk`
giữ nguyên liên hệ đã lưu (máy khách cũ không biết trường này không xoá nhầm); gửi `"helpdesk": {}` để xoá. Sản phẩm đọc ở
`GET /directory/v1/tenant` (8.4). `GET /admin/v1/tenant` thêm `dataRegion` (chỉ đọc; người điều hành nền tảng đặt lúc tạo tenant).

## 9. Token Exchange (RFC 8693) — sản phẩm gọi sản phẩm thay mặt người dùng

`POST /connect/token` với `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
`subject_token=<access token người dùng gửi tới sản phẩm A>`,
`subject_token_type=urn:ietf:params:oauth:token-type:access_token`, `resource=<identifier sản phẩm B>`, `scope=…`;
xác thực máy khách của A bằng `private_key_jwt`.

- Chỉ khi có luật cho phép `A → B` với các phạm vi đó (quản trị viên nền tảng cấu hình); không có → `invalid_target`.
- `subject_token` phải có `aud = A` và còn hạn; thẻ mới có cùng `sub`, `tid`, `sid`, `amr`; thêm
  `act: { "sub": "<service principal của A>", "client_id": "<A>" }`; thời hạn không vượt thẻ gốc.
- Người dùng bị thu hồi thì đổi thẻ bị từ chối (`invalid_grant`).

Chi tiết (1.5):
- Máy khách gọi phải là ứng dụng bí mật **gắn tài nguyên A** (mục 3.1); máy khách khác → `unauthorized_client`. Không hỗ
  trợ `actor_token`. `subject_token` phải là access token **của người dùng** (`idtyp = user`) có `aud` = A, nếu không →
  `invalid_grant`.
- `scope` bỏ trống = mọi phạm vi luật cho phép; phạm vi ngoài luật → `invalid_scope`; phạm vi OIDC (`openid`…) không đổi
  được. Trả lời: `access_token`, `issued_token_type = urn:ietf:params:oauth:token-type:access_token`, `token_type`,
  `expires_in`; **không** có refresh token hay id_token. `exp` ≤ `exp` của thẻ gốc và ≤ 15 phút.
- Thẻ mới mang `roles`/`lic`/`groups` của B (như mọi thẻ của B), không mang của A.
- (1.18) Quản trị tenant của người điều hành nền tảng (quyền `platform.tenants.read|write`, chỉ thành viên tenant nền tảng):
  `GET /admin/v1/platform/tenants`, `POST` (trình hướng dẫn: `name`, `slug`, `domain`, `domainVerified`, `defaultLocale`,
  `defaultTimeZone`, `dataRegion`, `adminUserPrincipalName`, `adminDisplayName`, `adminContactEmail` | `adminPassword` → tenant kèm
  `domainVerification { txtName, txtValue }`, `invitationSentTo`; tên miền ban đầu `{slug}.{tên miền nền tảng}`),
  `GET /{id}` (tên miền, số người, gói, lịch sử tạm ngừng, kiểm toán, `deletionScheduledFor`), `GET /{id}/products` (mục 7.7),
  `PUT /{id}/subscriptions/{sku}` `{ seats, validTo, isTrial }`, (1.50) `POST /{id}/subscriptions/{sku}/changes`, `DELETE /{id}/subscription-changes/{changeId}` (mục 8.7), `POST /{id}/suspend|resume`, `GET /{id}/export` (JSON mọi bảng của
  tenant, không có cột bí mật), `POST /{id}/deletion` `{ graceDays 7–90, reason, confirmSlug }`, `DELETE /{id}/deletion` (huỷ), (1.80) `PUT /{id}/slug` `{ slug }` (mục 13.53),
  `POST /{id}/support-sessions` `{ userId, reason ≥ 10 ký tự, minutes 5–120 }` → `{ url, endsAt }` (mở một lần, chỉ trong trình duyệt
  của chính người điều hành; `url` là đường dẫn **tương đối** `/support/start?ticket=…`, bên gọi ghép với issuer — cả ở `…/start` dưới đây; phiên hỗ trợ không sửa được `/me/v1` — 403 `support_session_read_only`). Mã lỗi mới ở mục 12.
- (1.47) Tổ chức đã bật duyệt phiên hỗ trợ (mục 8.7): `POST /{id}/support-sessions` trả **202** với `url`, `endsAt`, `ticketExpiresAt` = null và `request` (khuôn ở
  mục 8.7) thay vì mở ngay; bên gọi phải kiểm `url`. `GET /{id}/support-requests` (`platform.tenants.read`) xem yêu cầu và quyết định;
  `POST /{id}/support-requests/{requestId}/start` (`platform.tenants.write`, không thân) → `{ url, endsAt, … }` như phiên thường — chỉ người đã xin, một lần, trước
  `expiresAt`; số phút tính từ lúc mở. Sai: 409 `support_request_not_approved` / `support_request_used` / `support_request_expired`.
- Luật: `GET|PUT /admin/v1/platform/exchange-rules` (`{ "from": "<identifier A>", "to": "<identifier B>", "scopes": [...] }`,
  phạm vi phải thuộc B, A ≠ B), `DELETE /admin/v1/platform/exchange-rules/{id}`; quyền `platform.apps.write` (quản trị viên
  nền tảng); có nhật ký kiểm toán.
- Gói `BlueID.AspNetCore`: `IBlueIdTokenExchange.ExchangeAsync(userAccessToken, targetResource, scope)`.
- (1.31) Ngoại lệ dựng sẵn, không cần luật: trung tâm quản trị đổi thẻ do ứng dụng của chính nó cấp lấy `admin.*` / `<sp>.admin`
  (mục 3.5, "Script gọi BlueAdmin"); từ 1.32 thêm `directory.read` / `directory.readwrite` cho `{issuer}/directory`.
- (1.38) Ngoại lệ dựng sẵn thứ hai: ứng dụng của mọi sản phẩm Blue đổi thẻ của thành viên lấy `launcher.read` của BlueAdmin (mục 3.5,
  "Ô ứng dụng tuỳ chỉnh"); khách bị từ chối (`invalid_grant`).
- Luật của nền tảng là thứ quyết định đích và phạm vi của một lần đổi thẻ; ứng dụng sản phẩm không cần (và không có) quyền riêng với
  tài nguyên đích (BUG-128).

### 9.1. Thẻ cho API của ứng dụng tab — máy khách được uỷ quyền trước (1.26)

Yêu cầu R2 của BlueChat (`docs/00` D62): ứng dụng bên thứ ba chạy trong một tab của sản phẩm Blue nhận thẻ của người đang dùng mà **không hỏi
đồng ý, không iframe đăng nhập** — như "pre-authorized client applications" của Microsoft Entra.

- Quản trị viên tenant bật API của ứng dụng mình đã đăng ký và khai sản phẩm Blue được uỷ quyền trước: `GET|PUT
  /admin/v1/applications/{id}/api` `{ "enabled": true, "preAuthorizedResources": ["https://api.chat.<domain>"] }` → `{ "enabled", "identifier":
  "api://{clientId}", "scope": "access_as_user", "preAuthorizedResources" }`. Chỉ `identifier` của sản phẩm Blue (mục 3.1, trừ BlueAdmin), tối đa
  10 → khác: 400 `preauthorized_resource_invalid`. Khai cho **sản phẩm** (tài nguyên), nên mọi máy khách của nó (web, desktop, di động) đều dùng
  được: thẻ luôn do máy chủ sản phẩm xin.
- Máy chủ sản phẩm xin thẻ: Token Exchange (mục 9) bằng ứng dụng bí mật của sản phẩm, `subject_token` = thẻ của người dùng cho sản phẩm (từ
  bất kỳ máy khách nào của nó), `resource=api://{clientId}`, **không gửi `scope`**. Không cần luật của nền tảng: khai báo của ứng dụng là luật.
- Thẻ: `aud` = `api://{clientId}`, `scp` = `access_as_user`, cùng `sub`, `tid`, `sid`, `amr`, `acct` như thẻ gốc; `client_id` = ứng dụng bí mật
  của sản phẩm (ví dụ `bluechat`) và `act: { "sub", "client_id" }` cùng giá trị — ứng dụng tab biết thẻ do sản phẩm nào xin. Ký như thẻ của ứng
  dụng sản phẩm (ES256, mục 5.1): ứng dụng tab kiểm theo JWKS, nhận cả RS256 và ES256. **Thời hạn tối đa 15 phút**, không quá thẻ gốc, ngắn hơn
  nếu tenant đặt ngắn hơn (mục 5.4); **không** refresh token, không id_token — cần nữa thì đổi lại.
- (1.42, docs/00 D112, docs/13 dòng 9f) **Vai trò của API do tổ chức định nghĩa.** `PUT /admin/v1/applications/{id}/api/roles` (`apps.write`)
  `{ "roles": [{ "value": "Reports.Read", "displayName": "Đọc báo cáo", "description": null }] }` thay cả danh sách (tối đa 50; `value` 1–64 ký tự,
  chữ cái đầu, rồi chữ, số, `.`, `_`, `-`, không trùng kể cả khác hoa thường; `displayName` 1–100; `description` ≤ 500) → cùng dạng `GET …/api`, nay
  thêm `roles`. Vai trò bị bỏ khỏi danh sách mất mọi lượt gán. Gán: `GET|POST /admin/v1/applications/{id}/api/role-assignments`
  `{ "role", "userId" | "groupId" }` → `{ id, role, kind: USER|GROUP, principalId, displayName, createdAt }`, `DELETE …/role-assignments/{assignmentId}`.
  Chỉ tổ chức sở hữu ứng dụng định nghĩa và gán, cho người và nhóm của chính mình. Thẻ đổi cho `api://{clientId}` có thêm `roles` (string[], chỉ khi
  có) = vai trò người đó giữ trực tiếp hoặc qua nhóm (lồng nhau, nhóm còn sống); người của tổ chức khác dùng ứng dụng nhiều tenant không có `roles`.
  Phạm vi vẫn chỉ `access_as_user` (tên phạm vi là duy nhất toàn hệ thống, D62). Lỗi: `api_role_invalid`, `api_role_duplicate`, `api_roles_too_many`,
  `api_role_unknown` (400, lỗi trường), `member_invalid` (400), `api_role_assignment_exists` (409), `api_role_assignment_not_found` (404). Xoá nhóm thu
  vai trò của nhóm, khôi phục nhóm trả lại.
- Mỗi lần đổi đều kiểm: phiên của người dùng còn sống; tổ chức của người dùng dùng ứng dụng này (ứng dụng của chính tenant, hoặc ứng dụng nhiều
  tenant tenant đã thêm); người được gán nếu ứng dụng "chỉ người được gán"; truy cập có điều kiện cho **cả** ứng dụng tab và sản phẩm. Lỗi:
  ứng dụng không bật API / không uỷ quyền sản phẩm này / tắt / xoá → `invalid_target`; người hoặc tổ chức không được → `invalid_grant`; gửi
  `scope` → `invalid_scope`.
- **Thu hồi**: uỷ quyền trước là đồng ý của quản trị viên cho cả tổ chức (người dùng không tự rút được, như Entra). Gỡ sản phẩm khỏi
  danh sách, tắt API, tắt/xoá ứng dụng, tổ chức gỡ ứng dụng nhiều tenant, bỏ gán, phiên kết thúc → lần đổi kế tiếp bị từ chối; thẻ đã cấp hết
  hạn trong ≤ 15 phút. Sản phẩm nhận `app.preauthorization_changed` (mục 7.2) để bỏ thẻ tab đang giữ sớm hơn.

---

## 10. API nội bộ `/internal/v1` (chỉ cho tài nguyên đã đăng ký)

Xác thực: access token client credentials của ứng dụng first-party, `aud = {issuer}/directory`, phạm vi tương ứng.
Giới hạn tốc độ theo máy khách. Khuôn trả lời như 8.1.

| Phương thức | Đường dẫn | Phạm vi | Yêu cầu → Trả lời |
|---|---|---|---|
| POST | `/internal/v1/app-passwords/verify` | `internal.app_passwords.verify` | `{ "username": "lan@acme.vn", "password": "…", "clientIp": "203.0.113.5", "protocol": "imap" }` → `200 { "valid": true, "sub", "tid", "appPasswordId" }` hoặc `200 { "valid": false, "reason": "invalid" | "locked" | "disabled_by_policy" | "blocked_by_policy" (1.7) | "federated_domain" (1.18: tên miền đã giao cho IdP của tổ chức, BUG-083) }`. Mật khẩu ứng dụng chỉ hợp lệ cho **tài nguyên của máy khách gọi**; tài khoản/tenant bị khoá → `invalid` (không lộ lý do). Cùng kiểm tra trạng thái tài khoản, tenant và chính sách như đăng nhập web. Giới hạn dò theo tài khoản và `clientIp` |
| GET | `/internal/v1/users/by-address?address=lan@acme.vn` | `internal.users.lookup` | `{ "sub", "tid", "status", "primary": "lan@acme.vn", "isAlias": false, "accountType": "MEMBER", "resource": null }` hoặc 404 `address_not_found`. Cho máy chủ thư nhận thư (địa chỉ duy nhất toàn hệ thống; nhóm có thư trả `"groupId"` thay `sub`). (1.19) `accountType` và `resource` (`{ "kind", "capacity", "location" }` cho hộp thư dùng chung/phòng/thiết bị, mục 8.6) |
| GET | `/internal/v1/sessions/{sid}` | `internal.sessions.read` | `{ "active": true, "sub", "tid", "revokedAt": null, "revokeReason": null }` — `active` = phiên chưa thu hồi, chưa hết hạn, người dùng còn hoạt động; 404 `session_not_found` |
| GET | `/internal/v1/tenants?top=200&cursor=…` | `internal.tenants.read` | (1.19) Tenant sản phẩm phục vụ (mục 3.4): `{ "items": [{ "id", "name", "status", "defaultLocale", "defaultTimeZone", "dataRegion", "subscriptions": [{ "sku", "seats", "validFrom", "validTo", "trial", "limits": { … } }] }], "nextCursor" }` (`limits` từ 1.20); (1.80) thêm `slug`, `formerSlugs[]` (mục 13.53) — chỉ SKU của tài nguyên người gọi; sắp theo `id`. (1.23) Với ứng dụng BlueAdmin: **mọi** tenant đang hoạt động/dùng thử và mọi gói còn hiệu lực của chúng (mục 3.5). (1.70) `&includeSuspended=true`: thêm tenant `SUSPENDED` đang có hoặc từng có gói của sản phẩm (`subscriptions` có thể rỗng); không có tham số thì như cũ |
| PUT | `/internal/v1/users/{sub}/legal-hold` | `internal.users.legal_hold` | (1.4) `{ "until": "2027-11-29T00:00:00Z" }` (hoặc `null` để bỏ) → `204`. Sản phẩm phải giữ dữ liệu của người này vì lý do pháp lý: khi bị xoá hẳn, BlueID xoá mật khẩu, MFA, phiên, mật khẩu ứng dụng, địa chỉ và thông tin cá nhân nhưng **giữ một bản ghi tối thiểu** (`sub`, `tid`) tới `until`, rồi mới xoá hẳn |
| POST | `/internal/v1/mail/returns` | `internal.mail.returns` | (1.82) `{ "messageId", "recipient", "status"?, "reason"?, "occurredAt"? }` → `204`; 404 `mail_not_found` = BlueID không biết thư này, đừng thử lại (mục 13.55) |

Người gọi phải là ứng dụng first-party **bí mật gắn với tài nguyên** (`resource` của ứng dụng, mục 3.1); ứng dụng khác — kể cả
máy khách công khai của sản phẩm (1.19) → `403 forbidden`. Nhóm có thư ở `by-address` trả `{ "groupId", "tid", "primary", "isAlias": false }`; (1.44) `isAlias = true` khi hỏi bằng địa chỉ phụ của nhóm, `primary` là địa chỉ chính. Giới hạn mặc định 6000
yêu cầu/phút cho mỗi máy khách (`BID_INTERNAL_LIMIT_PER_MINUTE`), vượt → `429 rate_limited`.

**Mật khẩu ứng dụng** (1.4, ghi rõ): người dùng tạo ở cổng (`/me/v1/app-passwords`, cần đã đăng nhập trong 30 phút),
mỗi mật khẩu gắn với **một** tài nguyên; dạng `xxxx xxxx xxxx xxxx` (16 chữ thường, dấu cách và gạch nối bỏ qua, không
phân biệt hoa thường), chỉ hiện một lần, tối đa 20 mỗi người. Đổi/đặt lại mật khẩu → thu hồi tất cả. Thu hồi một mật
khẩu → `user.credentials_changed` (`kind = app_password_revoked`, `appPasswordId`) chỉ tới tài nguyên của nó. Tenant tắt
bằng chính sách MFA `appPasswordsAllowed = false` → `verify` trả `disabled_by_policy` (mật khẩu đúng) và không tạo được
mới (`app_passwords_disabled`).

---

## 11. Gói tích hợp

| Gói | Dùng khi | Nội dung |
|---|---|---|
| `BlueID.AspNetCore` (NuGet nội bộ) | Sản phẩm .NET | `services.AddBlueId(o => { o.Issuer; o.Resource; o.ClientId; o.PrivateKeyPem; })`: kiểm thẻ theo 5.2, `[RequireScope]`, `[RequireRole]`, `[RequireLicense]`, endpoint nhận SET (`app.MapBlueIdEvents("/blueid/events")`) gọi `IBlueIdEventHandler`, đệm thu hồi + trả lỗi 7.6, `IBlueIdDirectoryClient` (có delta), `IBlueIdTokenExchange`, kiểm mật khẩu ứng dụng |
| `@blueid/client` (npm) | SPA/PWA không có BFF | Authorization Code + PKCE, làm mới thẻ, xử lý `insufficient_claims` |

Phiên bản gói đi theo phiên bản hợp đồng: gói `MAJOR.MINOR.x` = hợp đồng `MAJOR.MINOR` (hiện 1.18.x), phát hành lên GitHub Packages khi đẩy thẻ `v*` (`docs/11` mục 6). `IBlueIdTokenExchange` có cùng lúc với Token Exchange ở máy chủ
(Phase 6); trước đó gói chưa có. Mặc định của `BlueID.AspNetCore`: đệm thu hồi và chống trùng `jti` trong bộ nhớ (một
nút); sản phẩm nhiều nút đăng ký `IBlueIdRevocations` / `IBlueIdEventStore` dùng chung. `@blueid/client` luôn khai
`xms_cc = cp1`. Cách dùng: `docs/11-huong-dan-tich-hop.md`.
| Mẫu BFF (`samples/`) | Ứng dụng web có máy chủ (khuyến nghị) | Máy chủ giữ thẻ, trình duyệt chỉ có cookie `__Host-` |

---

## 12. Mã lỗi ổn định (API riêng)

| Mã | HTTP | Nghĩa |
|---|---|---|
| `unauthorized` | 401 | Thiếu/sai thẻ |
| `insufficient_scope` | 403 | Thẻ thiếu phạm vi |
| `forbidden` | 403 | Không đủ vai trò quản trị / ngoài phạm vi đơn vị tổ chức |
| `validation_failed` | 400 | Xem `errors[].field` |
| `user_not_found`, `group_not_found`, `domain_not_found`, `address_not_found` | 404 | |
| `upn_taken`, `address_taken`, `domain_taken`, `group_mail_taken` | 409 | Vi phạm duy nhất toàn hệ thống |
| `filter_invalid`, `order_by_invalid`, `delta_token_invalid` | 400 | (1.3) |
| `if_match_required` | 412 | (1.3) `PATCH` thiếu `If-Match` |
| `manager_cycle`, `group_is_dynamic`, `group_rule_invalid` | 422 | (1.3) |
| `member_exists`, `license_already_assigned` | 409 | (1.3) |
| `domain_not_verified` | 422 | Địa chỉ thuộc tên miền chưa xác minh của tenant |
| `license_seats_exhausted` | 409 | Hết ghế |
| `license_not_requestable` | 422 | (1.46) Không xin được SKU này: tổ chức không có gói còn hiệu lực, hoặc người xin không phải thành viên |
| `license_request_not_found` / `license_request_decided`, `license_request_pending` | 404 / 409 | (1.46) Yêu cầu giấy phép không có / đã quyết định, đang có một yêu cầu chờ (hai lần gửi cùng lúc) |
| `support_request_not_found` / `support_request_decided`, `support_request_expired`, `support_request_not_approved`, `support_request_used` | 404 / 409 | (1.47) Yêu cầu hỗ trợ không có (hoặc của người điều hành khác) / đã quyết định, quá 12 giờ, chưa được duyệt, đã mở phiên rồi |
| `support_approval_required` | 409 | (1.47) Tổ chức vừa bật duyệt phiên hỗ trợ: gửi lại để tạo yêu cầu |
| `group_nesting_cycle`, `group_nesting_too_deep` | 422 | |
| `group_guests_not_allowed`, `group_nesting_not_allowed` | 422 | (1.84) nhóm cộng tác không nhận khách / không nhận nhóm khác làm thành viên ((1.86) nhóm giữ vai trò cũng không nhận nhóm khác) |
| `group_not_role_assignable`, `group_role_members_only` | 422 | (1.86) nhóm không được tạo để giữ vai trò quản trị / nhóm giữ vai trò chỉ nhận người của tổ chức |
| `role_from_group` | 409 | (1.86) người này có vai trò qua nhóm: gỡ ở nhóm |
| `partner_name_invalid`, `partner_role_not_delegable`, `partner_people_invalid` | 400 | (1.87) tên quan hệ / vai trò không uỷ thác được hoặc ngoài lời mời / danh sách người không hợp lệ |
| `partner_invitation_not_found` | 404 | (1.87) mã hoặc lời mời không có |
| `partner_invitation_used`, `partner_invitation_expired`, `partner_invitation_withdrawn`, `partner_invitation_own` | 409 | (1.87) mã đã dùng hoặc đã từ chối / hết hạn / đối tác đã rút / của chính tổ chức mình |
| `partner_mfa_required` | 403 | (1.87) chấp nhận đối tác cần phiên có MFA |
| `partner_relationship_not_found` | 404 | (1.87) không có quan hệ này |
| `partner_relationship_ended` | 409 | (1.87) quan hệ đã kết thúc: cần lời mời mới |
| `role_from_partner` | 409 | (1.87) vai trò đến từ quan hệ đối tác: gỡ ở `partners` |
| `partner_account_managed` | 403 | (1.87) tài khoản đối tác không có cài đặt hay cách đăng nhập riêng |
| `group_role_assignable_invalid` | 400 | (1.86) `isAssignableToRole` chỉ cho nhóm `SECURITY`, `ASSIGNED`, tạo tại BlueID |
| `group_guest_setting_not_allowed` | 400 | (1.84) `allowGuests` ở nhóm không phải nhóm cộng tác |
| `etag_mismatch` | 412 | `If-Match` lệch |
| `delta_token_expired`, `cursor_invalid` | 410 / 400 | |
| `domain_in_use` | 409 | Tên miền còn được người dùng/địa chỉ dùng; (1.23) thông báo nêu số lượng, số liệu có cấu trúc ở `GET /admin/v1/domains/{id}/usage` |
| `app_role_reserved` | 400 | (1.23) `AdminCenter.Read` không gán được (mục 3.5) |
| `cannot_convert_self`, `user_not_convertible`, `user_source_managed`, `user_has_direct_reports` | 422 | (1.24) Đổi người thành hộp thư dùng chung (mục 8.6) |
| `group_restore_window_passed` | 409 | (1.25) Nhóm quá 30 ngày hoặc đã xoá hẳn |
| `guest_invitations_disabled` | 403 | (1.26) Chính sách mời khách của tenant là `NOBODY` |
| `guest_invitation_not_allowed` | 403 | (1.26) Người mời không được mời khách theo chính sách (`ADMINS` mà người không có quyền mời khách) |
| `guest_domain_not_allowed` | 403 | (1.26) Tên miền của địa chỉ không được mời |
| `cross_tenant_blocked` | 403 | (1.26) Cài đặt liên tenant của một trong hai tổ chức không cho (mời khách từ sản phẩm, tìm người tổ chức khác) |
| `delegated_token_required` | 403 | (1.26) Việc này chỉ làm thay mặt một người (thẻ uỷ quyền) |
| `admin_role_tenant_only` | 400 | (1.27) Vai trò quản trị sản phẩm chỉ gán toàn tenant |
| `group_name_blocked` | 400 | (1.28) Tên nhóm có từ bị chặn theo chính sách đặt tên (mục 8.7) |
| `group_name_policy` | 400 | (1.28) Tên nhóm sau khi thêm tiền tố/hậu tố quá 256 ký tự |
| `profile_card_field_invalid` | 400 | (1.52) Trường thẻ hồ sơ không có hoặc bị lặp |
| `profile_field_disabled` | 400 | (1.30) Tenant chưa bật trường hồ sơ này (`pronouns`, `namePronunciation`) |
| `profile_url_invalid` | 400 | (1.30) `profile.helpdesk.url` không phải địa chỉ `https` tuyệt đối |
| `bad_request` | 400 | Thân hoặc tham số không đọc được (JSON hỏng, sai kiểu); (1.29) `errors[].field` chỉ trường sai khi biết (mục 8.1) |
| `preauthorized_resource_invalid` | 400 | (1.26) Chỉ sản phẩm Blue được uỷ quyền trước cho API của ứng dụng |
| `group_source_managed` | 422 | (1.25) Nhóm do SCIM/LDAP đồng bộ: khôi phục ở hệ thống nguồn |
| `user_is_emergency_account` | 409 | (1.24) Tài khoản truy cập khẩn cấp không đổi thành hộp thư dùng chung; (1.79) tài khoản khẩn cấp dùng được cuối cùng của tổ chức không bị xoá, khoá, gỡ vai trò toàn quyền (mục 13.52) |
| `scope_product_only` | 400 | Phạm vi chỉ dành cho sản phẩm Blue / (1.23) BlueAdmin, không cho ứng dụng của tenant hay luật Token Exchange |
| `profile_field_too_long`, `country_invalid`, `phone_invalid`, `email_invalid` | 400 | (1.23) `PATCH /admin/v1/tenant { profile }`, xem `errors[].field` (`profile.country`…) |
| `tenant_suspended` | 403 | Tenant tạm ngừng (`/directory/v1`, (1.23) `/admin/v1` với thẻ) |
| `rate_limited` | 429 | Có `Retry-After` |
| `tenant_suspended` | 403 | |
| `data_region_unsupported`, `tenant_admin_contact_required`, `subscription_trial_needs_end`, `reason_required`, `confirm_slug_mismatch`, `slug_reserved` | 400 | (1.18) Quản trị tenant của nền tảng; (1.80) `slug_not_an_address`: tên ngắn mới không dùng làm địa chỉ được |
| `tenant_has_legal_hold` | 409 | (1.18) Còn người bị giữ dữ liệu pháp lý: chưa xoá được tenant |
| `platform_tenant_protected` | 422 | (1.18) |
| `support_ticket_invalid` | 404 | (1.18) Liên kết hỗ trợ đã dùng, hết hạn hoặc của người khác |
| `support_session_read_only` | 403 | (1.18) |
| `photo_not_found`, `manager_not_found` | 404 | (1.17, ghi rõ) Người không có ảnh / không có quản lý |
| `photo_size_invalid` | 400 | (1.17, ghi rõ) Cỡ ảnh không thuộc danh sách |
| `user_restore_window_passed` | 409 | (1.43, ghi rõ) Quá 30 ngày kể từ lúc xoá |
| `org_unit_outside_scope` | 403 | (1.43, ghi rõ) Đơn vị ngoài phạm vi vai trò của người gọi |
| `org_unit_not_found` | 404 | (1.43, ghi rõ) Không có đơn vị này |
| `owner_claim_invalid` | 404 | (1.53) Đường dẫn nhận làm chủ nhóm sai, hết hạn, đã dùng hoặc của người khác |
| `group_has_owner` | 409 | (1.53) |
| `owner_claim_people_invalid`, `owner_claim_days_invalid` | 400 | (1.53) lỗi trường `userIds`, `expiresInDays` |
| `license_requests_own_process` | 422 | (1.57) Tổ chức nhận yêu cầu giấy phép theo quy trình riêng |
| `license_request_policy_message_invalid`, `license_request_policy_url_invalid` | 400 | (1.57) |
| `certificate_devices_no_root` | 400 | (1.56) |
| `domain_is_fallback`, `platform_domain_limit` | 409 | (1.55) |
| `domain_not_platform`, `platform_domain_unavailable` | 422 | (1.55) |
| `service_plan_unknown` | 400 | (1.54) `disabledPlans` có `id` mà SKU không khai |
| `release_track_invalid`, `release_track_groups_invalid` | 400 | (1.83) lỗi trường `track`, `groupIds` của kênh phát hành |
| `theme_not_found` | 404 | (1.51) |
| `theme_name_invalid`, `theme_groups_invalid`, `theme_order_invalid` | 400 | (1.51) lỗi trường của chủ đề theo nhóm |
| `theme_limit`, `theme_name_taken` | 409 | (1.51) |
| `subscription_not_found`, `subscription_change_not_found` | 404 | (1.50) |
| `subscription_change_empty`, `subscription_change_date_invalid`, `subscription_change_after_end`, `subscription_change_sku_invalid` | 400 | (1.50) lỗi trường khi hẹn thay đổi gói |
| `subscription_exists`, `subscription_change_exists`, `subscription_changes_too_many`, `subscription_change_settled` | 409 | (1.50) |
| `group_rule_tenant_wide` | 403 | (1.48) Quy tắc động chọn người của cả tổ chức: quản trị viên theo đơn vị không dùng được |
| `photo_sizes_required`, `photo_invalid` | 400 | (1.43, ghi rõ) Đặt ảnh: không đủ hoặc thừa cỡ 48/96/240; ảnh không phải PNG/JPEG vuông đúng cỡ ≤ 256 KB (mục 8.7) |
| `cannot_disable_self`, `authenticator_not_allowed` | 422 | (1.17, ghi rõ) Tự khoá chính mình; loại khoá không có trong danh sách AAGUID (1.13) |
| `domain_exists`, `role_already_assigned`, `conflict` | 409 | (1.17, ghi rõ) Tên miền đã có trong tenant; vai trò đã gán; trùng một dòng duy nhất khác |
| `partner_not_found` | 404 | (1.14) Tên miền đối tác chưa xác minh ở tenant nào |
| `partner_is_self`, `aaguid_allowlist_needs_packed` | 400 | (1.14, 1.13) |
| `confusable_name` | 422 | Tên đăng nhập/hiển thị trùng đồng hình với một tên đã có |
| `exchange_rule_same_resource`, `scope_not_of_resource` | 400 | (1.5) Luật đổi thẻ sai |
| `exchange_rule_not_found` | 404 | (1.5) |
| `guest_is_member`, `guest_already_invited`, `invitation_already_redeemed` | 409 | (1.5) |
| `guest_expiry_invalid`, `email_invalid` | 400 | (1.5) |
| `guest_directory_limited` | 403 | (1.5) Khách chỉ đọc hồ sơ của mình |
| `consent_not_found`, `device_not_found`, `application_not_found` | 404 | (1.6) |
| `emergency_account_required`, `policy_locks_you_out` | 422 | (1.7) API truy cập có điều kiện |
| `policy_password_change_invalid` | 400 | (1.42) `requirePasswordChange` thiếu điều kiện rủi ro người dùng, thiếu MFA, hoặc đi cùng `block` |
| `access_policy_not_found`, `location_not_found` | 404 | (1.7) |
| `location_in_use`, `access_policy_name_taken`, `location_name_taken` | 409 | (1.7) |
| `app_has_no_secret`, `key_not_published_long_enough` | 409 | (1.6) |
| `scopes_required`, `scope_unknown`, `app_kind_invalid`, `app_name_invalid`, `secret_days_invalid`, `tenant_name_invalid`, `branding_*` | 400 | (1.6) API quản trị |
| `cross_tenant_policy_not_found`, `tenant_not_found` | 404 | (1.5) |
| `mixed_script_domain` | 422 | Cảnh báo tên miền trộn nhiều hệ chữ (cần xác nhận lại với `confirmMixedScript=true`) |
| `session_not_found`, `app_password_not_found`, `resource_not_found` | 404 | (1.4) |
| `sign_in_not_found` | 404 | (1.40) `POST /me/v1/sign-ins/{id}/report` cho lần đăng nhập không có hoặc không phải của mình |
| `organization_is_home` | 409 | (1.40) rời tổ chức nhà của chính mình |
| `organization_not_found` | 404 | (1.40) rời tổ chức mình không làm khách |
| `keep_previous_days_invalid` | 400 | (1.40) `keepPreviousDays` ngoài 0..30 |
| `previous_secret_not_found` | 404 | (1.40) không còn bí mật cũ đang dùng được |
| `app_redirects_not_allowed` | 409 | (1.40) địa chỉ của ứng dụng sản phẩm Blue do người vận hành đặt (D36) |
| `password_banned_word` | 400 | (1.40) mật khẩu chứa từ cấm của tổ chức (lỗi trường `password`) |
| `banned_word_invalid`, `banned_words_too_many` | 400 | (1.40) danh sách từ cấm sai |
| `home_page_url_invalid` | 400 | (1.40) trang chủ ứng dụng không phải https (http chỉ cho loopback) |
| `branding_language_invalid` | 400 | (1.40) chữ thương hiệu cho ngôn ngữ BlueID không có |
| `access_pass_lifetime_invalid`, `access_pass_start_invalid` | 400 | (1.40) mã truy cập tạm: 10–1440 phút; bắt đầu trong 30 ngày tới |
| `access_pass_members_only` | 422 | (1.40) mã truy cập tạm chỉ cho thành viên (không khách, không tài khoản tài nguyên) |
| `access_pass_not_found` | 404 | (1.40) người này không có mã truy cập tạm |
| `group_not_joinable` | 422 | (1.40) chỉ nhóm công khai mới tự vào được |
| `group_join_requests_private_only` | 422 | (1.61) nhóm công khai không nhận yêu cầu: ai cũng tự vào được |
| `group_join_text_too_long` | 400 | (1.61) lý do hoặc lời nhắn quá 500 ký tự |
| `group_join_refused` | 409 | (1.61) chủ nhóm vừa từ chối; 7 ngày sau mới xin lại được |
| `group_join_request_not_found` | 404 | (1.61) không có yêu cầu này, đã quá 30 ngày, hoặc người xin không còn / đã ở trong nhóm |
| `group_join_request_decided` | 409 | (1.61) yêu cầu đã được quyết định |
| `group_managed_elsewhere` | 422 | (1.40) nhóm động hoặc nhóm đồng bộ (SCIM/LDAP): không tự phục vụ |
| `group_privileged` | 422 | (1.40) nhóm cho vai trò ứng dụng hoặc nằm trong chính sách truy cập: chỉ quản trị viên đổi thành viên |
| `members_only` | 403 | (1.40) chỉ thành viên của tổ chức (không khách, không tài khoản tài nguyên) |
| `oath_serial_invalid`, `oath_settings_invalid`, `oath_secret_invalid` | 400 | (1.40) khoá OATH: sê-ri 1–64 ký tự; bước 30/60 giây, 6/8 số; bí mật base32 ≥ 10 byte |
| `oath_serial_taken` | 409 | (1.40) sê-ri khoá đã đăng ký trong tổ chức |
| `terms_name_invalid`, `terms_text_invalid` | 400 | (1.40) điều khoản: tên 1–200 ký tự, nội dung văn bản thường 1–50 000 ký tự |
| `terms_not_found` | 404 | (1.40) không có điều khoản này trong tổ chức |
| `permission_unknown`, `user_consent_invalid` | 400 | (1.40) quyền không có hoặc không tự đồng ý được; mức đồng ý lạ |
| `strength_name_invalid`, `strength_combinations_invalid` | 400 | (1.40) tên mức xác thực trống/quá dài; tổ hợp lạ hoặc rỗng |
| `strength_not_found` | 404 | (1.40) không có mức xác thực này trong tổ chức |
| `strength_name_taken`, `strength_in_use` | 409 | (1.40) trùng tên; chính sách đang đòi mức này |
| `user_risk_not_found` | 404 | (1.40) người này không có rủi ro đang hiệu lực |
| `admin_role_name_invalid`, `admin_role_description_invalid`, `admin_role_permissions_invalid` | 400 | (1.40) vai trò tuỳ chỉnh: tên, mô tả, quyền không hợp lệ |
| `admin_role_not_found` | 404 | (1.40) không có vai trò tuỳ chỉnh này trong tổ chức |
| `admin_role_name_taken`, `admin_role_in_use` | 409 | (1.40) trùng tên; vai trò đang được gán |
| `log_stream_name_invalid`, `log_stream_url_invalid`, `log_stream_format_invalid`, `log_stream_categories_invalid`, `log_stream_header_invalid`, `log_stream_header_required_for_new_url` | 400 | (1.40) luồng nhật ký: dữ liệu không hợp lệ; đổi địa chỉ mà không nhập lại header |
| `log_stream_not_found` | 404 | (1.40) không có luồng nhật ký này |
| `log_stream_name_taken`, `log_stream_limit` | 409 | (1.40) trùng tên; đã đủ 5 luồng |
| `role_activation_hours_invalid`, `role_activation_justification_required`, `role_activation_settings_invalid`, `eligibility_expiry_invalid` | 400 | (1.40) kích hoạt vai trò: số giờ ngoài giới hạn; thiếu lý do; cài đặt sai; hạn điều kiện ở quá khứ |
| `role_activation_mfa_required` | 403 | (1.40) lần đăng nhập hiện tại chưa có yếu tố thứ hai |
| `role_activation_already_requested` | 409 | (1.63) đã có một yêu cầu kích hoạt vai trò này đang chờ |
| `role_activation_request_not_found` | 404 | (1.63) yêu cầu không có, đã quyết định, hoặc quá 24 giờ |
| `role_activation_no_approver` | 409 | (1.63) tổ chức không có ai khác duyệt được |
| `role_activation_own_request` | 403 | (1.63) không ai tự duyệt yêu cầu của mình |
| `role_eligibility_not_found`, `role_activation_not_found` | 404 | (1.40) không có điều kiện / lần kích hoạt này |
| `role_eligibility_exists`, `role_already_active` | 409 | (1.40) đã đủ điều kiện; vai trò đang có (cố định hoặc đang kích hoạt) |
| `access_review_name_invalid`, `access_review_kind_invalid`, `access_review_group_invalid`, `access_review_reviewers_invalid`, `access_review_default_invalid`, `access_review_duration_invalid`, `access_review_empty`, `access_review_decision_invalid` | 400 | (1.40) rà soát quyền truy cập: dữ liệu không hợp lệ; không có gì để rà soát (hoặc quá 5000 mục) |
| `access_review_permission` | 403 | (1.40) người tạo không có quyền gỡ bằng tay những gì đợt rà soát sẽ gỡ |
| `access_review_not_found`, `access_review_item_not_found` | 404 | (1.40) không có đợt / mục này (mục không thuộc phần người hỏi rà soát cũng trả mã này) |
| `access_review_not_active` | 409 | (1.40) đợt rà soát đã kết thúc hoặc bị huỷ |
| `access_review_repeat_invalid` | 400 | (1.60) `repeatMonths` không phải 1, 3, 6, 12, hoặc đợt dài hơn 28 ngày cho mỗi tháng giữa hai đợt |
| `access_review_not_repeating` | 409 | (1.60) đợt rà soát này không (còn) lặp lại, hoặc đợt mới hơn mới là đợt giữ lịch |
| `access_package_name_invalid`, `access_package_resources_invalid`, `access_package_approvers_invalid`, `access_package_duration_invalid`, `access_package_justification_required`, `access_package_user_invalid` | 400 | (1.40) gói truy cập: dữ liệu không hợp lệ; thiếu lý do; tài khoản tài nguyên |
| `access_package_permission` | 403 | (1.40) người sửa gói không có quyền cấp bằng tay những gì gói chứa |
| `access_package_not_found`, `access_package_request_not_found`, `access_package_assignment_not_found` | 404 | (1.40) không có gói (hoặc người hỏi không được xin) / yêu cầu (hoặc không thuộc phần người hỏi duyệt) / lần gán |
| `access_package_name_taken`, `access_package_in_use`, `access_package_already_requested` | 409 | (1.40) trùng tên; còn người giữ/đang xin; đã có hoặc đang xin |
| `access_package_second_approver_missing` | 409 | (1.62) duyệt bước một nhưng không còn ai khác duyệt được bước hai |
| `terms_name_taken`, `terms_in_use`, `terms_changed` | 409 | (1.40) trùng tên; chính sách đang đòi; đã có phiên bản mới |
| `app_passwords_disabled` | 403 | (1.4) Chính sách tenant tắt mật khẩu ứng dụng |
| `app_passwords_too_many` | 409 | (1.4) Đã có 20 mật khẩu ứng dụng |
| `identity_provider_not_found` | 404 | (1.8) |
| `identity_provider_in_use`, `federated_identity_taken` | 409 | (1.8) IdP còn tên miền dùng; danh tính IdP đã gắn người khác |
| `identity_provider_invalid`, `identity_provider_type_fixed`, `saml_metadata_invalid` | 400 | (1.8) Trong `errors[].code` của `validation_failed` |
| `provisioning_client_not_found` | 404 | (1.9) |
| `assignment_not_found`, `outbound_not_found` | 404 | (1.10) |
| `saml_entity_taken`, `assignment_exists`, `outbound_exists` | 409 | (1.10) |
| `outbound_attributes_too_many`, `outbound_attribute_source_unknown`, `outbound_attribute_target_invalid`, `outbound_attribute_target_twice` | 400 | (1.67) Trong `errors[].code` của `validation_failed` |
| `saml_app_invalid`, `outbound_invalid`, `outbound_token_required`, `outbound_token_required_for_new_url` | 400 | (1.10; 1.18 thêm mã cuối, BUG-077) Trong `errors[].code` của `validation_failed` |
| `user_still_provisioned` | 409 | (1.18) Xoá hẳn người dùng còn hoạt động ở ứng dụng nhận SCIM (BUG-076) |
| `provisioning_client_name_taken`, `provisioning_client_has_no_token`, `external_id_taken` | 409 | (1.9) |
| `provisioning_client_invalid`, `provisioning_key_invalid`, `provisioning_key_rsa_required`, `external_id_invalid` | 400 | (1.9) Trong `errors[].code` của `validation_failed` |
| `subscription_limits_invalid` | 400 | (1.20) Tên hạn mức không phải camelCase, giá trị âm, quá 20 tên (mục 3.1); trong `errors[].code` của `validation_failed` |
| `resource_kind_invalid`, `resource_capacity_invalid`, `resource_location_invalid`, `account_type_invalid` | 400 | (1.19) Tài khoản tài nguyên (mục 8.6); trong `errors[].code` của `validation_failed` |
| `resource_account_no_sign_in`, `resource_account_unlicensed`, `manager_not_a_person` | 422 | (1.19) Tài khoản tài nguyên không đăng nhập, không giữ giấy phép, không làm chủ/quản lý (mục 8.6) |
| `status_invalid` | 400 | (1.33) Giá trị `status` không hợp lệ |
| `consent_request_not_found` | 404 | (1.33) |
| `consent_request_decided` | 409 | (1.33) Yêu cầu đồng ý đã được quyết định |
| `consent_request_reason_invalid` | 400 | (1.33) Lý do trống hoặc quá 500 ký tự; trong `errors[].code` |
| `app_not_blockable` | 422 | (1.34) Ứng dụng first-party của nền tảng không chặn được |
| `app_not_blocked` | 404 | (1.34) |
| `app_owner_not_allowed`, `app_owner_not_member`, `app_owners_too_many` | 422 | (1.41) ứng dụng sản phẩm Blue; không phải thành viên đang hoạt động; quá 20 chủ |
| `app_owner_not_found` | 404 | (1.41) người này không phải chủ ứng dụng |
| `app_owner_conflict` | 409 | (1.41) hai yêu cầu thêm cùng một chủ cùng lúc |
| `extension_name_invalid`, `extension_type_invalid`, `extension_display_name_invalid`, `extension_value_invalid` | 400 | (1.41) trong `errors[].code`; giá trị sai kiểu ở lỗi trường `extensions.<tên>` |
| `extension_not_found` | 404 | (1.41) không có thuộc tính này (trong PATCH người dùng: lỗi trường 400) |
| `extension_in_use` | 409 | (1.59) luật của một nhóm động đang dùng thuộc tính này (thông báo nêu tên nhóm) |
| `extension_name_taken` | 409 | (1.41) |
| `extension_attributes_too_many` | 422 | (1.41) quá 50 thuộc tính |
| `optional_claim_unknown`, `optional_claims_too_many` | 400 | (1.41) claim tuỳ chọn của ứng dụng (lỗi trường `claims`) |
| `app_collection_name_invalid`, `app_collection_app_unknown` | 400 | (1.41) bộ sưu tập ứng dụng (lỗi trường) |
| `app_collection_name_taken` | 409 | (1.41) |
| `app_collection_not_found` | 404 | (1.41) |
| `app_collections_too_many` | 422 | (1.41) quá 50 bộ (hay 400 lỗi trường khi quá 100 ứng dụng) |
| `manifest_read_only`, `manifest_property_unknown`, `manifest_invalid` | 400 | (1.41) manifest ứng dụng (lỗi trường) |
| `api_role_invalid`, `api_role_duplicate`, `api_roles_too_many`, `api_role_unknown` | 400 | (1.42) vai trò API của ứng dụng (lỗi trường) |
| `api_role_assignment_exists` | 409 | (1.42) người/nhóm đã giữ vai trò |
| `api_role_assignment_not_found` | 404 | (1.42) |
| `signup_domain_invalid`, `signup_group_invalid`, `signup_group_privileged` | 400 | (1.42) chính sách tự đăng ký (lỗi trường) |
| `employee_date_invalid`, `lifecycle_workflow_invalid`, `lifecycle_task_invalid`, `lifecycle_group_privileged` | 400 | (1.42) ngày vào làm/nghỉ việc, quy trình vòng đời (lỗi trường) |
| `lifecycle_workflow_name_taken` | 409 | (1.42) tên quy trình đã có |
| `lifecycle_workflow_not_found` | 404 | (1.42) |
| `lifecycle_workflows_too_many` | 422 | (1.42) quá 50 quy trình |
| `app_blocked` | 409 | (1.34) Ứng dụng bị tổ chức chặn (gửi yêu cầu đồng ý; ở OAuth chỉ là `access_denied`) |
| `app_block_reason_invalid` | 400 | (1.34) Lý do quá 500 ký tự; trong `errors[].code` |
| `app_not_multitenant`, `category_invalid` | 422 | (1.35) Chỉ ứng dụng nhiều tổ chức vào danh mục; loại ngoài danh sách cố định |
| `listing_description_invalid`, `listing_url_invalid`, `catalog_review_reason_invalid`, `cursor_invalid` | 400 | (1.35) Trong `errors[].code` |
| `catalog_review_not_found` | 404 | (1.35) Ứng dụng không có trong danh mục (hoặc đã rút) |
| `catalog_review_decided` | 409 | (1.35) Mục không còn chờ duyệt |
| `app_certificate_invalid`, `app_certificate_weak`, `app_certificate_expired` | 400 | (1.39) Chứng chỉ của ứng dụng (mục 8.7); trong `errors[].code` |
| `app_certificate_exists`, `app_certificate_limit`, `app_certificate_not_allowed` | 409 | (1.39) Đã có / quá 3 / ứng dụng không nhận chứng chỉ |
| `app_certificate_not_found` | 404 | (1.39) Chứng chỉ không thuộc ứng dụng |
| `mail_not_found` | 404 | (1.82) Không có thư nào của BlueID mang Message-ID đó gửi tới địa chỉ đó (mục 13.55) |

Lỗi OAuth/OIDC dùng đúng mã của RFC 6749/OIDC; SCIM dùng `scimType` của RFC 7644.

---

### 12.1. Mã còn lại (1.90, ghi rõ, BlueAdmin B-55)

Các mã API vẫn trả từ trước mà bảng trên chưa ghi. Cột nghĩa là câu tiếng Việt BlueID trả trong `message` (`{…}` = giá trị thay vào). Mã mới của
1.90 ở hai dòng đầu. Phép thử `ContractCodesTests` giữ cho mọi mã lỗi có mặt ở mục 12.

| Mã | HTTP | Nghĩa |
|---|---|---|
| `field_unknown` | 400 | (1.90) Chỉ khi gọi với `Prefer: handling=strict` (mục 8.4): thân có trường BlueID không biết, tên ở `errors[].field` |
| `license_resource_unknown` | 400 | (1.90) `withoutLicense` không phải tài nguyên có giấy phép |
| `access_policy_name_invalid` | 400 | Tên dài từ 1 tới 200 ký tự. |
| `address_invalid` | 400 | Hãy nhập địa chỉ hợp lệ, ví dụ ten@congty.vn. |
| `admin_role_unknown` | 400 | Vai trò quản trị không tồn tại. |
| `app_role_unknown` | 400 | Ứng dụng không có vai trò này. |
| `audit_rows_not_broken` | 400 | Chỉ xác nhận được các dòng đang bị báo là không khớp. |
| `branding_background_invalid` | 400 | Ảnh nền phải là PNG hoặc JPEG, mỗi cạnh 320 tới 4096 điểm ảnh, tối đa 1 MB. |
| `branding_color_contrast` | 400 | Màu này quá nhạt: chữ trắng và liên kết trên nền trắng sẽ khó đọc. |
| `branding_color_invalid` | 400 | Hãy dùng màu dạng #0b57d0. |
| `branding_link_invalid` | 400 | Liên kết phải là địa chỉ https:// đầy đủ. |
| `branding_logo_invalid` | 400 | Logo phải là ảnh PNG, mỗi cạnh 16–1024 điểm ảnh, tối đa 256 KB. |
| `branding_message_invalid` | 400 | Lời nhắn dài tối đa 500 ký tự. |
| `branding_name_invalid` | 400 | Tên hiển thị dài tối đa 100 ký tự. |
| `bulk_action_invalid` | 400 | Thao tác hàng loạt không hợp lệ. |
| `bulk_size_invalid` | 400 | Hãy chọn từ 1 đến {max} người. |
| `certificate_auth_no_root` | 400 | Hãy thêm một CA gốc trước khi bật đăng nhập bằng chứng chỉ. |
| `certificate_authority_invalid` | 400 | Kiểm lại tổ chức cấp chứng chỉ: tên (1–100 ký tự), chứng chỉ CA (PEM hoặc base64) chưa hết hạn, khoá RSA từ 2048 bit hoặc EC, và địa chỉ http(s) của danh sách thu hồi. |
| `certificate_private_key` | 400 | Chỉ dán chứng chỉ, không bao giờ dán khoá riêng. |
| `csv_invalid` | 400 | Không đọc được tệp CSV. |
| `csv_password_required` | 400 | Người mới cần có mật khẩu. |
| `csv_too_many_rows` | 400 | Tối đa {max} dòng mỗi tệp. |
| `csv_unknown_column` | 400 | Cột không hợp lệ: {column}. |
| `csv_upn_column_required` | 400 | Tệp cần có cột userPrincipalName. |
| `display_name_invalid` | 400 | Nhập tên hiển thị từ 1 đến 256 ký tự. |
| `domain_invalid` | 400 | Tên miền không hợp lệ. |
| `domain_service_invalid` | 400 | Dịch vụ không hợp lệ. Dịch vụ được biết: email. |
| `emergency_account_not_admin` | 400 | Tài khoản khẩn cấp phải là người của tổ chức, đang hoạt động, giữ vai trò toàn quyền lâu dài chứ không phải tạm thời. |
| `emergency_accounts_count` | 400 | Hãy chọn từ 1 tới 5 tài khoản khẩn cấp. |
| `grant_type_forbidden` | 400 | Loại cấp quyền này không được phép. |
| `group_mail_not_allowed` | 400 | Nhóm bảo mật không có địa chỉ thư. |
| `group_mail_required` | 400 | Loại nhóm này cần địa chỉ thư. |
| `group_rule_only_dynamic` | 400 | Chỉ nhóm động mới có luật thành viên. |
| `group_rule_required` | 400 | Nhóm động cần có luật thành viên. |
| `hour_cycle_invalid` | 400 | Chọn định dạng 12 giờ hoặc 24 giờ. |
| `invalid_characters` | 400 | Yêu cầu có ký tự không được phép. |
| `ip_range_invalid` | 400 | {value} không phải dải IP (VD 203.0.113.0/24). |
| `ip_ranges_required` | 400 | Hãy nhập từ 1 tới 500 dải IP. |
| `license_request_message_invalid` | 400 | Lời nhắn tối đa 500 ký tự. |
| `license_request_reason_invalid` | 400 | Hãy nhập lý do, tối đa 500 ký tự. |
| `license_sku_unknown` | 400 | Giấy phép sản phẩm không tồn tại. |
| `locale_invalid` | 400 | Ngôn ngữ không hợp lệ. |
| `location_name_invalid` | 400 | Tên dài từ 1 tới 200 ký tự. |
| `member_invalid` | 400 | Hãy chỉ định đúng một người hoặc một nhóm. |
| `mfa_code_invalid` | 400 | Mã không đúng hoặc đã hết hạn. |
| `org_unit_name_invalid` | 400 | Hãy nhập tên từ 1 đến 256 ký tự. |
| `password_common` | 400 | Mật khẩu này quá phổ biến hoặc đã từng bị lộ. Hãy chọn mật khẩu khác. |
| `password_contains_name` | 400 | Mật khẩu không được chứa tên hoặc tên đăng nhập của bạn. |
| `password_reused` | 400 | Bạn đã dùng mật khẩu này gần đây. Hãy chọn mật khẩu khác {count} mật khẩu gần nhất. |
| `password_same_as_current` | 400 | Hãy chọn mật khẩu khác mật khẩu hiện tại. |
| `password_too_few_classes` | 400 | Hãy dùng ít nhất {count} loại ký tự (chữ thường, chữ hoa, chữ số, ký tự khác). |
| `password_too_long` | 400 | Mật khẩu chỉ được tối đa {max} ký tự. |
| `password_too_short` | 400 | Mật khẩu phải có ít nhất {min} ký tự. |
| `policy_apps_required` | 400 | Hãy chọn ứng dụng áp dụng. |
| `policy_condition_invalid` | 400 | Có điều kiện mang giá trị không tồn tại. |
| `policy_does_nothing` | 400 | Hãy chọn chính sách làm gì: chặn, bắt đăng nhập hai bước, hoặc kiểm soát phiên. |
| `policy_state_invalid` | 400 | Chính sách ở trạng thái bật, tắt hoặc chỉ báo cáo. |
| `policy_users_required` | 400 | Hãy chọn đối tượng áp dụng. |
| `policy_value_invalid` | 400 | Giá trị này không được phép. |
| `policy_value_out_of_range` | 400 | Giá trị phải nằm trong khoảng {min} đến {max}. |
| `reason_too_long` | 400 | Lý do tối đa 200 ký tự. |
| `redirect_uri_invalid` | 400 | Địa chỉ chuyển hướng phải tuyệt đối, không có ký tự đại diện hay fragment. |
| `resource_identifier_invalid` | 400 | Định danh tài nguyên phải là URI tuyệt đối, không có phần fragment. |
| `scope_reserved` | 400 | Tên phạm vi này đã được dành riêng. |
| `signing_algorithm_unsupported` | 400 | Thẻ chỉ ký được bằng RS256 hoặc ES256. |
| `slug_invalid` | 400 | Dùng 1 đến 63 ký tự chữ thường, chữ số hoặc dấu gạch ngang. |
| `time_zone_invalid` | 400 | Múi giờ không hợp lệ. |
| `token_alg_invalid` | 400 | Thuật toán ký thẻ phải là RS256 hoặc ES256. |
| `upn_invalid` | 400 | Nhập tên đăng nhập dạng địa chỉ, ví dụ ten@congty.vn. |
| `usage_location_invalid` | 400 | Hãy dùng mã quốc gia hai chữ cái, ví dụ VN. |
| `conformance_mode_off` | 403 | Máy khách của bộ kiểm thử tuân thủ chỉ có ở chế độ kiểm thử tuân thủ. |
| `csrf_header_missing` | 403 | Yêu cầu bị từ chối vì lý do an toàn. Hãy tải lại trang rồi thử lại. |
| `group_is_privileged` | 403 | Nhóm này mang vai trò trong sản phẩm hoặc được nêu trong một chính sách truy cập: chỉ quản trị viên toàn cục được thay đổi thành viên của nó. |
| `mfa_email_not_allowed` | 403 | Tổ chức của bạn không cho phép nhận mã qua thư. |
| `partner_entry_refused` | 403 | Tổ chức này hiện không cho bạn vào. Chính sách truy cập của họ có thể đòi thiết bị, nơi đăng nhập hoặc cách đăng nhập khác. |
| `recent_sign_in_required` | 403 | Vì an toàn, hãy đăng nhập lại trước khi thay đổi phương thức đăng nhập. |
| `target_is_administrator` | 403 | Chỉ quản trị viên toàn cục mới được thay đổi tài khoản của một quản trị viên khác. |
| `certificate_authority_not_found` | 404 | Tổ chức cấp chứng chỉ này không tồn tại. |
| `license_not_assigned` | 404 | Giấy phép này chưa được gán. |
| `member_not_found` | 404 | Không tìm thấy thành viên. |
| `mfa_enrolment_not_found` | 404 | Phiên thiết lập đã hết hạn. Hãy bắt đầu lại. |
| `mfa_method_not_found` | 404 | Không tìm thấy phương thức đăng nhập. |
| `not_found` | 404 | Không tìm thấy. |
| `owner_not_found` | 404 | Không tìm thấy chủ nhóm. |
| `role_not_assigned` | 404 | Vai trò này chưa được gán. |
| `app_block_conflict` | 409 | Có người vừa chặn ứng dụng này cùng lúc. Hãy thử lại. |
| `application_already_added` | 409 | Tổ chức của bạn đã dùng ứng dụng này. |
| `catalog_listing_conflict` | 409 | Có người vừa sửa mục này cùng lúc. Hãy thử lại. |
| `certificate_authority_exists` | 409 | Tổ chức cấp chứng chỉ này đã có trong danh sách. |
| `consent_request_pending` | 409 | Đã có yêu cầu cho ứng dụng này đang chờ duyệt. |
| `domain_default_exists` | 409 | Tổ chức đã có tên miền mặc định. |
| `domain_is_default` | 409 | Không thể xoá tên miền mặc định. Hãy chọn tên miền mặc định khác trước. |
| `last_global_admin` | 409 | Đây là quản trị viên toàn quyền cuối cùng còn hoạt động. Hãy giao vai trò cho người khác trước. |
| `license_seats_in_use` | 409 | Số người đang dùng giấy phép nhiều hơn số chỗ mới. |
| `lifecycle_run_exists` | 409 | Lượt chạy này đã bắt đầu. |
| `mfa_credential_registered` | 409 | Khoá truy cập hoặc khoá bảo mật này đã được đăng ký. |
| `mfa_email_exists` | 409 | Bạn đã có một địa chỉ nhận mã. Hãy xoá nó trước. |
| `mfa_too_many` | 409 | Bạn đã có số phương thức tối đa cho loại này. |
| `org_unit_name_taken` | 409 | Đã có đơn vị cùng tên ở đây. |
| `org_unit_not_empty` | 409 | Đơn vị vẫn còn đơn vị con, người, nhóm hoặc vai trò được gán. |
| `owner_exists` | 409 | Đã là chủ nhóm. |
| `platform_tenant_exists` | 409 | Tổ chức nền tảng đã tồn tại. |
| `scope_taken` | 409 | Tài nguyên khác đã dùng tên phạm vi này. |
| `subscription_not_active` | 409 | Gói đã hết hạn. |
| `tenant_slug_taken` | 409 | Tên ngắn này đã được tổ chức khác dùng. |
| `address_is_primary` | 422 | Không thể xoá địa chỉ chính; hãy đổi nó trước (đổi tên đăng nhập của người dùng, hoặc đổi địa chỉ của nhóm). |
| `application_not_multi_tenant` | 422 | Không thêm được ứng dụng này: đây là ứng dụng của chính tổ chức, sản phẩm có sẵn, hoặc nhà phát hành chỉ dùng cho tổ chức của họ. |
| `certificate_authorities_too_many` | 422 | Mỗi tổ chức có tối đa 20 tổ chức cấp chứng chỉ. |
| `domain_txt_not_found` | 422 | Chưa thấy bản ghi TXT trong DNS. Hãy công bố bản ghi rồi thử lại (thay đổi DNS có thể mất thời gian). |
| `mfa_method_invalid` | 422 | Không thể thêm phương thức đăng nhập này. |
| `mfa_none` | 422 | Hãy thêm một phương thức đăng nhập thứ hai trước. |
| `org_unit_cycle` | 422 | Không thể chuyển một đơn vị vào bên dưới chính nó. |
| `org_unit_too_deep` | 422 | Đơn vị chỉ được lồng tối đa 10 cấp. |
| `passkey_invalid` | 422 | Không đăng ký được khoá truy cập. Hãy thử lại. |
| `platform_tenant_not_suspendable` | 422 | Không thể tạm ngừng tổ chức nền tảng. |
| `reset_link_invalid` | 422 | Liên kết này không còn dùng được. Hãy xin liên kết mới. |
| `signup_link_invalid` | 422 | Liên kết này không còn dùng được. Hãy xin liên kết mới. |
| `mfa_locked` | 422 / 400 | Bạn đã thử quá nhiều lần. Hãy đợi vài phút rồi thử lại. |
| `internal_error` | 500 | Đã có lỗi xảy ra. Hãy thử lại sau. |
| `blocked_by_policy` | — | Chính sách truy cập có điều kiện của tổ chức chặn lần đăng nhập này. (chỉ trong kết quả kiểm mật khẩu ứng dụng của `/internal/v1`) |

### 12.2. `failureCode` của nhật ký đăng nhập (1.90, ghi rõ, BlueAdmin B-55)

`GET /admin/v1/sign-ins` trả mã này khi lần đăng nhập bị từ chối hoặc chưa xong. Danh sách **mở rộng được**: ngoài các mã dưới còn các họ `reset_*`,
`passkey_*`, `certificate_*`, `federation_*`, `federated_*`, `oidc_*`, `saml_*` nói rõ hơn lý do kỹ thuật; mã lạ **PHẢI** hiện như một lần từ chối
chung kèm chính mã đó.

| Mã | Nghĩa |
|---|---|
| `bad_password` | sai mật khẩu |
| `bad_current_password` | sai mật khẩu hiện tại |
| `unknown_user` | tên đăng nhập không có |
| `locked` | thử quá nhiều lần, chờ một lúc |
| `user_disabled` | tài khoản đã tắt |
| `partner_access_ended` | quan hệ đối tác không còn cho người này vào |
| `resource_account` | loại tài khoản này không đăng nhập được |
| `tenant_inactive` | tổ chức đang tạm ngưng |
| `federated_domain` | phải đăng nhập qua hệ thống của tổ chức |
| `pass_through_unavailable` | thư mục của tổ chức không trả lời |
| `stamp_changed` | mật khẩu hoặc tài khoản vừa thay đổi |
| `blocked_by_policy` | bị chính sách truy cập chặn |
| `app_blocked` | ứng dụng bị tổ chức chặn |
| `mfa_required` | chưa xong bước xác minh thứ hai |
| `mfa_enrolment_required` | cần cài đặt bước xác minh thứ hai |
| `extra_challenge` | chưa xong bước kiểm tra thêm |
| `mfa_failed` | bước xác minh thứ hai không đạt |
| `mfa_code_invalid` | sai mã xác minh |
| `mfa_code_reused` | mã đã dùng rồi |
| `mfa_code_expired` | mã đã hết hạn |
| `mfa_locked` | sai mã quá nhiều lần, chờ một lúc |
| `phr_required` | phải dùng passkey hoặc khoá bảo mật |
| `passkey` | passkey không được chấp nhận |
| `certificate_missing` | chưa chọn chứng chỉ |
| `certificate_invalid` | chứng chỉ không hợp lệ |
| `certificate_not_enabled` | chưa bật đăng nhập bằng chứng chỉ |
| `certificate_user_mismatch` | chứng chỉ của người khác |
| `certificate_untrusted` | chứng chỉ do nơi không được tin cấp |
| `certificate_usage` | chứng chỉ không dùng để đăng nhập |
| `certificate_revocation_unknown` | không kiểm được chứng chỉ đã bị thu hồi chưa |
| `certificate_revoked` | chứng chỉ đã bị thu hồi |
| `guest_pending` | chưa nhận lời mời |
| `guest_expired` | quyền khách đã hết hạn |
| `home_account_inactive` | tài khoản ở tổ chức gốc đã tắt |
| `cross_tenant_blocked` | hai tổ chức không cho phép khách |
| `federated_user_not_found` | người này chưa có tài khoản ở đây |
| `federated_domain_mismatch` | địa chỉ thuộc tên miền khác |

## 13. Chuyển đổi từ BlueID nhúng trong BlueMail

BlueMail hiện có BlueID nhúng (`BlueMail.Identity`, docs/00 D3 của BlueMail). Bảng đối chiếu cho bước chuyển:

| Hiện tại ở BlueMail | BlueID 1.0 | Việc của BlueMail |
|---|---|---|
| Endpoint `/connect/authorize`, `/connect/token`, `/connect/logout`, `/connect/userinfo` | Giữ nguyên đường dẫn | Đổi issuer sang BlueID |
| `aud = bluemail-api`, phạm vi `bluemail-api` | `aud = https://api.mail.<domain>`; phạm vi `mail.read`, `mail.send`, … + `resource` | Gửi `resource`, kiểm `aud` mới |
| Claim `bm_tenant` | `tid` | Đổi tên claim đọc |
| Claim `bm_sid` | `sid` | Đổi tên claim đọc |
| Claim `bm_stamp` + `ISessionValidator` mỗi yêu cầu | Không có stamp trong thẻ; thu hồi qua **sự kiện** (mục 7) + `GET /internal/v1/sessions/{sid}` khi cần | Bỏ kiểm stamp, nhận SET |
| Khoá ký tĩnh `BM_OIDC_SIGNING_KEY` | JWKS xoay vòng | Đọc JWKS (gói `BlueID.AspNetCore`) |
| Mật khẩu ứng dụng lưu ở BlueMail, kiểm trong `MailLoginService` | Lưu ở BlueID, kiểm qua `/internal/v1/app-passwords/verify` | Gọi API nội bộ |
| `sub` = `users.id` (Guid) của BlueMail | Công cụ nhập giữ **nguyên** Guid làm `sub` | Không đổi khoá |
| Kênh Valkey `bm:invalidate-user` | SET `user.*` | Đổi nguồn tín hiệu |

Băm mật khẩu Argon2id hiện có của BlueMail: xem `docs/00` D1 (kiểm được khi nhập, băm lại khi đăng nhập).

**Hộp thư dùng chung và phòng của BlueMail (1.19)** — thay yêu cầu R1 (giữ chỗ địa chỉ) của BlueMail bằng tài khoản tài nguyên
(mục 8.6):

| Hiện tại ở BlueMail | BlueID 1.19 | Việc của BlueMail |
|---|---|---|
| `SharedMailbox { Id, Email, Name }` | Tài khoản tài nguyên `SHARED_MAILBOX`: `userPrincipalName = Email`, `displayName = Name` | Tạo ở BlueID (dưới), lưu `sub` BlueID cấp vào cột mới (vd. `SharedMailbox.BlueIdSub`, duy nhất); hộp thư vẫn khoá bằng `Id` của mình |
| `SharedMailboxMember { UserId, CanRead, CanSendAs, CanSendOnBehalf }` | **Không** chuyển — quyền dùng là việc của sản phẩm | Giữ nguyên; `UserId` đã là `sub` (mục trên) |
| `Room { Name, Email, Capacity, Location, Disabled }` | Tài khoản tài nguyên `ROOM` (`capacity`, `location`); `Disabled = true` → khoá (`POST /admin/v1/users/{id}/disable`) | Như hộp thư dùng chung; `RoomBooking` giữ nguyên |
| Bí danh của hộp thư/phòng (nếu có) | Bí danh của tài khoản tài nguyên (`POST /admin/v1/users/{id}/aliases`) | Thêm sau khi tạo |
| Kiểm trùng địa chỉ trước khi tạo (`by-address` → 404) | BlueID giữ duy nhất: tạo trùng → 409 `upn_taken`/`address_taken` | Bỏ kiểm tạm và cảnh báo rủi ro trùng; tạo mới **ở BlueID trước**, rồi mới tạo hộp thư/phòng |
| Nhận thư tới địa chỉ hộp thư/phòng | `by-address` trả `sub`, `accountType = "RESOURCE"`, `resource.kind` | Định tuyến theo `resource.kind`; tra `sub` → `SharedMailbox`/`Room` qua cột `BlueIdSub` |
| Hộp thư/phòng bị xoá ở BlueMail | `DELETE /admin/v1/users/{id}` (xoá mềm 30 ngày, `user.deleted`) | Nghe `user.deleted`/`user.disabled` của `sub` đó: khoá hộp thư/phòng |

Các bước chuyển (một lần cho mỗi tenant, trên dữ liệu thật của BlueMail):

1. Với mỗi `SharedMailbox` và `Room` chưa có `BlueIdSub`: gọi `POST /directory/v1/users` bằng thẻ **uỷ quyền của một quản trị
   viên tenant** qua ứng dụng `bluemail` (`resource = {issuer}/directory`, `scope = directory.readwrite` — 1.19 thêm phạm vi này cho
   ứng dụng bí mật của sản phẩm; thẻ chỉ ghi được trong vai trò quản trị của chính người đó, mục 3.3, 8.4), thân
   `{ "userPrincipalName": Email, "displayName": Name, "accountType": "RESOURCE", "resource": { "kind": "SHARED_MAILBOX" | "ROOM",
   "capacity": Capacity, "location": Location } }`; hoặc quản trị viên tạo bằng tay ở cổng BlueID (**Tài khoản tài nguyên**).
2. Ghi `data.id` của câu trả lời vào `BlueIdSub`. 409 `upn_taken`/`address_taken`: địa chỉ đã thuộc người/nhóm khác ở BlueID —
   **dừng với hộp thư đó**, báo quản trị viên (không ghép tự động: hai đối tượng khác nhau đang dùng chung một địa chỉ). Chạy lại
   được: bản ghi đã có `BlueIdSub` bị bỏ qua; nếu lần trước dừng sau khi BlueID tạo nhưng trước khi ghi `BlueIdSub`, tra
   `by-address` thấy `accountType = "RESOURCE"` cùng tenant → ghi `sub` đó.
3. Chủ sở hữu (tuỳ chọn): `PUT /admin/v1/users/{sub}/manager` hoặc `managerId` lúc tạo ở cổng.
4. `Disabled` của phòng → khoá tài khoản tài nguyên tương ứng.
5. Từ đó, tạo/xoá/đổi tên hộp thư dùng chung và phòng **bắt đầu ở BlueID** (cổng hoặc API), BlueMail nghe `user.*`.

---

### 13.1. Yêu cầu của sản phẩm xử lý ở 1.19

Yêu cầu R1–R9 của BlueDrive (`docs/chuyen-sang-blueid.md` mục 6 của BlueDrive) và các yêu cầu tương ứng của BlueMail:

| Yêu cầu | 1.19 | Ở đâu / lý do |
|---|---|---|
| R1 BlueDrive, R3 BlueMail — máy khách công khai | ✅ | Mục 3.1. BlueDrive desktop, ONLYOFFICE desktop, di động: mỗi ứng dụng một mục `"type": "public"`. Ứng dụng thư của hãng khác (Thunderbird, Outlook, iOS Mail) dùng `client_id` và redirect **của hãng** (thường `http://localhost`, không được nhận — RFC 8252 mục 8.3) nên không khai thay được; chúng dùng mật khẩu ứng dụng (mục 10) tới khi có cách đăng ký riêng |
| R2 BlueDrive — BlueDrive + BlueSite một tài nguyên | ✅ | Mục 3.1; cách chuyển ở mục 14 (dòng 1.19) |
| R3 BlueDrive, R4 BlueMail — địa chỉ tình trạng tenant ở dev | ✅ | `tenantStatusBaseUrl` (mục 3.1, 7.7) |
| R4 BlueDrive — cây đơn vị tổ chức | ✅ | `GET /directory/v1/orgUnits`, `/orgUnits/delta` (1.20, mục 8.4, 8.5) + sự kiện `org_unit.*` (mục 7.2); người đổi đơn vị: `user.updated` |
| R5 BlueDrive và BlueMail — danh bạ/delta của từng tenant | ✅ | Mục 3.4: ứng dụng **bí mật** first-party của sản phẩm, `grant_type=client_credentials`, `resource={issuer}/directory`, `scope=directory.read.all directory.delta` (ứng dụng sản phẩm có sẵn hai phạm vi này), **`tenant=<tid>`** chọn tenant — mọi tenant đang hoạt động có gói còn hiệu lực của một SKU của sản phẩm; danh sách các tenant đó: `GET /internal/v1/tenants` (phạm vi `internal.tenants.read`, mục 10) |
| R6 BlueMail — `response_mode=query` không quay về sản phẩm trên Chrome | ✅ | Lỗi của BlueID (BUG-122): Chrome áp `form-action 'self'` của trang đăng nhập lên cả chuỗi chuyển hướng sau khi gửi form. Từ 1.19, POST của trang đăng nhập/đồng ý/MFA… tiếp tục giao thức (`/connect/authorize`, SAML) bằng một trang điều hướng meta refresh — điều hướng mới, ngoài tầm `form-action`; `response_mode=query` và `form_post` đều quay về được. Không đổi gì ở phía sản phẩm |
| R6 BlueDrive — vai trò ứng dụng cho API BlueSite | ✅ | `Site.Read.All`, `Site.ReadWrite.All`, `Lists.ReadWrite.All` trong khai báo tài nguyên (mục 3.1); quản trị viên tenant gán cho ứng dụng của mình như mọi vai trò ứng dụng, thẻ client credentials mang `roles` |
| R7 BlueDrive — hạn mức theo gói | ✅ | (1.20) `skuLimits` khai với sản phẩm (ví dụ `storageBytesPerSeat`), người điều hành ghi đè theo gói; hạn mức hiệu lực ở `GET /internal/v1/tenants` và `tenant.subscription_changed` (mục 3.1). BlueID không diễn giải các con số |
| R8 BlueDrive — sự kiện tenant mới / gói được bật | ✅ | `tenant.subscription_changed` (mục 7.2), `live = true` lần đầu ⇒ khởi tạo. Không thêm `tenant.created`: tenant chưa có gói thì chưa dùng sản phẩm nào, sự kiện gói đủ và đúng lúc hơn |
| R10 BlueDrive — hợp đồng của `IBlueIdRevocations`, `IBlueIdEventStore`, `BlueIdEvent` | ✅ | (1.20) `docs/11` mục 7 và chú thích XML trong gói: giá trị trả về khi chưa có, thứ tự gói gọi, `reason`, thu hồi theo `sub`, `MarkAsync` không cần nguyên tử với `SeenAsync` |
| R11 BlueDrive — sự kiện gói tự ghi thu hồi | ✅ | (1.20) Bảng đầy đủ ở `docs/11` mục 7: thêm `tenant.deleted` (mãi mãi), `user.sessions_revoked` có `sessionIds` chỉ thu hồi các phiên đó; `app.consent_revoked` không ghi thu hồi (lý do ghi ở đó); có phép thử cho từng dòng |
| R12 BlueDrive — thẻ ứng dụng và metadata qua gói | ✅ | (1.20) `BlueIdTokenClient`, `ConfigurationManager<OpenIdConnectConfiguration>`, `HttpClient` tên `BlueID` là API công khai (`docs/11` mục 7) |
| R13 BlueDrive — sự kiện khi chạy nhiều nút | ✅ | (1.20) Ghi rõ: thứ tự trong một tiến trình, không khoá phân tán, cùng sự kiện có thể tới handler hai lần ở hai nút — handler idempotent là cách được đảm bảo. Không thêm thao tác "nhận-giữ" vào `IBlueIdEventStore` (thêm thành viên interface phá bản cài của sản phẩm; nguyên tử giữa SET và handler cũng không loại trừ được lần giao lại sau lỗi) |
| (1.21) R9 BlueMail — tên miền nào mang thư | ✅ | `supportedServices` ở `GET /directory/v1/domains` (mục 8.4) và sự kiện `tenant.domain_verified`, mới `tenant.domain_updated` (mục 7.2); quản trị viên đặt ở `/admin/v1/domains` và cổng (D53). Dev: `doitac.test` của Acme (chỉ do các script kiểm thật thêm) đặt `[]` |
| (1.21) R14 BlueDrive — `tid`/`sub` có phải luôn UUID không | ✅ | Ghi rõ ở mục 1 quy tắc 4: chuỗi mờ, hiện là UUID chữ thường, so nguyên chuỗi, không suy ra gì từ định dạng; cùng đối tượng cùng chuỗi ở thẻ, userinfo, danh bạ, sự kiện. Không đổi gì đang chạy |
| R15 BlueDrive — sản phẩm chậm làm chậm sự kiện của sản phẩm khác | ✅ | Mục 7.3 ghi rõ: p95 < 5 s cho từng tài nguyên, mỗi tài nguyên một làn giao (BUG-130, 2026-12-12). Lỗi phía BlueID, không đổi hợp đồng; không cần kéo song song |
| R9 BlueDrive, R2 BlueMail — gán giấy phép/vai trò cho seeder, e2e | ◐ | Giấy phép: `POST|DELETE /directory/v1/users/{id}/licenses` (mục 8.4) với thẻ uỷ quyền `directory.readwrite` của quản trị viên tenant (ứng dụng sản phẩm có phạm vi này từ 1.19) hoặc ứng dụng `directory.readwrite.all`; BlueID dev (`BID_SEED_SAMPLE_LICENSES=true`, R7 của BlueMail) cấp sẵn gói còn hiệu lực cho mọi SKU ở `bluemail.test`, `acme.test` và giấy phép `mail/chat/drive/site.standard` cho quản trị viên cùng 10 người mỗi tenant (danh sách: `docs/12` mục 5), áp cả cho CSDL dev đang có. **Vai trò** (quản trị, ứng dụng) không gán qua `/directory/v1`: chúng mang quyền, nên chỉ quản trị viên gán ở cổng hoặc `/admin/v1` |

### 13.2. Yêu cầu của BlueChat và BlueOffice xử lý ở 1.26

Yêu cầu R1–R6 của **BlueChat** (`docs/00-quyet-dinh-ky-thuat.md` của BlueChat, mục "Cần chuyển cho BlueID") và R-OFFICE-01 của **BlueOffice**:

| Yêu cầu | 1.26 | Ở đâu / lý do |
|---|---|---|
| R1 BlueChat — mời khách từ sản phẩm | ✅ | Mục 4.1 (1.26): phạm vi uỷ quyền `directory.guests.invite` (đổi thẻ không cần luật), `POST /directory/v1/guests/invitations` trả `id` của khách ngay; chính sách `GET\|PUT /admin/v1/policies/guest-invitations` (ai được mời, tên miền) cùng cài đặt liên tenant của hai bên. Không có phạm vi ứng dụng `…invite.all`: lời mời luôn có một người chịu trách nhiệm để kiểm chính sách (D61) |
| R2 BlueChat — thẻ cho tab SSO | ✅ | Mục 9.1: ứng dụng của tenant có API `api://{clientId}` và khai sản phẩm Blue được uỷ quyền trước; máy chủ sản phẩm đổi thẻ (Token Exchange, không hỏi đồng ý, không iframe); tối đa 15 phút, `client_id`/`act.client_id` = ứng dụng của sản phẩm, thu hồi bằng gỡ uỷ quyền + sự kiện `app.preauthorization_changed`. Không dùng refresh token của `bluechat-web` với `resource` khác: refresh token chỉ cho tài nguyên của nó (mục 3.2, BUG-126) |
| R3, R5 BlueChat | ✅ | Đã xong trước 1.26 (đăng ký BlueChat, tenant dev) |
| R4 BlueChat — phạm vi Bot API, API công khai | ✅ | Mục 3.1: chín phạm vi uỷ quyền (ba cần quản trị viên đồng ý) và tám vai trò ứng dụng theo danh sách của BlueChat (Z1/R4, commit c0fb979 bên BlueChat); `Chat.Bot` = quản trị viên gán vai trò cho ứng dụng một lần; đăng ký nhận thay đổi theo phạm vi đọc (D65) |
| R6 BlueChat — truy cập bên ngoài, kênh liên tenant | ✅ | Mục 4.6: `externalAccess*`, `directConnect*` trong cài đặt liên tenant (mặc định tắt, cho tất cả / danh sách cho phép / danh sách chặn), `GET /directory/v1/crossTenantAccess/{đối tác}`, `GET /directory/v1/external/users/by-address`, sự kiện `tenant.cross_tenant_changed`; thẻ của người tổ chức khác kiểm như mọi thẻ (`tid`) |
| R-OFFICE-01 BlueOffice — tài nguyên đăng ký sẵn | ✅ | Mục 3.1: `BID_RESOURCE_OFFICE` (dev `https://api.office.blue.test`), `office.read`, `office.write`, `office.admin` (chỉ BlueAdmin), SKU `office.standard` (một hạng; thêm hạng sau là MINOR), `Office.Admin`, `AdminCenter.Read`; dev cấp sẵn gói và giấy phép `office.standard` như `drive.standard` (`docs/12` mục 5). Máy khách `blueoffice`, `blueoffice-desktop` khai trong `BID_PRODUCT_CLIENTS_FILE` |

### 13.3. Yêu cầu xử lý ở 1.27

| Yêu cầu | 1.27 | Ở đâu / lý do |
|---|---|---|
| R-OFFICE-03 BlueOffice — gán được `OFFICE_ADMIN`, có trong `bid_admin_roles` | ✅ | Mục 3.1 (ghi rõ `adminRoles`), 5.3: làm chung cho `MAIL_ADMIN`, `CHAT_ADMIN`, `DRIVE_ADMIN`, `OFFICE_ADMIN` (docs/00 D66). Trước 1.27 hợp đồng ví dụ `MAIL_ADMIN` nhưng BlueID không cho gán |

### 13.4. Yêu cầu xử lý ở 1.28

| Yêu cầu | 1.28 | Ở đâu / lý do |
|---|---|---|
| B-22 BlueAdmin — chính sách đặt tên và hạn dùng nhóm | ✅ | Mục 8.7 `policies/groups` (có `ETag`/`If-Match` như đề xuất), gia hạn, sự kiện `group.expiring`, `group.renewed` (7.2), mã lỗi (12). Khác đề xuất (docs/00 D67): nhóm do SCIM/LDAP đồng bộ không theo đặt tên và hạn dùng (hệ thống nguồn giữ tên và vòng đời; áp vào sẽ làm đồng bộ giành nhau); nhóm đặc quyền không tự hết hạn; mã lỗi là lỗi trường 400 |

### 13.5. Yêu cầu xử lý ở 1.29

| Yêu cầu | 1.29 | Ở đâu / lý do |
|---|---|---|
| B-23 BlueAdmin — chính sách tự cấp giấy phép | ✅ | Mục 8.7 `policies/license-auto-claim`, 5.3 `lic`. Chọn (docs/00 D68): chỉ người thuộc tenant, một SKU mỗi tài nguyên, mỗi người mỗi SKU một lần (giấy phép quản trị viên đã gỡ không tự quay lại), gán lúc cấp thẻ nên thẻ đầu đã có SKU |
| BlueAdmin (góp ý khi làm B-22) — lỗi đọc thân yêu cầu chỉ ra trường | ✅ | Mục 8.1, 12: vẫn `bad_request`, thêm `errors[].field` |

### 13.6. Yêu cầu xử lý ở 1.30

| Yêu cầu | 1.30 | Ở đâu / lý do |
|---|---|---|
| B-24 BlueAdmin — danh xưng, cách đọc tên | ✅ | Mục 8.3, 8.7 `policies/profile-fields`, mã lỗi (12). Thêm so với đề xuất (docs/00 D69): tắt một trường thì xoá giá trị đã có |
| B-25 BlueAdmin — liên hệ hỗ trợ, vùng dữ liệu | ✅ | Mục 8.7 `profile.helpdesk`, `dataRegion`; sản phẩm đọc ở `/directory/v1/tenant` (8.4). `helpdesk` vắng trong `PATCH` = giữ nguyên (khác các trường `profile` khác) |

### 13.7. Yêu cầu xử lý ở 1.31

| Yêu cầu | 1.31 | Ở đâu / lý do |
|---|---|---|
| B-26 BlueAdmin — script gọi API của BlueAdmin | ✅ | (1) `blueadmin-cli` công khai, device code, mục 3.1, 3.5; phạm vi là `admin.center` đã có của tài nguyên BlueAdmin (không thêm `blueadmin.admin`: cùng nghĩa, đổi tên là phá vỡ). (2) Đổi thẻ dựng sẵn cho BlueAdmin, mục 3.5, 9 — không qua bảng luật vì các phạm vi này cấm trong luật (1.23). (3) Tài nguyên BlueAdmin đã có từ 1.22 (`BID_RESOURCE_ADMIN`): `aud` của thẻ dòng lệnh là identifier đó |

### 13.8. Yêu cầu xử lý ở 1.32

| Yêu cầu | 1.32 | Ở đâu / lý do |
|---|---|---|
| B-27 BlueAdmin — script gọi `/directory/v1` | ✅ | Mục 3.5, 9: đổi thẻ dựng sẵn của BlueAdmin cấp thêm `directory.read`/`directory.readwrite` với cùng giới hạn (thẻ gốc của ứng dụng first-party của chính BlueAdmin). Không cấp phạm vi `.all` của ứng dụng; vai trò của người quản trị quyết định ghi |

### 13.9. Yêu cầu xử lý ở 1.33

| Yêu cầu | 1.33 | Ở đâu / lý do |
|---|---|---|
| B-28 BlueAdmin — yêu cầu đồng ý của quản trị viên | ✅ | Mục 8 (bảng `/admin/v1`, dưới bảng). Trang yêu cầu ở BlueID (trang đồng ý, chế độ yêu cầu); thư cho người duyệt và người gửi; quyết định theo ứng dụng như Entra. Không phát sự kiện (sản phẩm không cần biết) |

### 13.10. Yêu cầu xử lý ở 1.34

| Yêu cầu | 1.34 | Ở đâu / lý do |
|---|---|---|
| B-29 BlueAdmin — chặn ứng dụng trong tổ chức | ✅ | Mục 8 (bảng `/admin/v1`, dưới bảng). Chặn ở mọi đường cấp thẻ cho người hay ứng dụng trong tổ chức; thu hồi refresh token khi chặn; giữ đồng ý và gán để bỏ chặn là dùng lại. Ứng dụng first-party không chặn được (sản phẩm Blue tắt bằng giấy phép) |

### 13.11. Yêu cầu xử lý ở 1.35

| Yêu cầu | 1.35 | Ở đâu / lý do |
|---|---|---|
| B-30 BlueAdmin — danh mục ứng dụng | ✅ | Mục 8 (bảng `/admin/v1`, dưới bảng). Người vận hành nền tảng duyệt ngay từ đầu (chống lừa đồng ý); danh mục hiện bản đã duyệt; mọi thay đổi sau đó (kể cả của ứng dụng) phải duyệt lại |

### 13.12. Yêu cầu xử lý ở 1.36

| Yêu cầu | 1.36 | Ở đâu / lý do |
|---|---|---|
| R7 BlueChat — thẻ ứng dụng cho bot do tenant tự đăng ký | ✅ | Mục 4 (Client Credentials). Ứng dụng bí mật của tổ chức lấy thẻ ứng dụng với vai trò tổ chức đã gán (ví dụ `Chat.Bot`), không phạm vi, chỉ trong tổ chức của nó (docs/00 D76) |
| R8 BlueMail — vai trò `Mail.PlatformAdmin` chỉ gán được cho người của tenant nền tảng | Trả lời, không thêm vai trò | Đã có cách đúng điều kiện đó: `PLATFORM_ADMIN` trong `bid_admin_roles` (mục 5.3) **không gán được qua API hay cổng** — chỉ người điều hành nền tảng của tenant nền tảng mang nó, sản phẩm không cần biết mã tenant nền tảng. Muốn hẹp hơn "mọi người điều hành nền tảng": đòi **cả** `PLATFORM_ADMIN` **và** `MAIL_ADMIN` (1.27, quản trị viên toàn cục của tenant nền tảng gán) trong cùng thẻ. Không thêm vai trò ứng dụng đặc quyền mới gán được qua đường vai trò ứng dụng (docs/00 D77) |

### 13.13. Yêu cầu xử lý ở 1.37

| Yêu cầu | 1.37 | Ở đâu / lý do |
|---|---|---|
| R8 BlueChat — tên ứng dụng trong thẻ ứng dụng | ✅ | Mục 5.3 `app_displayname` trong thẻ `idtyp = app` (như Entra); chỉ để hiện, không để quyết (docs/00 D78) |

### 13.14. Yêu cầu xử lý ở 1.38

| Yêu cầu | 1.38 | Ở đâu / lý do |
|---|---|---|
| B-31 BlueAdmin — ô ứng dụng tuỳ chỉnh cho mọi người dùng | ✅ | Mục 3.1, 3.5 "Ô ứng dụng tuỳ chỉnh", 9: phạm vi `launcher.read` của tài nguyên BlueAdmin, sản phẩm Blue lấy bằng đổi thẻ dựng sẵn (không luật, không đồng ý) — một thẻ chỉ có một `aud`, nên thẻ đăng nhập của sản phẩm không mang sẵn được; khách bị từ chối (docs/00 D79) |

### 13.15. Yêu cầu xử lý ở 1.40

| Yêu cầu | 1.40 | Ở đâu / lý do |
|---|---|---|
| So sánh Entra ID (docs/13, dòng 1b, 12j) | ✅ | Mục 4.2 "Duy trì đăng nhập": ô chọn ở trang mật khẩu, điều khiển phiên `neverPersistentBrowser` của chính sách truy cập (`/admin/v1/access/policies`, docs/00 D84) |

### 13.16. Yêu cầu xử lý ở 1.42

| Yêu cầu | 1.42 | Ở đâu / lý do |
|---|---|---|
| B-32 BlueAdmin — vai trò quản trị theo đơn vị của người đăng nhập | ✅ | Mục 8.7 "Vai trò của chính người gọi": `GET /admin/v1/me/admin-access` (vai trò, phạm vi, đơn vị và cây con, quyền). Chọn endpoint, không thêm claim: `bid_admin_roles` giữ nghĩa toàn tenant cho mọi sản phẩm, thẻ không phình theo số đơn vị, đổi phạm vi thấy ngay không chờ thẻ mới (docs/00 D114). Người chỉ có vai trò theo đơn vị đã gọi được `/admin/v1` trong phạm vi đó (người dùng); nhóm vẫn là việc toàn tenant |

### 13.17. Yêu cầu xử lý ở 1.43

| Yêu cầu | 1.43 | Ở đâu / lý do |
|---|---|---|
| B-34 BlueAdmin — thân của `PUT /admin/v1/users/{id}/photo` | ✅ | Mục 8.7 "Ảnh của người dùng": endpoint có sẵn từ trước, nay ghi rõ định dạng, kích thước, mã lỗi. Không nhận một ảnh gốc rồi tự thu nhỏ (docs/00 D120) |
| B-33, B-47 BlueAdmin — khôi phục người khi tên hay địa chỉ đã có chủ | ✅ (không xảy ra) | Mục 8.7 "Khôi phục người đã xoá": tên và địa chỉ được giữ chỗ tới khi xoá hẳn nên không có trùng; không thêm thân cho `restore` (docs/00 D121) |
| B-35 BlueAdmin — xoá trường, tạo người trong đơn vị | ✅ | Mục 8.7 "Xoá trường và tạo người theo đơn vị": đã có, nay ghi rõ |

### 13.18. Yêu cầu xử lý ở 1.44

| Yêu cầu | 1.44 | Ở đâu / lý do |
|---|---|---|
| B-36 BlueAdmin — địa chỉ email phụ của nhóm | ✅ | Mục 8.7 "Địa chỉ phụ của nhóm", `addresses` của Group (mục 8.3), `isAlias` của `by-address` (mục 10; docs/00 D122) |

### 13.19. Yêu cầu xử lý ở 1.45

| Yêu cầu | 1.45 | Ở đâu / lý do |
|---|---|---|
| B-37 BlueAdmin — danh sách lỗi gán giấy phép | ✅ | Mục 8.7 "Lỗi giấy phép". Không có dòng "hết ghế" (thao tác vượt ghế bị từ chối ngay) và không có lệnh thử lại (danh sách tính tại chỗ); docs/00 D123 |

### 13.20. Yêu cầu xử lý ở 1.46

| Yêu cầu | 1.46 | Ở đâu / lý do |
|---|---|---|
| B-38 BlueAdmin — người dùng xin giấy phép | ✅ | Mục 8.7 "Người dùng xin giấy phép". Người xin được báo bằng thư và ở cổng; sản phẩm biết qua `user.license_changed` sẵn có (docs/00 D124) |

### 13.21. Yêu cầu xử lý ở 1.47

| Yêu cầu | 1.47 | Ở đâu / lý do |
|---|---|---|
| B-39 BlueAdmin — tổ chức duyệt phiên hỗ trợ của người điều hành | ✅ | Mục 8.7 "Tổ chức duyệt phiên hỗ trợ" và mục 9. Quyền là `roles.write` (chỉ quản trị viên toàn cục có), mặc định tắt (docs/00 D125) |

### 13.22. Yêu cầu xử lý ở 1.48

| Yêu cầu | 1.48 | Ở đâu / lý do |
|---|---|---|
| B-40 BlueAdmin — nhóm trong đơn vị tổ chức | ✅ | Mục 8.7 "Nhóm trong đơn vị"; `me/admin-access` trả thêm `directory.groups.*` cho vai trò theo đơn vị (docs/00 D126) |

### 13.23. Yêu cầu xử lý ở 1.49

| Yêu cầu | 1.49 | Ở đâu / lý do |
|---|---|---|
| B-42 BlueAdmin — chủ nhóm mời khách vào nhóm của mình | ✅ | Mục 4.1 `ownersMayInvite`, `groupId`, `POST /me/v1/groups/{id}/guests` (docs/00 D127) |

### 13.24. Yêu cầu xử lý ở 1.50

| Yêu cầu | 1.50 | Ở đâu / lý do |
|---|---|---|
| B-41 BlueAdmin — thay đổi gói đã hẹn | ✅ | Mục 8.7 "Thay đổi gói đã hẹn" (docs/00 D128) |

### 13.25. Yêu cầu xử lý ở 1.51

| Yêu cầu | 1.51 | Ở đâu / lý do |
|---|---|---|
| B-43 BlueAdmin — logo nền tối, chủ đề theo nhóm | ✅ | Mục 8.7 "Chủ đề theo nhóm và logo nền tối" (docs/00 D129) |

### 13.26. Yêu cầu xử lý ở 1.52

| Yêu cầu | 1.52 | Ở đâu / lý do |
|---|---|---|
| B-44 BlueAdmin — trường của thẻ hồ sơ | ✅ | Mục 8.7 "Thẻ hồ sơ" (docs/00 D130) |

### 13.27. Yêu cầu xử lý ở 1.53

| Yêu cầu | 1.53 | Ở đâu / lý do |
|---|---|---|
| B-45 BlueAdmin — thành viên nhận làm chủ nhóm không chủ | ✅ | Mục 8.7 "Nhóm không chủ" (docs/00 D131), 3.5 (thẻ ứng dụng) |

### 13.28. Yêu cầu xử lý ở 1.54

| Yêu cầu | 1.54 | Ở đâu / lý do |
|---|---|---|
| B-46 BlueAdmin — bật/tắt từng ứng dụng trong gói | ✅ | Mục 8.7 "Bật tắt ứng dụng trong gói" (docs/00 D132), 3.1, 5.3, 7.2. Công tắc chỉ hiện với sản phẩm đã khai `servicePlans` và tự chặn theo `plans`; từng sản phẩm tự quyết khi nào khai |

### 13.29. Yêu cầu xử lý ở 1.55

| Yêu cầu | 1.55 | Ở đâu / lý do |
|---|---|---|
| B-48 BlueAdmin — tên miền dự phòng của nền tảng | ✅ | Mục 8.7 "Tên miền nền tảng và tên miền dự phòng" (docs/00 D133) |

### 13.30. Yêu cầu xử lý ở 1.56

| Yêu cầu | 1.56 | Ở đâu / lý do |
|---|---|---|
| R16 BlueDrive — trình duyệt trên thiết bị không được quản lý | ✅ | Claim `managed_device` (mục 5.3), mục 8.7 "Thiết bị của tổ chức" (docs/00 D134). Không có sự kiện khi đổi: theo thẻ kế tiếp |

### 13.31. Yêu cầu xử lý ở 1.57

| Yêu cầu | 1.57 | Ở đâu / lý do |
|---|---|---|
| B-49 BlueAdmin — quy trình xin giấy phép riêng của tổ chức | ✅ | Mục 8.7 "Người dùng xin giấy phép" (docs/00 D135) |

### 13.32. Thêm ở 1.58 (docs/13 dòng 13h, không có yêu cầu của sản phẩm)

Hai báo cáo và dòng nhật ký theo ứng dụng ở bảng mục 8.7 (docs/00 D136). BlueAdmin có thể nối, không bắt buộc.

### 13.33. Thêm ở 1.59 (docs/13 dòng 7l, không có yêu cầu của sản phẩm)

Lọc người và luật nhóm động theo thuộc tính mở rộng: mục 8.2 (docs/00 D137). Sản phẩm không phải đổi gì.

### 13.34. Thêm ở 1.60 (docs/13 dòng 18e, không có yêu cầu của sản phẩm)

Đợt rà soát quyền truy cập lặp lại (docs/00 D138). `POST /admin/v1/access-reviews` nhận thêm `repeatMonths` (1, 3, 6, 12; bỏ trống = một lần).
Mỗi đợt có thêm `repeatMonths`, `nextStartAt` (chỉ đợt mới nhất của chuỗi có; `null` = không còn đợt sau), `previousReviewId`, `repeatProblem` (mã lỗi khiến đợt
gần nhất không bắt đầu được, ví dụ `access_review_empty`, `access_review_reviewers_invalid`, `group_not_found`). `POST /admin/v1/access-reviews/{id}/stop-repeating`
(`policies.write`) dừng chuỗi, đợt đang diễn ra vẫn tiếp tục; huỷ một đợt không dừng chuỗi. BlueAdmin có thể nối, không bắt buộc.

### 13.35. Thêm ở 1.61 (docs/13 dòng 3d, không có yêu cầu của sản phẩm)

Xin vào nhóm riêng tư (docs/00 D139), chỉ ở "Tài khoản của tôi" (`/me/v1`):

- Chủ nhóm: `PUT /me/v1/groups/{id}/join-requests` `{ enabled }` (mặc định tắt; nhóm riêng tư, gán tay, không đặc quyền); `GET …/join-requests` →
  `[{ id, userId, displayName, userPrincipalName, reason, requestedAt }]`; `POST …/join-requests/{requestId}/approve` hoặc `/deny` `{ message? }`.
  `GET /me/v1/groups/owned` có thêm `acceptsJoinRequests`, `waitingJoinRequests`.
- Thành viên: `GET /me/v1/groups/requestable?search=` → `[{ id, displayName, description, requestedAt }]` (`requestedAt` khác `null` = mình đang chờ);
  `POST /me/v1/groups/{id}/join-requests` `{ reason? }` (gọi lại khi đang chờ = sửa lý do). Nhóm không nhận yêu cầu → 404 `group_not_found` như nhóm không có.
- Yêu cầu hết hạn sau 30 ngày. Sản phẩm chỉ thấy `group.membership_changed` như khi thêm bằng tay.

### 13.36. Thêm ở 1.62 (docs/13 dòng 18f, không có yêu cầu của sản phẩm)

Gói truy cập duyệt hai bước (docs/00 D140):

- `POST|PUT /admin/v1/access-packages`: `secondApproverIds` (≤ 20). **Không gửi = giữ như cũ**, `[]` = một bước. Trả thêm `secondApprovalRequired`, `secondApproverIds`.
- Yêu cầu qua bước một vẫn là `PENDING`; danh sách người dùng của gói có thêm `firstDecidedBy`, `firstDecidedAt`, `firstDecisionNote`.
- `/me/v1/access-packages`: `approvalSteps` (0, 1, 2), `waitingStep` (1, 2 hoặc `null`). `/me/v1/access-package-approvals`: `step`, `firstApprovedBy`, `firstNote`; đường
  duyệt không đổi.

### 13.37. Thêm ở 1.63 (docs/13 dòng 18d, không có yêu cầu của sản phẩm)

Duyệt trước khi kích hoạt vai trò quản trị (docs/00 D141), bật cho từng dòng đủ điều kiện, mặc định tắt:

- `POST /admin/v1/admin-role-eligibilities` nhận `approvalRequired`; `PUT /admin/v1/admin-role-eligibilities/{id}/approval` `{ approvalRequired }` (`roles.write`).
- `GET /admin/v1/role-activation-requests` (`roles.read`) → `[{ id, role, scope, orgUnitId, userId, userPrincipalName, displayName, hours, justification, requestedAt, mine }]`;
  `POST …/{id}/approve|deny` `{ note? }` (`roles.write`).
- `/me/v1/roles`: thêm `approvalRequired`, `requestId`, `requestedAt`. `POST /me/v1/roles/{id}/activate` với dòng cần duyệt trả 200, `activationId: null`, `requestId` có giá trị: **chưa**
  giữ vai trò. `POST /me/v1/roles/activation-requests/{requestId}/withdraw` rút yêu cầu.

### 13.38. Thêm ở 1.64 (tự rà, BUG-160, BUG-161)

- `GET /me/v1/export` thêm `directLicences`, `licenceRequests`, `groupJoinRequests`, `accessPackages`, `adminRoles`, `productRoles`, `eligibleAdminRoles`, `roleActivationRequests`, `acceptedTerms`,
  `ownedApplications`. Không nêu tên người quyết định (dữ liệu của người khác); lời nhắn họ gửi cho người đó thì có.
- Đợt soát xét quyền không kết thúc khi tổ chức bị tạm ngưng; lúc mở lại, đợt còn mở có ít nhất 7 ngày để trả lời (`endsAt` có thể dời ra sau).
- `POST /admin/v1/access/policies` và `PUT …/{id}`: người hoặc nhóm không thuộc tổ chức → 400 `policy_condition_invalid` (BUG-162).

### 13.39. Thêm ở 1.65 (tự rà, BUG-164)

- `GET /admin/v1/platform/mail-health` (`platform.tenants.read`): `{ state, pending, failed, sent, lastSentAt, oldestPendingAt, lastError }`. `state`: `IDLE` (chưa có thư nào), `OK`,
  `FAILING` (từ 3 thư liền không gửi được kể từ thư gửi được gần nhất; chưa từng gửi được thì 1; hoặc có thư chờ quá 10 phút mà chưa ai thử gửi). `failed`, `sent` tính 7 ngày.
  `lastError` đã bỏ địa chỉ thư.

### 13.40. Thêm ở 1.66 (docs/13 dòng 7l): thuộc tính mở rộng qua SCIM

- Khối `urn:blueid:params:scim:schemas:extension:organisation:1.0:User` của người (SCIM `/scim/v2/{tenantId}/Users`, cả Bulk) chứa các thuộc tính mở rộng tổ chức đã định nghĩa
  (`/admin/v1/extension-attributes`), tên và kiểu như ở đó. `Schemas` và `ResourceTypes` chỉ nêu khối này khi tổ chức có định nghĩa. Thuộc tính bảo mật (1.41) không bao giờ có mặt.
- Ghi: có khối thì khối là **trọn bộ** (thiếu tên nào thì tên đó bị xoá); PUT/POST **không có** khối thì giá trị giữ nguyên. PATCH theo từng tên, hoặc cả khối. Rỗng/`null` = xoá.
  Chấp nhận số và đúng/sai ở dạng chuỗi, ngày ở dạng dateTime (chỉ giữ ngày). Tên không có định nghĩa hoặc giá trị sai kiểu → 400 `invalidValue`, không tạo/sửa gì.
- Lọc `…:User:<tên>`: chuỗi và ngày mọi toán tử; số và đúng/sai chỉ `eq`, `ne`, `pr`. Không sắp xếp theo các thuộc tính này. SCIM **đi ra** (sang ứng dụng khác): mục 13.41.

### 13.41. Thêm ở 1.67 (docs/13 dòng 10e): trường gửi thêm khi đẩy SCIM

- `PUT /admin/v1/enterprise-apps/{appId}/provisioning` nhận thêm `attributes: [{ source, target }]` (tối đa 20); vắng/`null` = giữ như cũ, `[]` = không gửi thêm gì. `GET` trả lại trong
  `provisioning.attributes`. Mặc định rỗng: ứng dụng chỉ nhận hồ sơ cơ bản như trước.
- `source`: `department`, `employee_id`, `office_location`, `ext.<tên thuộc tính mở rộng>` (thuộc tính bảo mật bị từ chối). `target`: `<URN lược đồ>:<thuộc tính>` hoặc `nickName`, `userType`; không nhận
  lược đồ lõi của SCIM và các thuộc tính quyết định danh tính, trạng thái, mật khẩu, nhóm hay vai trò. Người không có giá trị thì thuộc tính không được gửi. Đổi ánh xạ → lượt sau cập nhật mọi người.

### 13.42. Thêm ở 1.68 (docs/13 dòng 10e): đẩy nhóm qua SCIM

- `PUT /admin/v1/enterprise-apps/{appId}/provisioning` nhận thêm `pushGroups` (vắng/`null` = giữ như cũ; mặc định tắt); `GET` trả `provisioning.pushGroups`, và `lastReport` có thêm
  `groupsCreated`, `groupsUpdated`, `groupsEmptied`.
- Bật thì mỗi nhóm **được gán** cho ứng dụng có một nhóm ở ứng dụng (`POST|PUT {đích}/Groups`: `displayName`, `externalId` = mã nhóm BlueID, `members[].value` = mã người do ứng dụng cấp). Thành viên
  gồm cả người của nhóm lồng bên trong, chỉ những người đang hoạt động ở ứng dụng. Luôn gửi trọn danh sách thành viên.
- Nhóm trùng tên mà BlueID không tạo (khác `externalId`) không bị đụng tới, báo trong `lastReport.errors`. Bỏ gán hoặc xoá nhóm → danh sách thành viên ở ứng dụng thành rỗng, nhóm không bị xoá.
  Tắt `pushGroups` → các nhóm ở ứng dụng giữ nguyên như lượt cuối.

### 13.43. Thêm ở 1.70 (BUG-182): sản phẩm có nhận được sự kiện không

- `GET /admin/v1/platform/event-health` thêm `state` và `lastDeliveredAt` cho từng sản phẩm. `state`: `IDLE` (chưa có sự kiện nào), `OK`, `FAILING` (có sự kiện tạo sau lần giao được gần
  nhất mà sản phẩm từ chối hoặc không giao được; hoặc có sự kiện chờ quá 15 phút, kể cả sản phẩm chỉ kéo mà không kéo).
- Sản phẩm từng mất sự kiện (sai cấu hình, ngừng lâu) **NÊN** đồng bộ lại trạng thái thay vì trông vào sự kiện cũ: `GET /internal/v1/tenants?includeSuspended=true` cho biết
  tổ chức nào `SUSPENDED` (xử lý như `tenant.suspended`) và tổ chức nào hoạt động lại; **vắng mặt không có nghĩa là tạm ngừng** (chỉ là không được phục vụ), nên đừng khoá theo
  vắng mặt. Người dùng: một vòng
  delta đầu của người dùng (mục 8.5). Nên chạy định kỳ, ví dụ mỗi ngày.

### 13.44. Thêm ở 1.71 (BUG-185): lần sao lưu gần nhất

- `GET /admin/v1/platform/backup-health` (`platform.tenants.read`): `{ state, lastBackupAt, lateAfterHours }`. `state`: `NONE` (chưa từng sao lưu bằng `scripts/ops/backup.sh`), `OK`,
  `LATE` (quá `lateAfterHours` giờ), `OFF` (người vận hành đặt `BID_BACKUP_LATE_HOURS=0`).

### 13.45. Thêm ở 1.72 (BUG-186): nhắc trước khi bí mật, chứng chỉ hết hạn

- `GET /admin/v1/reports/expiring-secrets` có thêm loại `certificate_authority`: CA mà tổ chức đăng ký cho đăng nhập bằng chứng thư và cho
  thiết bị (`applicationId` = mã của CA, `clientId` = vân tay SHA-256, `name` = tên CA). Màn hình đọc `kind` phải chịu được loại lạ. Số
  `expiringSecrets` của `GET overview` đếm cả loại này.
- BlueID gửi thư khi còn 30, 7 và 1 ngày: quản trị viên toàn tổ chức, quản trị viên ứng dụng (kể cả người chỉ kích hoạt vai trò khi cần) và quản
  trị viên nền tảng (tenant nền tảng) nhận mọi thứ sắp hết hạn; chủ ứng dụng nhận bí mật và chứng chỉ của ứng dụng mình. Mỗi mốc một lần, gộp
  một thư mỗi người. Ứng dụng đã tắt và chứng chỉ ứng dụng đã có bản mới (còn hơn 30 ngày) không nhắc. API không đổi.

### 13.46. Thêm ở 1.73 (BUG-187): kết nối của tổ chức đang hỏng

- `GET /admin/v1/connection-health` (`apps.read`) → `[{ kind, id, name, problem, since }]`, rỗng = mọi thứ chạy tốt. `kind`: `AGENT` (tác tử
  BlueID Connect), `APP_PROVISIONING` (đẩy SCIM sang ứng dụng, `id` = mã ứng dụng), `LOG_STREAM` (luồng nhật ký). `problem`: `SILENT` (tác tử
  thôi gọi về, `since` = lần gọi cuối) hoặc `FAILING` (các lượt chạy đều báo lỗi, `since` = lúc BlueID thấy lần đầu). Màn hình phải chịu được giá
  trị lạ.
- Chỉ hiện khi đã kéo dài: lỗi 3 giờ; tác tử im lặng 30 phút nếu nó kiểm mật khẩu, ba lần nhịp chạy (ít nhất 3 giờ) nếu nó báo nhịp, 26 giờ nếu
  không báo (tác tử cũ, hoặc chạy theo lịch riêng). Chạy lại được là hết hiện ngay.
- Mỗi lần hỏng có một thư cho quản trị viên toàn tổ chức; quản trị viên ứng dụng chỉ nhận phần đẩy sang ứng dụng.
- Báo cáo của tác tử (`POST /agent/v1/{tenantId}/sync-report`) có thêm `intervalSeconds` khi nó chạy như dịch vụ.
- Bên gọi SCIM bằng token không nằm trong danh sách: BlueID không biết khi nào nó phải gọi.

### 13.47. Thêm ở 1.74 (BUG-189): việc chạy nền có đang chạy không

- `GET /admin/v1/platform/background-health` (`platform.tenants.read`) → `{ state, lastSeenAt, jobs: [{ name, late, lastOkAt, lastErrorAt, lastError }] }`.
  `state`: `OK`; `STOPPED` (5 phút không tiến trình nào chạy việc nền — container `worker` dừng); `FAILING` (có việc `late`: ba giờ chưa chạy
  được lần nào). `lastError` chỉ là loại lỗi; chi tiết ở nhật ký máy chủ. `name` là mã; màn hình phải chịu được mã lạ.
- `/health` của `worker` không đổi: một việc lỗi không làm container bị khởi động lại.

### 13.48. Thêm ở 1.75 (BUG-190): chứng chỉ HTTPS của chính BlueID

- `GET /admin/v1/reports/expiring-secrets` của tenant nền tảng có thêm loại `tls_certificate`: chứng chỉ mà địa chỉ của BlueID (issuer) đang trình ra
  (`applicationId` toàn số 0, `clientId` = vân tay, `name` = tên máy chủ). Chỉ hiện khi còn dưới một phần năm thời hạn (nhiều nhất 30 ngày), tức
  khi việc gia hạn tự động đáng ra đã xong; `overview` đếm cả nó, và thư nhắc của mục 13.45 gồm cả nó.
- BlueID không kết nối được tới địa chỉ của chính nó thì không có dòng này. Tenant khác không bao giờ thấy.

### 13.49. Thêm ở 1.76 (BUG-195): dung lượng ổ đĩa của máy chủ

- `GET /admin/v1/platform/disk-health` (`platform.tenants.read`) → `{ state, freeBytes, totalBytes }`. `state`: `OK`; `LOW` (còn dưới một phần mười ổ
  đĩa; ổ lớn thì dưới 20 GB, ổ nhỏ thì dưới 2 GB); `UNKNOWN` (không đọc được, hai số là `null`).
- Là ổ đĩa của máy chủ trả lời yêu cầu. PostgreSQL đặt trên máy khác thì phải canh riêng.
- Khi `LOW`, quản trị viên nền tảng nhận thư mỗi ngày một lần.

### 13.50. Thêm ở 1.77 (BUG-196): nhật ký kiểm toán có bị sửa không

- `GET /admin/v1/platform/audit-health` (`platform.tenants.read`) → `{ state, checkedAt, rows, broken }`. BlueID đi hết chuỗi băm mỗi ngày một lần.
  `state`: `NONE` (chưa kiểm lần nào); `OK`; `BROKEN` (`broken` = id các dòng bị sửa, hoặc đứng ngay sau dòng bị xoá; nhiều nhất 100 dòng mỗi lần kiểm).
- `POST /admin/v1/platform/audit-health/acknowledge` (`platform.keys.write`), thân `{ rows: [id…] }`: người vận hành đã xem xét các dòng đó; `state` trở
  lại `OK` khi không còn dòng nào. Việc xác nhận được ghi vào nhật ký kiểm toán. Dòng không đang bị báo: 400 `audit_rows_not_broken`.
- Thấy dòng mới không khớp thì quản trị viên nền tảng nhận thư, mỗi nhóm dòng một lần. `background-health` có thêm việc `AUDIT_CHAIN`.

### 13.51. Thêm ở 1.78 (BUG-201): nhóm nào của tôi rời được

- `GET /me/v1/groups`: mỗi nhóm có thêm `canLeave`. `false` = chỉ ở trong nhóm qua một nhóm khác, hoặc nhóm do quy tắc, SCIM, LDAP giữ; gọi `leave` sẽ bị từ chối.
- `GET /me/v1/groups/joinable` và `…/requestable` không còn liệt kê nhóm mà người gọi đã ở trong qua một nhóm khác. `join` không đổi.

### 13.52. Thêm ở 1.79 (BUG-204, BUG-206): người giữ lối vào cuối cùng

- Tài khoản khẩn cấp *dùng được* = người của tổ chức, đang hoạt động, giữ `GLOBAL_ADMIN` (tenant nền tảng: cả `PLATFORM_ADMIN`) toàn tổ chức và không có hạn. `PUT /admin/v1/access/emergency-accounts` chỉ nhận người như vậy (400 `emergency_account_not_admin`); bật chính sách chặn hoặc đòi thêm cần ít nhất một tài khoản dùng được (422 `emergency_account_required`).
- Xoá, khoá (cổng, SCIM, BlueID Connect) hoặc gỡ vai trò của tài khoản khẩn cấp dùng được **cuối cùng**: 409 `user_is_emergency_account`. Đặt tài khoản khác trước rồi làm lại.
- 409 `last_global_admin` áp cả cho người vận hành nền tảng (`PLATFORM_ADMIN`) cuối cùng còn hoạt động; người đang bị khoá không tính là người còn lại.

### 13.53. Thêm ở 1.80: tên ngắn của tổ chức làm địa chỉ riêng

Mỗi tổ chức có một tên ngắn (`slug`) từ lúc tạo. Từ 1.80 sản phẩm đọc được nó để tạo địa chỉ riêng cho tổ chức, ví dụ `acme.bluesite.example` (docs/00 D161).

- **Khoá dữ liệu vẫn là `tid`.** Tên ngắn đổi được, chỉ dùng để tra tên máy chủ ↔ tenant. Nó không có trong thẻ, vì thẻ cũ sẽ mang tên cũ.
- Đọc: `slug` ở `GET /directory/v1/tenant`; `slug` và `formerSlugs[]` (cũ nhất trước) ở `GET /internal/v1/tenants`. Gói: `BlueIdServedTenant.Slug`, `FormerSlugs`.
- Đổi: `PUT /admin/v1/platform/tenants/{id}/slug` `{ slug }`, quyền `platform.tenants.write`, trả trang chi tiết tenant (có `formerSlugs[]`). Áp cả cho tenant nền tảng. Đặt lại tên đang dùng: không làm gì.
- Tên mới: 3–50 ký tự `a-z 0-9`, gạch nối ở giữa, không có `--`. Sai → 400 `slug_not_an_address`; tên của chính dịch vụ (`www`, `admin`, `login`, `bluesite`…) → 400 `slug_reserved`; đang hoặc **từng** thuộc tổ chức khác → 409 `tenant_slug_taken`.
- Lúc **tạo** tenant luật vẫn rộng như trước (1–63 ký tự, có thể có `--`). Sản phẩm coi tên ngoài luật mới là "chưa có địa chỉ riêng" cho tới khi người điều hành đổi.
- Tên cũ thuộc về tổ chức mãi mãi, kể cả sau khi tổ chức bị xoá hẳn. Sản phẩm **NÊN** dẫn địa chỉ mang tên cũ tới địa chỉ mới. Tổ chức lấy lại được tên cũ của mình, trừ tên nay thuộc danh sách dành riêng (`slug_reserved`).
- Sự kiện `tenant.slug_changed` (mục 7.2). Lỡ sự kiện thì vòng đọc `GET /internal/v1/tenants` sửa lại.
- Tên miền, tên đăng nhập và địa chỉ thư **không** đổi theo; tên miền ban đầu giữ tên cũ.
- **Đăng nhập từ địa chỉ riêng**: BlueID không nhận redirect có ký tự đại diện và không cần biết địa chỉ của từng tổ chức. Sản phẩm đăng ký **một** địa chỉ nhận chung (`https://bluesite.example/signin-oidc`, và một địa chỉ sau đăng xuất), rồi tự đưa phiên sang địa chỉ của tổ chức. Địa chỉ nhận chung phải trả trang 200 tự chuyển, không trả 302: `form_post` đến từ trang của BlueID có CSP `form-action`, và Chrome áp nó cho cả chuyển hướng theo sau biểu mẫu.

### 13.54. Thêm ở 1.81: bản sao lưu ở máy khác

- `GET /admin/v1/platform/backup-health` thêm `offsiteState` (`NONE` = chưa thấy bản nào, `OK`, `LATE`, `OFF`, cùng ngưỡng `lateAfterHours`) và `lastOffsiteAt`: lúc **chụp** bản sao lưu
  mới nhất đã tới máy khác (`scripts/ops/backup-offsite.sh`, docs/00 D163). `state` giữ nguyên nghĩa: chỉ nói bản sao lưu trên máy chủ.

### 13.55. Thêm ở 1.82: thư bị nơi nhận trả lại

BlueID giao thư cho một máy chủ thư. Máy chủ đó nhận xong mới biết nơi nhận có chịu nhận hay không, nên sản phẩm chuyển thư (BlueMail) báo lại:

- `POST /internal/v1/mail/returns` (mục 10), chỉ khi **bỏ hẳn**: lỗi 5xx cuối cùng, hết hạn thử lại, hoặc thư báo lỗi tới sau. Không báo lỗi tạm. Không gửi tiêu đề hay nội dung thư.
- `messageId`: Message-ID của thư, có hoặc không có `< >`. `recipient`: người nhận, không phân biệt hoa thường. Mỗi cặp là một thư; báo lại vẫn `204`, báo cáo **đầu tiên** được giữ.
- `status`: mã `x.y.z` (RFC 3463), mã khác dạng bị bỏ qua. `reason`: lời của nơi nhận, tối đa 500 ký tự (dài hơn bị cắt), luôn hiện như chữ thuần.
  `occurredAt`: ISO 8601; thiếu hoặc ở tương lai thì lấy giờ nhận báo cáo.
- BlueID nhớ thư 30 ngày; báo muộn hơn, hoặc về thư gửi trước bản 1.82 → 404 `mail_not_found`. BlueID cũ hơn 1.82 trả 404 **không có** mã này.
- `GET /admin/v1/users/{id}/mail-problems` (quyền `directory.users.security`): các địa chỉ của người này mà thư **mới nhất** không tới,
  `[{ "address", "state": "FAILED" | "RETURNED", "at", "reason" }]`. Một thư gửi được sau đó làm địa chỉ biến khỏi danh sách.
- `GET /admin/v1/platform/mail-health` thêm `returned` (7 ngày); thư bị trả không còn tính trong `sent`. `state` là `FAILING` cả khi ba thư gần nhất, tới ba địa chỉ khác nhau, đều bị trả.

### 13.56. Yêu cầu xử lý ở 1.83

| Yêu cầu | 1.83 | Ở đâu / lý do |
|---|---|---|
| B-60 kênh phát hành của tổ chức | Có | Mục 8.7 "Kênh phát hành", 8.4. Đề nghị gốc cho claim hoặc danh bạ: chọn danh bạ, để đổi kênh có hiệu lực trong 5 phút chứ không đợi thẻ mới |

### 13.57. Yêu cầu xử lý ở 1.84

| Yêu cầu | 1.84 | Ở đâu / lý do |
|---|---|---|
| B-59 loại nhóm cộng tác | Có | Mục 8.7 "Nhóm cộng tác", 7.2, 8.3. Mặc định không nhận khách (Microsoft mặc định nhận): chọn phía chặt hơn |

### 13.58. Yêu cầu xử lý ở 1.85

| Yêu cầu | 1.85 | Ở đâu / lý do |
|---|---|---|
| B-56 sự kiện khi vai trò quản trị đổi | Có | Mục 7.2 `user.admin_roles_changed`. Không gửi `user.sessions_revoked`: người đổi vai trò không phải đăng nhập lại |

### 13.59. Yêu cầu xử lý ở 1.86

| Yêu cầu | 1.86 | Ở đâu / lý do |
|---|---|---|
| B-57 vai trò quản trị cho nhóm | Có, theo quyết định của chủ dự án (2026-12-27) | Mục 8.7 "Nhóm giữ vai trò quản trị". Thay phần "chỉ cho người" của docs/00 D56 |

### 13.60. Yêu cầu xử lý ở 1.87

| Yêu cầu | 1.87 | Ở đâu / lý do |
|---|---|---|
| B-58 đối tác quản trị tổ chức khách | Có, có rào chắn theo quyết định của chủ dự án (2026-12-27) | Mục 8.7 "Quan hệ đối tác", 5.3 (`acct`, `bid_partner`), 7.2. Không uỷ thác `GLOBAL_ADMIN` và vai trò cấp được vai trò |

### 13.61. Yêu cầu xử lý ở 1.88

| Yêu cầu | 1.88 | Ở đâu / lý do |
|---|---|---|
| Đọc người quản lý và cấp dưới qua `/admin/v1` (BlueAdmin, sau B-58) | Có | Mục 8.7 dòng "Người dùng". Quản trị viên đơn vị không thấy tên người ngoài đơn vị, như mọi chỗ khác của `/admin/v1` |

### 13.62. Yêu cầu xử lý ở 1.89

| Yêu cầu | 1.89 | Ở đâu / lý do |
|---|---|---|
| B-61 thiết lập khách chung cho mọi nhóm cộng tác | Có, đúng khuôn đề nghị | Mục 8.7 "Nhóm cộng tác", 7.2, 8.3. Sự kiện: `tenant.collaboration_groups_changed` |

### 13.63. Yêu cầu xử lý ở 1.90

| Yêu cầu | 1.90 | Ở đâu / lý do |
|---|---|---|
| B-53 văn bản mục 8.7 (`count`, giới hạn `top`) | Đã sửa | Nhật ký ≤ 500; danh sách người và nhóm ≤ 999 (văn bản cũ ghi 1000) |
| B-54 trường lạ khi tạo, sửa người | Có, theo yêu cầu của người gọi | Mục 8.4. Không từ chối mặc định được: đó là thay đổi phá vỡ (docs/00 D172). `managerId`, `orgUnitId` vẫn có lời gọi riêng |
| B-55 mã lỗi thiếu, `failureCode` | Đã ghi | Mục 12.1, 12.2 |
| B-62 nhóm không chủ, người chưa có giấy phép | Có | Mục 8.2; nhóm không chủ có cả ở `/admin/v1/groups` |

## 14. Lịch sử thay đổi hợp đồng

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| 1.0 | 2026-11-25 | Bản đầu (Phase 0) |
| 1.1 | 2026-11-25 | Làm rõ (Phase 2, trước khi có sản phẩm nào tích hợp): client assertion phải có `typ: client-authentication+jwt`. Thêm: `client_secret_post` tuỳ chọn theo ứng dụng (mặc định tắt); claim `scope` (RFC 9068) bên cạnh `scp`; ghi rõ claim `oi_*` là nội bộ; giá trị `iss` chính xác là issuer **kèm `/` cuối** như trong discovery (ví dụ `https://id.example.com/`) — sản phẩm luôn lấy issuer từ discovery và so nguyên chuỗi |
| 1.2 | 2026-11-28 | Thêm (Phase 3): mục 5.3.1 — bảng `amr`/`acr` theo cách đăng nhập, `acr_values` (`mfa`, `phr`) ở authorize, `urn:blueid:acr:phr` trong `acr_values_supported`. Sự kiện `user.credentials_changed` bắt đầu phát `kind` = `mfa_added` / `mfa_removed` (đã có từ 1.0). Không đổi gì sẵn có |
| 1.3 | 2026-11-28 | Thêm/ghi rõ (Phase 4, trước khi có sản phẩm nào tích hợp): thuộc tính lọc, `not`, `orderBy`, ETag/412, xoá mềm qua API, khả năng thấy nhóm riêng của thẻ uỷ quyền, khuôn danh sách quan hệ, `membersDelta` vòng đầu và kết quả ròng, mã lỗi mới. `roles`, `lic`, `groups`/`hasgroups` bắt đầu được phát (đã có từ 1.0): `groups` là nhóm bắc cầu; `groupClaims = SECURITY` gồm nhóm bảo mật và bảo mật có thư. Không đổi gì sẵn có |
| 1.4 | 2026-11-29 | Thêm/ghi rõ (Phase 5, trước khi có sản phẩm nào tích hợp): cách xác thực `/events/v1/poll` (thẻ có `events.poll` của ứng dụng gắn tài nguyên), sự kiện `FAILED` vẫn kéo được; hành vi `claims`/`xms_cc` ở BlueID; `PUT /internal/v1/users/{sub}/legal-hold` (phạm vi mới `internal.users.legal_hold`), người gọi `/internal/v1` phải gắn tài nguyên, giới hạn tốc độ, khuôn trả lời nhóm ở `by-address`; quy tắc mật khẩu ứng dụng; trường `appPasswordsAllowed` của chính sách MFA; mã lỗi mới. Gói `BlueID.AspNetCore` và `@blueid/client` 1.4. Không đổi gì sẵn có |
| 1.5 | 2026-11-29 | Thêm (Phase 6, trước khi có sản phẩm nào tích hợp): Device Authorization và Token Exchange chạy thật (đã có trong 1.0, nay ghi chi tiết: trang `/device`, luật đổi thẻ và API quản trị của nó, claim `act`, trả lời không có refresh token), `grant_types_supported` thêm hai grant đó; PAR bắt buộc theo ứng dụng có phép thử; ES256 theo ứng dụng, JWKS có khoá EC; cổng loopback tuỳ ý (đã có trong 1.0) chạy thật; `IBlueIdTokenExchange` trong gói. Khách mời và nhiều tổ chức (mục 4.1): tham số `bid_tenant`, phiên khách gắn phiên gốc, giới hạn danh bạ của khách, API khách mời và cài đặt liên tenant, mã lỗi mới. Không đổi gì sẵn có |
| 1.6 | 2026-11-29 | Ghi rõ (Phase 7): `app.consent_revoked` bắt đầu được phát (đã có từ 1.0) và việc rút đồng ý dừng refresh token ngay; bí mật của ứng dụng có hạn dùng — bí mật hết hạn bị từ chối như bí mật sai (`invalid_client`); mã lỗi mới của API quản trị. Không đổi gì sẵn có |
| 1.18 | 2026-11-29 | Thêm (Phase 12, quản trị tenant của nền tảng): sự kiện `tenant.deleted` (mục 7.2, 7.5); endpoint mỗi sản phẩm phải có `GET {resource}/blueid/tenants/{tid}/status` (mục 7.7, gói `MapBlueIdTenantStatus`); phiên hỗ trợ: `amr` `support` và `act { sub, bid_support }` (mục 5.3); API quản trị tenant của nền tảng (mục 9); mã lỗi mới (mục 12). Sửa: `amr`, `roles`, `lic`, `groups`, `xms_cc` luôn là mảng JSON như đã ghi (BUG-056). Ứng dụng do tenant đăng ký có thể bắt buộc PAR và chọn chữ ký ES256 (BUG-057). Tenant có thể tắt việc người dùng tự đồng ý (`PATCH /admin/v1/tenant { usersMayConsent }`): ứng dụng không phải first-party chưa có đồng ý của quản trị viên thì authorize trả `access_denied` (BUG-058). `GET /admin/v1/reports/expiring-secrets` thêm trường `kind` (`client_secret`, `saml_signing_certificate`, `idp_signing_certificate`) và gồm cả chứng chỉ (BUG-059). Thương hiệu: `PUT /admin/v1/branding` nhận thêm `termsUrl`, `privacyUrl` (https); `PUT|DELETE /admin/v1/branding/background` `{ image }` (BUG-061). Ứng dụng nhiều tenant của nhà phát hành khác: `POST /admin/v1/applications` nhận `multiTenant`; `GET|POST /admin/v1/applications/external` (`{ clientId }`), `DELETE …/external/{id}`; ứng dụng chưa được tenant thêm → authorize `access_denied`, làm mới `invalid_grant`; mã lỗi `application_not_multi_tenant` (422), `application_already_added` (409) (BUG-063). Giấy phép chỉ có hiệu lực khi gói của SKU còn sống — gói hết hạn phát `user.license_changed` `removed` (D37, BUG-055). Thẻ đổi từ phiên hỗ trợ giữ người điều hành ở `act.act` (BUG-065). Mã lỗi `slug_reserved` (400) khi tạo tenant (BUG-071); `outbound_token_required_for_new_url` (400), `user_still_provisioned` (409) (BUG-076/077). Xoá/khoá quản trị viên toàn cục còn hoạt động cuối cùng (cả SCIM `DELETE`, `active:false`) → 409 `last_global_admin`; SCIM PUT không có `active` giữ nguyên trạng thái (BUG-078/079). `app-passwords/verify` thêm lý do `federated_domain` (BUG-083). Mã lỗi 403 `target_is_administrator`, `group_is_privileged`; `/directory/v1` thay mặt người theo quyền của người, delta 403 cho người không đọc được toàn tenant (BUG-094..097). Phép thử: `Phase12SubscriptionTests`, `Phase12TenantAdminTests`, `Phase12TenantLifecycleTests`, `Phase2Tests` (amr mảng), `Phase6Tests.Token_exchange_from_a_support_session_keeps_the_operator_as_the_prior_actor`. Không bỏ, không đổi nghĩa gì sẵn có |
| 1.27 | 2026-12-07 | Thêm (R-OFFICE-03 của BlueOffice; docs/00 D66; mục 13.3): vai trò quản trị sản phẩm `MAIL_ADMIN`, `CHAT_ADMIN`, `DRIVE_ADMIN`, `OFFICE_ADMIN` — gán cho người, toàn tenant, có trong `GET /admin/v1/admin-roles` và `bid_admin_roles`, không cho quyền BlueID (mục 3.1, 5.3); mã lỗi `admin_role_tenant_only` (mục 12). Phép thử: `Contract127Tests`. Bảng mục 8.7 thêm dòng đơn vị tổ chức (`org-units`, đã có trong OpenAPI từ trước; chỉ ghi lại). Gói 1.27.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.28 | 2026-12-07 | Thêm (B-22 của BlueAdmin; docs/00 D67; mục 13.4): chính sách nhóm `GET\|PUT /admin/v1/policies/groups` — đặt tên (tiền tố, hậu tố, từ chặn) khi tạo/đổi tên nhóm, hạn dùng (nhắc chủ sở hữu, xoá mềm khi hết hạn); gia hạn `POST /admin/v1\|/me/v1\|/directory/v1 groups/{id}/renew`, `GET /admin/v1/groups/{id}/expiration`, `GET /me/v1/groups/owned` (mục 8.4, 8.7); sự kiện `group.expiring`, `group.renewed`, `group.deleted.reason = expired` (mục 7.2); mã lỗi `group_name_blocked`, `group_name_policy` (mục 12); OpenAPI cập nhật. Phép thử: `Contract128Tests`, `AdminOpenApiTests`. Gói 1.28.0 (không đổi API). Mặc định (chưa đặt chính sách) giữ nguyên hành vi cũ. Không bỏ, không đổi nghĩa gì sẵn có |
| 1.29 | 2026-12-07 | Thêm (B-23 của BlueAdmin; docs/00 D68; mục 13.5): chính sách tự cấp giấy phép `GET\|PUT /admin/v1/policies/license-auto-claim` — người thuộc tenant chưa có giấy phép của một tài nguyên được gán SKU của quy tắc lúc nhận thẻ đầu tiên cho tài nguyên đó (còn ghế; mỗi người mỗi SKU một lần), `user.license_changed` như gán tay (mục 5.3, 8.7); lỗi `bad_request` thêm `errors[].field` chỉ trường sai (mục 8.1, 12); OpenAPI cập nhật. Phép thử: `Contract129Tests`, `AdminOpenApiTests`. Gói 1.29.0 (không đổi API). Mặc định giữ nguyên hành vi cũ. Không bỏ, không đổi nghĩa gì sẵn có |
| 1.30 | 2026-12-07 | Thêm (B-24, B-25 của BlueAdmin; docs/00 D69; mục 13.6): trường người dùng `pronouns`, `namePronunciation` theo chính sách `GET\|PUT /admin/v1/policies/profile-fields` (mặc định tắt; tắt thì xoá giá trị) (mục 8.3, 8.7); `profile.helpdesk` của tổ chức (`PATCH` không có nó = giữ nguyên), đọc ở `GET /directory/v1/tenant`; `dataRegion` ở `GET /admin/v1/tenant` (mục 8.4, 8.7); mã lỗi `profile_field_disabled`, `profile_url_invalid` (mục 12); OpenAPI cập nhật. Phép thử: `Contract130Tests`, `AdminOpenApiTests`. Gói 1.30.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.31 | 2026-12-07 | Thêm (B-26 của BlueAdmin; docs/00 D70; mục 13.7): máy khách công khai của sản phẩm khai được `"deviceCode": true` (grant device code, không cần redirect, mục 3.1); BlueAdmin có công cụ dòng lệnh `blueadmin-cli` và đổi thẻ do ứng dụng của chính nó cấp lấy `admin.read`/`admin.readwrite` và `<sp>.admin` không cần luật của nền tảng (mục 3.5, 9). Phép thử: `Contract131Tests`, `ProductClientsTests`. Gói 1.31.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.32 | 2026-12-08 | Thêm (B-27 của BlueAdmin; docs/00 D72; mục 13.8): đổi thẻ dựng sẵn của trung tâm quản trị (1.31) cấp thêm `directory.read` / `directory.readwrite` cho `{issuer}/directory` — script của BlueAdmin gọi `/directory/v1` với tư cách người quản trị, cùng giới hạn thẻ gốc. Làm rõ mục 9: luật của nền tảng quyết định phạm vi của lần đổi thẻ, ứng dụng không cần quyền riêng với tài nguyên đích (BUG-128). Không đổi gì sẵn có |
| 1.33 | 2026-12-08 | Thêm (B-28 của BlueAdmin; docs/00 D73; mục 13.9): yêu cầu đồng ý của quản trị viên — `GET /admin/v1/consent-requests`, `POST …/{id}/approve`, `POST …/{id}/deny`; người không được tự đồng ý gửi yêu cầu kèm lý do trên trang đồng ý. Đổi hành vi có báo trước: khi người dùng không được tự đồng ý, authorize (không `prompt=none`) đưa tới trang đồng ý ở chế độ yêu cầu thay vì trả `access_denied` ngay; ứng dụng vẫn nhận `access_denied` khi người đó quay lại |
| 1.34 | 2026-12-08 | Thêm (B-29 của BlueAdmin; docs/00 D74; mục 13.10): chặn ứng dụng trong tổ chức — `GET\|POST /admin/v1/applications/blocked`, `DELETE …/blocked/{applicationId}`; ứng dụng bị chặn nhận `access_denied` ở authorize, làm mới và mọi grant khác trong tổ chức đó, refresh token bị thu hồi khi chặn; mã lỗi `app_not_blockable` (422), `app_not_blocked` (404), `app_blocked` (409); OpenAPI cập nhật. Phép thử: `Contract134Tests`, `AdminOpenApiTests`. Gói 1.34.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.35 | 2026-12-08 | Thêm (B-30 của BlueAdmin; docs/00 D75; mục 13.11): danh mục ứng dụng — nhà phát hành `GET\|PUT /admin/v1/applications/{id}/listing`, người vận hành duyệt `GET /admin/v1/platform/catalog-reviews`, `POST …/{applicationId}/approve\|reject`, tổ chức xem `GET /admin/v1/applications/catalog`; `POST /admin/v1/applications/external` trả 409 `app_blocked` cho ứng dụng tổ chức đã chặn; mã lỗi mới (mục 12); OpenAPI cập nhật. Phép thử: `Contract135Tests`, `AdminOpenApiTests`. Gói 1.35.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.36 | 2026-12-13 | Thêm (R7 của BlueChat; docs/00 D76; mục 13.12): ứng dụng bí mật của tổ chức dùng Client Credentials với vai trò ứng dụng tổ chức đã gán cho nó (mục 4) — thẻ `idtyp = app`, `roles`, không `scp`; ứng dụng đăng ký trước đó tự có grant khi BlueID khởi động. Trả lời R8 của BlueMail (mục 13.12, không đổi gì). Phép thử: `Contract136Tests`. Gói 1.36.1 (không đổi API; phụ thuộc .NET 10.0.16; thẻ v1.36.0 không đăng được, BUG-132). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.37 | 2026-12-13 | Thêm (R8 của BlueChat; docs/00 D78; mục 13.13): claim `app_displayname` trong thẻ ứng dụng (`idtyp = app`, mục 5.3). Phép thử: `Contract137Tests`. Gói 1.37.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.38 | 2026-12-13 | Thêm (B-31 của BlueAdmin; docs/00 D79; mục 13.14): phạm vi `launcher.read` của tài nguyên BlueAdmin, sản phẩm Blue lấy bằng đổi thẻ dựng sẵn cho thành viên (mục 3.5, 9). Phép thử: `Contract138Tests`, `Phase6GuestTests.A_guest_gets_no_launcher_token_of_the_organisation`. Gói 1.38.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.39 | 2026-12-14 | Thêm (đặc tả 4 và 6.5, rà đặc tả; docs/00 D81, BUG-139): ứng dụng bí mật của tổ chức đăng ký chứng chỉ để xác thực bằng `private_key_jwt` — `POST /admin/v1/applications/{id}/certificates`, `DELETE …/certificates/{certificateId}`, trường `certificates` của ứng dụng; assertion phải gọi tên chứng chỉ (`kid`/`x5t#S256`), hết hạn → `invalid_client`; báo cáo hết hạn thêm loại `client_certificate` (cùng `saml_app_signing_certificate`, `saml_app_encryption_certificate`, BUG-135); mã lỗi mới (mục 12); OpenAPI cập nhật. Mô tả OpenAPI của `/directory/v1`, `/me/v1`, `/internal/v1` công bố ở `/{api}/v1/openapi.json`, cùng nội dung với `docs/openapi/{api}-v1.json` như `/admin/v1` (đặc tả 5, BUG-140) — từ nay đổi các API đó cũng đổi tệp tương ứng; nội dung các mục 8, 10 không đổi. Ứng dụng không có chứng chỉ giữ nguyên hành vi. Phép thử: `Contract139Tests`, `Phase12ExpiringTests`, `AdminOpenApiTests`. Gói 1.39.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có Ghi rõ vòng đầu của delta (mục 8.5, R11 BlueMail): đối tượng đã xoá mềm không có mặt. |
| 1.40 | 2026-12-15 | Thêm (so sánh Entra ID docs/13; docs/00 D84; mục 4.2, 13.15): điều khiển phiên `session.neverPersistentBrowser` của chính sách truy cập có điều kiện (`/admin/v1/access/policies`) — cookie đăng nhập hết khi đóng trình duyệt, thắng lựa chọn "Duy trì đăng nhập" của người dùng. `POST /me/v1/sign-ins/{id}/report` ("Không phải tôi", docs/13 dòng 2c): kết thúc mọi phiên khác của người đó (sản phẩm nhận sự kiện phiên như thường), ghi `user.sign_in_reported` vào nhật ký kiểm toán, trả `{ signInId, sessionsEnded, passwordChangeUrl }`; mã lỗi `sign_in_not_found`. Sản phẩm không đổi gì. Phép thử: `Phase8Tests.Stay_signed_in_is_the_persons_choice_unless_a_policy_says_never`, `EntraParityTests`, `AdminOpenApiTests`. Quản trị: `GET /admin/v1/users/{id}/devices`, `DELETE …/devices/{deviceId}` (mục 8.7, docs/13 dòng 2d, 6c). Tổ chức của tôi (docs/13 dòng 2e, docs/00 D85): `GET /me/v1/organizations` (`{ tenantId, name, relationship: home\|guest, current, since }`), `POST /me/v1/organizations/{tenantId}/leave` (tiếp ở dưới) — xoá tài khoản khách ở tổ chức đó như quản trị viên xoá (sản phẩm của tổ chức đó nhận `user.deleted` như thường), trả `{ tenantId, signedOut }`; mã lỗi `organization_is_home` (409), `organization_not_found` (404). Ứng dụng của tổ chức (docs/13 dòng 9b, 9c, docs/00 D86): xoay bí mật giữ bí mật cũ thêm `keepPreviousDays` ngày (mặc định 0 = như cũ), kết thúc sớm bằng `DELETE …/secret/previous`; sửa địa chỉ chuyển hướng và địa chỉ quay về sau đăng xuất `PUT …/redirect-uris`; mã lỗi `keep_previous_days_invalid` (400), `previous_secret_not_found` (404), `app_redirects_not_allowed` (409, ứng dụng sản phẩm Blue). Từ cấm riêng của tổ chức (docs/13 dòng 4e, docs/00 D87): `bannedWords` của `GET/PUT /admin/v1/policies/password` (tối đa 1000 từ, 4..64 ký tự); mật khẩu chứa một từ → lỗi trường `password_banned_word`; danh sách sai → `banned_word_invalid`, `banned_words_too_many` (400). Trình chạy ứng dụng (docs/13 dòng 3a): `GET /me/v1/launch` thêm `kind` và ứng dụng OIDC có `homePageUrl` (`PUT /admin/v1/applications/{id}/home-page`, mã lỗi `home_page_url_invalid` 400). Nhật ký (docs/13 dòng 13d, 13e, docs/00 D88): `GET /admin/v1/sign-in-logs/export.csv`, `GET /admin/v1/audit-logs/export.csv`, `GET|PUT /admin/v1/sign-in-logs/retention`. Thương hiệu theo ngôn ngữ (docs/13 dòng 16b, docs/00 D89): `localized` của `GET|PUT /admin/v1/branding`; mã lỗi `branding_language_invalid` (400). Đăng nhập không tương tác và của ứng dụng (docs/13 dòng 13b, docs/00 D90): bộ lọc `kind` của `GET /admin/v1/sign-in-logs` và `export.csv` (mặc định chỉ tương tác, như trước), mỗi dòng có `kind`; CSV thêm cột `kind` sau `occurredAt`; `/me/v1/sign-ins` vẫn chỉ tương tác. Mã truy cập tạm (docs/13 dòng 5h, docs/00 D91): `GET|POST|DELETE /admin/v1/users/{id}/access-pass` (`users.security`; POST `{ startsAt?, lifetimeMinutes = 60, oneTime = true }` trả `{ code, startsAt, expiresAt, oneTime }` — mã chỉ có ở câu trả lời này); đăng nhập bằng mã có `amr = ["tap", "mfa"]`. Nhắc đăng ký phương thức (docs/13 dòng 4c, docs/00 D92): trường tuỳ chọn `registrationNudgeDays` (0..14, bỏ trống khi gửi = giữ nguyên) của `GET|PUT /admin/v1/policies/mfa`. Nhóm của tôi (docs/13 dòng 3d, docs/00 D93): `GET /me/v1/groups/joinable?search=`, `POST /me/v1/groups/{id}/join|leave`, chủ nhóm `GET|POST /me/v1/groups/{id}/members` (`{ userId }` hoặc `{ userPrincipalName }`) và `DELETE /me/v1/groups/{id}/members/{userId}`; mã lỗi `group_not_joinable`, `group_managed_elsewhere`, `group_privileged` (422), `members_only` (403). Sản phẩm nhận `group.membership_changed` như khi quản trị viên đổi. Khoá OATH phần cứng (docs/13 dòng 5j, docs/00 D94): `POST /admin/v1/users/{id}/oath-tokens` `{ serial, secret, period = 30, digits = 6, code }` (`users.security`) trả `{ methodId, name, serial, period, digits }`; đăng nhập bằng khoá có `amr` như ứng dụng xác thực (`otp`); mã lỗi `oath_serial_invalid`, `oath_settings_invalid`, `oath_secret_invalid` (400), `oath_serial_taken` (409). Nền tảng thiết bị (docs/13 dòng 12c, docs/00 D95): `conditions.platforms` `{ include: ["any"|nền tảng…], exclude: [nền tảng…] }` của `/admin/v1/access/policies` (nền tảng: `android`, `ios`, `windows`, `macos`, `linux`, `other`; bỏ trống = mọi nền tảng), `platform` của what-if (bỏ trống = `other`); giá trị lạ → `policy_condition_invalid`. Điều khoản sử dụng (docs/13 dòng 1g, 12h, docs/00 D96): `GET|POST /admin/v1/access/terms`, `PUT|DELETE /admin/v1/access/terms/{id}` (`{ name, text }`; sửa nội dung → `version` + 1), `GET /admin/v1/access/terms/{id}/acceptances`, `GET /me/v1/terms`; `grant.requireTermsOfUse` của chính sách; kết quả what-if mới `termsRequired`; authorize chuyển người dùng tới `/terms` rồi quay lại cùng yêu cầu (`prompt=none` → `interaction_required`), làm mới thẻ khi chưa chấp nhận → `invalid_grant` như mọi điều kiện chưa đạt; mã lỗi `terms_name_invalid`, `terms_text_invalid` (400), `terms_not_found` (404), `terms_name_taken`, `terms_in_use`, `terms_changed` (409). Mức đồng ý (docs/13 dòng 11a, 11d, docs/00 D97): trường `userConsent` (`ALL` | `LOW_RISK_VERIFIED` | `NONE`) của `GET|PATCH /admin/v1/tenant`, thắng `usersMayConsent` khi gửi cả hai (`usersMayConsent` vẫn đọc/ghi như cũ: `NONE` ↔ false); `GET|PUT /admin/v1/consent/permission-classifications` `{ low: [scope…] }` trả `{ low, alwaysLow }`; mã lỗi `permission_unknown`, `user_consent_invalid` (400). Mức xác thực tuỳ chỉnh (docs/13 dòng 12n, docs/00 D98): `GET|POST /admin/v1/access/authentication-strengths`, `PUT|DELETE …/{id}` (`{ name, combinations }`, tổ hợp: `passkey`, `password+securityKey`, `password+otp`, `temporaryAccessPass`, `federatedMfa`; danh sách trả `{ strengths, combinations }`); `grant.requireAuthenticationStrength` của chính sách; kết quả what-if `authenticationStrengthRequired`; mã lỗi `strength_*` (bảng lỗi). Người dùng rủi ro (docs/13 dòng 14b, docs/00 D99): `GET /admin/v1/access/risky-users[?all=true]` (`userId`, `userPrincipalName`, `displayName`, `level` LOW|MEDIUM|HIGH, `state` AT_RISK|CONFIRMED_COMPROMISED|DISMISSED|REMEDIATED, `reason`, `detectedAt`, `changedAt`), `POST …/{userId}/confirm-compromised`, `POST …/{userId}/dismiss`; điều kiện `conditions.userRisk` (`none`, `low`, `medium`, `high`); mã lỗi `user_risk_not_found` (404). Không có sự kiện mới: xác nhận bị lộ kết thúc phiên như mọi đường khác (đăng xuất kênh sau, `sessions.revoked`). Vai trò tuỳ chỉnh (docs/13 dòng 18b, docs/00 D100): `GET /admin/v1/custom-admin-roles/permissions` (quyền được dùng), `POST /admin/v1/custom-admin-roles`, `PUT|DELETE …/{code}` (`{ name, description, permissions }`); mã `CUSTOM_<32 hex>`; gán qua `POST /admin/v1/admin-role-assignments` như vai trò dựng sẵn; `GET /admin/v1/admin-roles` có thêm trường `custom` (true cho các vai trò này, `source = blueid`). Vai trò tuỳ chỉnh **không** vào `bid_admin_roles` (mục 5.3): sản phẩm chỉ thấy vai trò dựng sẵn và vai trò quản trị sản phẩm; mã lỗi `admin_role_*` (bảng lỗi). Luồng nhật ký (docs/13 dòng 13g, docs/00 D101): `GET|POST /admin/v1/log-streams`, `PUT|DELETE …/{id}` (`{ name, targetUrl, format: JSON_LINES|SPLUNK_HEC, auditLogs, signInLogs, enabled, headerName, headerValue, clearHeader }`; trả `headerValueSet`, `lastSentAt`, `lastError`, `nextAttemptAt`, không bao giờ trả giá trị header). Mỗi dòng gửi đi là một đối tượng JSON có `category` (`AuditLogs`|`SignInLogs`), `time`, `tenantId`, `id` và các trường của nhật ký; Splunk HEC bọc trong `{ time, source: "blueid", sourcetype: "blueid:auditlogs|blueid:signinlogs", event }`. Định dạng này là hợp đồng với bộ thu của khách hàng: thêm trường là MINOR, đổi/bỏ là MAJOR. Vai trò đúng lúc (docs/13 dòng 18d, docs/00 D102): `GET|POST /admin/v1/admin-role-eligibilities` (`{ userId, role, scope, orgUnitId, expiresAt }`), `DELETE …/{id}`; `GET|PUT /admin/v1/role-activation-settings` (`{ maxHours 1–24, requireMfa, requireJustification }`); `GET /me/v1/roles` (`{ eligible[{ eligibilityId, role, scope, orgUnitId, eligibleUntil, activationId, activeUntil }], permanent[], settings }`), `POST /me/v1/roles/{eligibilityId}/activate` (`{ hours, justification }`), `POST /me/v1/roles/activations/{id}/deactivate`; `admin-role-assignments` thêm `expiresAt` (null = cố định). Vai trò đã kích hoạt có trong `bid_admin_roles` chỉ khi còn hiệu lực lúc cấp thẻ (thẻ không bị thu hồi khi hết giờ — sản phẩm cần quyết định nhạy cảm nên đọc lại thư mục). Rà soát quyền truy cập (docs/13 dòng 18e, docs/00 D103): `GET|POST /admin/v1/access-reviews` (`{ name, kind: GROUP_MEMBERS|ADMIN_ROLES, groupId, reviewers: OWNERS|MANAGERS|SELECTED|SELF, reviewerIds, defaultDecision: KEEP|REMOVE, durationDays 1–180 }`; trả `status` ACTIVE|COMPLETED|CANCELLED, `total`, `decided`, `denied`, `removed`), `GET …/{id}/items` (`outcome` KEPT|REMOVED|GONE|KEPT_LAST_ADMIN), `POST …/{id}/complete`, `POST …/{id}/cancel`; `GET /me/v1/access-reviews`, `POST /me/v1/access-reviews/items/{itemId}/decision` (`{ decision: APPROVE|DENY, justification }`). Gỡ do đợt rà soát đi qua đường ghi thường (sự kiện `group.member_removed`/vai trò, giấy phép) với tác nhân `system`. Gói truy cập (docs/13 dòng 18f, 3c, 3e, 10g, docs/00 D104): `GET|POST /admin/v1/access-packages` (`{ name, description, groupIds, appIds, requestable, requestorGroupIds, approvalRequired, approvers: MANAGER|SELECTED, approverIds, requireJustification, durationDays 1–365 }`, trả thêm `delivered`, `pending`), `PUT|DELETE …/{id}`, `GET|POST …/{id}/assignments` (`{ userId }`), `POST …/assignments/{assignmentId}/end`; `GET /me/v1/access-packages`, `POST /me/v1/access-packages/{id}/request` (`{ justification }`), `POST /me/v1/access-packages/assignments/{id}/end`, `GET /me/v1/access-package-approvals`, `POST /me/v1/access-package-approvals/{assignmentId}` (`{ approve, note }`). Trạng thái lần gán: PENDING, DELIVERED, DENIED, CANCELLED, EXPIRED, REMOVED. Sản phẩm thấy kết quả qua sự kiện thành viên nhóm/phân công ứng dụng như thường (giá trị `amr` mới: bên nhận **PHẢI** bỏ qua giá trị không biết như RFC 8176 đã dặn). Gói 1.40.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.64 | 2026-12-24 | Thêm (tự rà, BUG-160, BUG-161; docs/00 D142; mục 13.38): `GET /me/v1/export` có thêm giấy phép, yêu cầu, gói truy cập, vai trò, điều khoản đã đồng ý, ứng dụng sở hữu; đợt soát xét quyền chờ khi tổ chức bị tạm ngưng. Phép thử: `Contract164Tests`. Gói 1.64.0 (không đổi API) |
| 1.65 | 2026-12-24 | Thêm (tự rà, BUG-164; docs/00 D144; mục 13.39): `GET /admin/v1/platform/mail-health`. Phép thử: `Contract165Tests`. Gói 1.65.0 (không đổi API) |
| 1.66 | 2026-12-24 | Thêm (docs/13 dòng 7l; docs/00 D145; mục 13.40): thuộc tính mở rộng của tổ chức qua SCIM đi vào. Phép thử: `Phase10OrganisationTests`. Gói 1.66.0 (không đổi API) |
| 1.67 | 2026-12-24 | Thêm (docs/13 dòng 10e; docs/00 D146; mục 13.41): đẩy SCIM gửi thêm trường do quản trị viên chọn (`attributes`). Phép thử: `Phase11Tests`. Gói 1.67.0 (không đổi API) |
| 1.78 | 2026-12-25 | Thêm (tự rà, BUG-201; mục 13.51): `canLeave` ở `GET /me/v1/groups`; `joinable`, `requestable` bỏ nhóm đã ở trong qua nhóm khác. Gói 1.78.0 (không đổi API). Phép thử: `Contract178Tests` |
| 1.86 | 2026-12-27 | Thêm (yêu cầu B-57 của BlueAdmin; docs/00 D169; mục 5.3, 8.3, 8.7, 12, 13.59): nhóm giữ vai trò quản trị — `isAssignableToRole` ở Group và `POST groups`; `groupId` ở `POST admin-role-assignments`; `groupId`, `groupName` ở `GET admin-role-assignments` và `GET me/admin-access`; `assignableTo` của vai trò BlueID thêm `GROUP`; mã lỗi `group_role_assignable_invalid`, `group_not_role_assignable`, `group_role_members_only`, `role_from_group`. Nhóm đã có không giữ được vai trò. OpenAPI cập nhật. Phép thử: `Contract186Tests`. Gói 1.86.0 (không đổi API) |
| 1.87 | 2026-12-27 | Thêm (yêu cầu B-58 của BlueAdmin; docs/00 D170; mục 5.3, 7.2, 8.7, 12, 13.60): quan hệ đối tác — `/admin/v1/partners…`, `/admin/v1/customers…`, trang `/partner/{id}/start`; giá trị `partner` của `acct` và claim `bid_partner` (chỉ trong thẻ của BlueAdmin); lý do `partner_access_ended`; `partnershipId`, `partnerName` ở `admin-role-assignments`; `partnerHomeTenantId` ở `GET /me/v1`; mã lỗi mới. Phép thử: `Contract187Tests`. Gói 1.87.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.88 | 2026-12-27 | Thêm (yêu cầu của BlueAdmin; mục 8.7, 13.61): `GET /admin/v1/users/{id}/manager`, `GET /admin/v1/users/{id}/direct-reports` (quyền `directory.users.read`). OpenAPI cập nhật. Phép thử: `Contract188Tests`. Gói 1.88.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.89 | 2026-12-27 | Thêm (yêu cầu B-61 của BlueAdmin; docs/00 D171; mục 7.2, 8.3, 8.7, 13.62): `GET\|PUT /admin/v1/policies/collaboration-groups`, `guestAccess` ở Group, sự kiện `tenant.collaboration_groups_changed`. OpenAPI cập nhật. Phép thử: `Contract189Tests`. Gói 1.89.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.85 | 2026-12-27 | Thêm (yêu cầu B-56 của BlueAdmin; docs/00 D168; mục 7.2, 13.58): sự kiện `user.admin_roles_changed` với toàn bộ vai trò quản trị còn lại. Tài nguyên có `eventTypes` rỗng hoặc `user.*` nhận ngay; sản phẩm chưa biết loại này trả 2xx và bỏ qua (mục 7.3). Phép thử: `Contract185Tests`. Gói 1.85.0 (không đổi API) |
| 1.84 | 2026-12-27 | Thêm (yêu cầu B-59 của BlueAdmin; docs/00 D167; mục 7.2, 8.3, 8.7, 12, 13.57): loại nhóm `COLLABORATION`, `allowGuests` ở Group, `POST groups`, `PATCH groups/{id}`; `visibility`, `allowGuests` trong `group.created`; mã lỗi `group_guests_not_allowed`, `group_nesting_not_allowed`, `group_guest_setting_not_allowed`. Nhóm đã có không đổi. OpenAPI cập nhật. Phép thử: `Contract184Tests`. Gói 1.84.0 (không đổi API) |
| 1.83 | 2026-12-27 | Thêm (yêu cầu B-60 của BlueAdmin; docs/00 D166; mục 8.4, 8.7, 12, 13.56): `GET\|PUT /admin/v1/policies/release-track`, `GET /directory/v1/users/{id}/releaseTrack`; mã lỗi `release_track_*`. Mặc định như trước. OpenAPI cập nhật. Phép thử: `Contract183Tests`. Gói 1.83.0 (không đổi API) |
| 1.82 | 2026-12-26 | Thêm (BUG-214; docs/00 D165; mục 10, 12, 13.55): `POST /internal/v1/mail/returns`, phạm vi `internal.mail.returns`; `GET /admin/v1/users/{id}/mail-problems`; `returned` ở `GET /admin/v1/platform/mail-health`. Gói 1.82.0 (không đổi API). Phép thử: `Contract182Tests` |
| 1.81 | 2026-12-25 | Thêm (tự rà; docs/00 D163; mục 13.54): `offsiteState`, `lastOffsiteAt` ở `GET /admin/v1/platform/backup-health`. Gói 1.81.0 (không đổi API). Phép thử: `Contract181Tests` |
| 1.80 | 2026-12-25 | Thêm (chủ dự án: địa chỉ riêng của từng tổ chức cho BlueSite; docs/00 D161; mục 3.1, 7.2, 8.4, 10, 12, 13.53): đổi tên ngắn `PUT /admin/v1/platform/tenants/{id}/slug`, `formerSlugs`; `slug` ở `GET /directory/v1/tenant` và `GET /internal/v1/tenants`; sự kiện `tenant.slug_changed`; `launchTiles` và `kind = product` ở `GET /me/v1/launch`; mã lỗi `slug_not_an_address`. Gói 1.80.0: `BlueIdServedTenant.Slug`, `FormerSlugs`. Phép thử: `Contract180Tests` |
| 1.79 | 2026-12-25 | Thêm (tự rà, BUG-204, BUG-206; mục 13.52): giữ tài khoản khẩn cấp dùng được cuối cùng và người vận hành nền tảng cuối cùng (409, mã đã có); tài khoản khẩn cấp phải giữ vai trò toàn quyền lâu dài, nhận cả `PLATFORM_ADMIN`. Gói 1.79.0 (không đổi API). Phép thử: `Contract179Tests` |
| 1.77 | 2026-12-25 | Thêm (tự rà, BUG-196; docs/00 D159; mục 13.50): `GET /admin/v1/platform/audit-health`, `POST …/audit-health/acknowledge`, việc nền `AUDIT_CHAIN`. Gói 1.77.0 (không đổi API). Phép thử: `Contract177Tests` |
| 1.76 | 2026-12-25 | Thêm (tự rà, BUG-195; docs/00 D158; mục 13.49): `GET /admin/v1/platform/disk-health`. Gói 1.76.0 (không đổi API). Phép thử: `Contract176Tests` |
| 1.75 | 2026-12-25 | Thêm (tự rà, BUG-190; docs/00 D157; mục 13.48): loại `tls_certificate` trong `GET /admin/v1/reports/expiring-secrets` của tenant nền tảng. Gói 1.75.0 (không đổi API). Phép thử: `Contract175Tests` |
| 1.74 | 2026-12-25 | Thêm (tự rà, BUG-189; docs/00 D156; mục 13.47): `GET /admin/v1/platform/background-health`. Gói 1.74.0 (không đổi API). Phép thử: `Contract174Tests` |
| 1.73 | 2026-12-25 | Thêm (tự rà, BUG-187; docs/00 D155; mục 13.46): `GET /admin/v1/connection-health`, thư khi một kết nối hỏng, `intervalSeconds` trong báo cáo của tác tử. Gói 1.73.0 (không đổi API). Phép thử: `Contract173Tests` |
| 1.72 | 2026-12-25 | Thêm (tự rà, BUG-186; docs/00 D154; mục 13.45): `GET /admin/v1/reports/expiring-secrets` có loại `certificate_authority`; thư nhắc trước 30, 7, 1 ngày. Gói 1.72.0 (không đổi API). Phép thử: `Contract172Tests` |
| 1.71 | 2026-12-25 | Thêm (tự rà, BUG-185; docs/00 D153; mục 13.44): `GET /admin/v1/platform/backup-health`. Gói 1.71.0 (không đổi API). Phép thử: `Contract171Tests` |
| 1.70 | 2026-12-25 | Thêm (BlueDrive báo, BUG-182; docs/00 D151; mục 13.43): `GET /admin/v1/platform/event-health` có `state`, `lastDeliveredAt`; `GET /internal/v1/tenants` nhận `includeSuspended` (mục 3.4, 10). Gói 1.70.0: `IBlueIdTenants.ListAsync(cursor, includeSuspended, ct)`, `EventBearerToken` rỗng coi như không đặt. Phép thử: `Contract170Tests` |
| 1.69 | 2026-12-24 | Ghi rõ (docs/00 D148; mục 7.5): thu hồi phải kết thúc cả phiên trình duyệt riêng của sản phẩm, mục "đã thu hồi" giữ ít nhất bằng tuổi thọ cookie. Gói 1.69.0: `RevocationRetention` mặc định 31 ngày (trước 75 phút, BUG-177), sửa kéo sự kiện (BUG-174), `@blueid/client` 1.69.0 sửa BUG-176. Mục 8.5: `delta_token_expired` cũng trả sau khi BlueID được phục hồi từ bản sao lưu (docs/00 D150, BUG-181). Không đổi claim, sự kiện hay API |
| 1.68 | 2026-12-24 | Thêm (docs/13 dòng 10e; docs/00 D147; mục 13.42): đẩy SCIM gửi cả nhóm được gán (`pushGroups`). Phép thử: `Phase11GroupPushTests`. Gói 1.68.0 (không đổi API) |
| 1.63 | 2026-12-24 | Thêm (docs/13 dòng 18d; docs/00 D141; mục 13.37): duyệt trước khi kích hoạt vai trò quản trị — `approvalRequired`, `PUT /admin/v1/admin-role-eligibilities/{id}/approval`, `/admin/v1/role-activation-requests` + `approve\|deny`, `requestId`, `requestedAt` ở `/me/v1/roles`, `POST /me/v1/roles/activation-requests/{id}/withdraw`; mã lỗi `role_activation_already_requested`, `role_activation_request_not_found`, `role_activation_own_request`, `role_activation_no_approver`. OpenAPI cập nhật. Phép thử: `Contract163Tests`. Gói 1.63.0 (không đổi API) |
| 1.62 | 2026-12-24 | Thêm (docs/13 dòng 18f; docs/00 D140; mục 13.36): gói truy cập duyệt hai bước — `secondApproverIds`, `secondApprovalRequired`, `firstDecided*` ở `/admin/v1/access-packages`; `approvalSteps`, `waitingStep`, `step`, `firstApprovedBy`, `firstNote` ở `/me/v1`; mã lỗi `access_package_second_approver_missing`. OpenAPI cập nhật. Phép thử: `Contract162Tests`. Gói 1.62.0 (không đổi API) |
| 1.61 | 2026-12-24 | Thêm (docs/13 dòng 3d; docs/00 D139; mục 13.35): xin vào nhóm riêng tư — `GET /me/v1/groups/requestable`, `GET\|POST\|PUT /me/v1/groups/{id}/join-requests`, `POST …/{requestId}/approve\|deny`, `acceptsJoinRequests`, `waitingJoinRequests` ở `GET /me/v1/groups/owned`; mã lỗi `group_join_*`. OpenAPI cập nhật. Phép thử: `Contract161Tests`. Gói 1.61.0 (không đổi API) |
| 1.60 | 2026-12-24 | Thêm (docs/13 dòng 18e; docs/00 D138; mục 13.34): `repeatMonths` khi tạo đợt rà soát quyền truy cập, `nextStartAt`, `previousReviewId`, `repeatProblem` trong câu trả lời, `POST /admin/v1/access-reviews/{id}/stop-repeating`; mã lỗi `access_review_repeat_invalid`, `access_review_not_repeating`. OpenAPI cập nhật. Phép thử: `Contract160Tests`. Gói 1.60.0 (không đổi API) |
| 1.59 | 2026-12-24 | Thêm (docs/13 dòng 7l; docs/00 D137; mục 8.2, 13.33): `extensions.<tên>` trong `filter` của người dùng và luật nhóm động; mã lỗi 409 `extension_in_use` khi xoá thuộc tính đang có trong luật. Phép thử: `Contract159Tests`. Gói 1.59.0 (không đổi API) |
| 1.58 | 2026-12-24 | Thêm (docs/13 dòng 13h; docs/00 D136; mục 8.7, 13.32): `GET /admin/v1/reports/application-usage`, `GET /admin/v1/reports/authentication-methods`; nhật ký `NON_INTERACTIVE` có thêm lần mở ứng dụng bằng phiên đang có. OpenAPI cập nhật. Phép thử: `Contract158Tests`. Gói 1.58.0 (không đổi API) |
| 1.57 | 2026-12-23 | Thêm (yêu cầu B-49 của BlueAdmin; docs/00 D135; mục 8.7, 12, 13.31): `GET\|PUT /admin/v1/policies/license-requests`, `ownProcess` ở `GET /me/v1/license-requests`; mã lỗi `license_requests_own_process`, `license_request_policy_*`. Mặc định tắt. OpenAPI cập nhật. Phép thử: `Contract157Tests`. Gói 1.57.0 (không đổi API) |
| 1.56 | 2026-12-23 | Thêm (yêu cầu R16 của BlueDrive; docs/00 D134; mục 5.3, 8.7, 13.30): claim `managed_device` (vắng = không biết), `forDevices` ở `certificate-authorities`, `checkDevices` ở `policies/certificate-auth`; mã lỗi `certificate_devices_no_root`. Mặc định tắt. OpenAPI cập nhật. Phép thử: `Contract156Tests`. Gói 1.56.0 (không đổi API) |
| 1.55 | 2026-12-23 | Thêm (yêu cầu B-48 của BlueAdmin; docs/00 D133; mục 8.4, 8.7, 12, 13.29): `GET\|POST /admin/v1/domains/platform`, `POST …/domains/{id}/fallback`, `DELETE …/domains/{id}?useFallback=true`, `isPlatform`/`isFallback` ở tên miền; mã lỗi `domain_is_fallback`, `domain_not_platform`, `platform_domain_limit`, `platform_domain_unavailable`. Tên miền `{slug}` cấp sẵn thành dự phòng và không bỏ được nữa. OpenAPI cập nhật. Phép thử: `Contract155Tests`. Gói 1.55.0 (không đổi API) |
| 1.54 | 2026-12-23 | Thêm (yêu cầu B-46 của BlueAdmin; docs/00 D132; mục 3.1, 5.3, 7.2, 8.3, 8.4, 8.7, 12, 13.28): ứng dụng con của SKU `servicePlans`, claim `plans`, `plans` ở `user.license_changed`, `disabledPlans` khi gán giấy phép, `PUT …/licenses/{sku}`, `GET groups/{id}/license-plans`, `plans`/`disabledPlans` ở License, `servicePlans` ở `GET subscriptions`; mã lỗi `service_plan_unknown`. Sản phẩm không khai thì không có gì đổi. OpenAPI cập nhật. Phép thử: `Contract154Tests`. Gói .NET 1.54.0 thêm `RequireServicePlan`. Không bỏ, không đổi nghĩa gì sẵn có |
| 1.53 | 2026-12-23 | Thêm (yêu cầu B-45 của BlueAdmin; docs/00 D131; mục 3.3, 3.5, 8.4, 8.7, 12, 13.27): `POST /admin/v1/groups/{id}/owner-claims`, `POST /directory/v1/groups/{id}/ownerClaims`, phạm vi ứng dụng `directory.groups.owner_claims` (chỉ BlueAdmin), `/me/v1/owner-claims/view\|accept\|decline`; mã lỗi `owner_claim_*`, `group_has_owner`. Ghi rõ (mục 9): `url` của phiên hỗ trợ là đường dẫn tương đối. OpenAPI cập nhật. Phép thử: `Contract153Tests`. Gói 1.53.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.52 | 2026-12-23 | Thêm (yêu cầu B-44 của BlueAdmin; docs/00 D130; mục 8.4, 8.7, 12, 13.26): `GET\|PUT /admin/v1/policies/profile-card`, `GET /directory/v1/users/{id}/card`; mã lỗi `profile_card_field_invalid`. OpenAPI cập nhật. Phép thử: `Contract152Tests`. Gói 1.52.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.51 | 2026-12-23 | Thêm (yêu cầu B-43 của BlueAdmin; docs/00 D129; mục 8.4, 8.7, 12, 13.25): `PUT/DELETE /admin/v1/branding/logo-dark`, `/admin/v1/branding/themes` (tối đa năm chủ đề theo nhóm), `GET /directory/v1/users/{id}/theme`, `GET /me/v1/theme`; `hasDarkLogo`, `darkLogoVersion` trong thương hiệu; mã lỗi `theme_*`. OpenAPI cập nhật. Phép thử: `Contract151Tests`. Gói 1.51.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.50 | 2026-12-23 | Thêm (yêu cầu B-41 của BlueAdmin; docs/00 D128; mục 8.7, 12, 13.24): `scheduledChanges` ở `GET /admin/v1/subscriptions`; người điều hành hẹn đổi số ghế hoặc SKU (`POST /admin/v1/platform/tenants/{id}/subscriptions/{sku}/changes`, `DELETE …/subscription-changes/{changeId}`); mã lỗi `subscription_*`. OpenAPI cập nhật. Phép thử: `Contract150Tests`. Gói 1.50.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.49 | 2026-12-23 | Thêm (yêu cầu B-42 của BlueAdmin; docs/00 D127; mục 4.1, 13.23): chủ nhóm mời khách vào nhóm của mình — `ownersMayInvite` ở `GET\|PUT /admin/v1/policies/guest-invitations` (mặc định tắt, không gửi = giữ nguyên), `groupId` ở `POST /directory/v1/guests/invitations`, `POST /me/v1/groups/{id}/guests`, `mayInviteGuests` ở `GET /me/v1/groups/owned`. OpenAPI cập nhật. Phép thử: `Contract149Tests`. Gói 1.49.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.48 | 2026-12-23 | Thêm (yêu cầu B-40 của BlueAdmin; docs/00 D126; mục 8.7, 12, 13.22): nhóm trong đơn vị tổ chức — `PUT /admin/v1/groups/{id}/org-unit`, `orgUnitId` ở Group, `POST groups` và bộ lọc; vai trò theo đơn vị có quyền nhóm quản lý nhóm của đơn vị (trước đây `groups…` trả 403 cho họ; nay chỉ thấy nhóm được đặt vào đơn vị, mặc định chưa có nhóm nào); `orgUnitPermissions` có thêm `directory.groups.read\|write`; mã lỗi `group_rule_tenant_wide`. OpenAPI cập nhật. Phép thử: `Contract148Tests`. Gói 1.48.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.47 | 2026-12-23 | Thêm (yêu cầu B-39 của BlueAdmin; docs/00 D125; mục 8.7, 9, 12, 13.21): tổ chức duyệt phiên hỗ trợ — `GET\|PUT /admin/v1/policies/support-access`, `GET …/requests`, `POST …/requests/{id}/approve\|deny`; người điều hành `GET /admin/v1/platform/tenants/{id}/support-requests`, `POST …/{requestId}/start`; `support-sessions` trả 202 kèm `request` khi tổ chức bật duyệt (mặc định tắt: như cũ); mã lỗi `support_request_*`, `support_approval_required`. OpenAPI cập nhật. Phép thử: `Contract147Tests`. Gói 1.47.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.46 | 2026-12-23 | Thêm (yêu cầu B-38 của BlueAdmin; docs/00 D124; mục 8.7, 12, 13.20): người dùng xin giấy phép — `GET\|POST /me/v1/license-requests`, `GET /admin/v1/license-requests`, `POST …/{id}/approve\|deny`; mã lỗi `license_not_requestable`, `license_request_*`. OpenAPI cập nhật. Phép thử: `Contract146Tests`. Gói 1.46.0 (không đổi API). Sửa văn bản mục 8.7: ví dụ `me/admin-access` ghi thừa `directory.users.security` cho `USER_ADMIN` (BUG-155); ghi rõ trường bắt buộc của `POST users`. Không bỏ, không đổi nghĩa gì sẵn có |
| 1.45 | 2026-12-23 | Thêm (yêu cầu B-37 của BlueAdmin; docs/00 D123; mục 8.7, 13.19): `GET /admin/v1/license-errors` — người được gán giấy phép mà không có, kèm lý do. Sửa văn bản mục 8.4: hết ghế khi gán giấy phép là `license_seats_exhausted` như mã vẫn trả (BUG-154), không phải `license_seats_in_use`. OpenAPI cập nhật. Phép thử: `Contract145Tests`. Gói 1.45.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.44 | 2026-12-23 | Thêm (yêu cầu B-36 của BlueAdmin; docs/00 D122; mục 8.3, 8.7, 10, 13.18): địa chỉ phụ của nhóm — `POST /admin/v1/groups/{id}/aliases`, `DELETE …/aliases/{address}`; Group thêm `addresses`; `group.updated` có `changed` chứa `addresses`; `by-address` trả `isAlias = true` với địa chỉ phụ của nhóm. OpenAPI cập nhật. Phép thử: `Contract144Tests`. Gói 1.44.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.43 | 2026-12-23 | Ghi rõ (yêu cầu B-34 của BlueAdmin; docs/00 D120; mục 8.7 "Ảnh của người dùng", 13.17): thân của `PUT /admin/v1/users/{id}/photo` và `PUT /me/v1/photo` (ba cỡ 48/96/240, base64, PNG/JPEG vuông, ≤ 256 KB mỗi ảnh), mã lỗi `photo_sizes_required`, `photo_invalid` (mục 12). (B-33, B-35, B-47; docs/00 D121; mục 8.7) Khôi phục người đã xoá: tên và địa chỉ giữ chỗ tới khi xoá hẳn; `""` xoá trường, `null` giữ nguyên; quản trị viên theo đơn vị tạo được người trong đơn vị. Tạo người với `orgUnitId` không có nay không tạo ai (BUG-152). Khoá cỡ lạ nay luôn là 400 `photo_sizes_required` (trước đây số quá lớn → 500, BUG-151; chữ → `photo_invalid`). Phép thử: `Contract143Tests`. Gói 1.43.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.42 | 2026-12-21 | Thêm (so sánh Entra ID docs/13 dòng 9f; docs/00 D112; mục 9.1 tab API): vai trò của API do tổ chức định nghĩa — `PUT /admin/v1/applications/{id}/api/roles`, `GET|POST …/api/role-assignments`, `DELETE …/api/role-assignments/{assignmentId}`; `GET …/api` thêm `roles`; manifest thêm `api.appRoles`; thẻ đổi cho `api://{clientId}` thêm `roles`. Mã lỗi `api_role_*`. (docs/13 dòng 15f; docs/00 D113; mục 8.7) Tự đăng ký: `GET|PUT /admin/v1/policies/self-service-signup`, trang `/signup`; mã lỗi `signup_*`. (B-32 của BlueAdmin; docs/00 D114; mục 8.7, 13.16) `GET /admin/v1/me/admin-access`: vai trò của chính người gọi kèm phạm vi, đơn vị (cả cây con) và quyền. (docs/13 dòng 18j; docs/00 D116; mục 4.4) SCIM: `POST /scim/v2/{tenantId}/Bulk` (`ServiceProviderConfig.bulk.supported = true`, tối đa 100 thao tác), mở rộng `urn:blueid:params:scim:schemas:extension:hr:1.0:User` (`hireDate`, `leaveDate`, `managerEmployeeNumber`), POST người trong Bulk khớp theo `externalId`; `Schemas` có thêm một lược đồ. (docs/13 dòng 18g; docs/00 D115; mục 8.3, 8.7) Quy trình vòng đời: trường User `employeeHireDate`, `employeeLeaveDate`; `/admin/v1/lifecycle-workflows` (CRUD, `runs`, `run`), quyền `lifecycle.read|write`, vai trò `LIFECYCLE_WORKFLOWS_ADMIN`; mã lỗi `employee_date_invalid`, `lifecycle_*`. Phép thử: `Contract126Tests`, `Phase10Tests.An_HR_source_sends_worker_records_in_bulk_and_BlueID_matches_them_by_external_id`, `Contract123Tests.An_administrator_of_some_units_learns_their_reach_and_manages_only_those_people_through_the_admin_center`, `AdminOpenApiTests`. (docs/13 dòng 5i; docs/00 D117; mục 5.3.1, 8.7) Đăng nhập bằng chứng chỉ người dùng: `GET|PUT /admin/v1/policies/certificate-auth`, `GET|POST /admin/v1/certificate-authorities`, `PUT|DELETE …/{id}`, trang `/login/certificate` (host `BID_CERTAUTH_HOST`) và `/login/certificate/complete`; `amr` `swk` (+ `mfa` theo chính sách); mã lỗi `certificate_*`, `certificate_auth_no_root`. Phép thử: `CertificateSignInTests`. (docs/13 dòng 14e; docs/00 D119; mục 4.2) Chính sách truy cập: `grant.requirePasswordChange` (cần `conditions.userRisk` không gồm `none` và MFA), what-if thêm kết quả `passwordChangeRequired` và trường `passwordChangeRequired`; mã lỗi `policy_password_change_invalid`. Phép thử: `PasswordChangeGrantTests`. Không đổi gì sẵn có. |
| 1.41 | 2026-12-20 | Thêm (so sánh Entra ID docs/13 dòng 9h; docs/00 D105; mục 8.7 "Chủ ứng dụng"): chủ ứng dụng — `GET|POST /admin/v1/applications/{id}/owners`, `DELETE …/owners/{userId}`; `GET /me/v1/owned-applications` và các việc của chủ (`…/{id}/secret`, `…/secret/previous`, `…/home-page`, `…/redirect-uris`, `…/certificates`, `…/certificates/{certificateId}`) cùng thân, câu trả lời, mã lỗi với đường quản trị; mã lỗi `app_owner_*` (mục 12). Rà soát tài khoản khách (docs/13 dòng 15e, docs/00 D106): `kind` mới `GUESTS` của `POST /admin/v1/access-reviews` (mọi khách đang bật; người rà soát `MANAGERS`, `SELECTED`, `SELF`; cần thêm quyền `directory.users.write`), từ chối → tài khoản khách bị tắt, kết quả mục `DISABLED` (sự kiện `user.disabled` lý do `policy` như thường). Thuộc tính mở rộng (docs/13 dòng 7l, docs/00 D107): `GET|POST /admin/v1/extension-attributes`, `PUT|DELETE …/{name}`; trường `extensions` của User (`/admin/v1`, `/directory/v1`, ghi bằng `PATCH users/{id}`), `changed` của `user.updated` có thể chứa `extensions`; mã lỗi `extension_*`. Sản phẩm không phải đổi gì (bỏ qua trường mới). Claim tuỳ chọn trong ID token của ứng dụng của tổ chức (docs/13 dòng 9i, D108): `department`, `job_title`, `employee_id`, `office_location`, `bid_ext` (mục 5.3), `PUT /admin/v1/applications/{id}/optional-claims`, trường `optionalClaims`. Bộ sưu tập ứng dụng (docs/13 dòng 3b, D109): `GET|POST /admin/v1/app-collections`, `PUT|DELETE …/{id}`, `GET /me/v1/launch/collections`; mã lỗi `app_collection_*`. Thuộc tính bảo mật tuỳ chỉnh (docs/13 dòng 7k, D110): `/admin/v1/security-attributes`, `/admin/v1/users/{id}/security-attributes`, quyền `directory.security_attributes.read|write`, vai trò `ATTRIBUTE_ASSIGNMENT_ADMIN`, `ATTRIBUTE_ASSIGNMENT_READER` (có thể xuất hiện trong `bid_admin_roles`). Manifest ứng dụng (docs/13 dòng 9g, D111): `GET|PUT /admin/v1/applications/{id}/manifest`, mã lỗi `manifest_*`. Phép thử: `EntraParityTests.The_manifest_shows_the_whole_registration_and_changes_it_all_or_nothing`, `EntraParityTests.Custom_security_attributes_are_for_the_attribute_roles_only_not_even_the_global_administrator`, `EntraParityTests.App_collections_group_the_launcher_and_show_people_only_what_they_can_open`, `EntraParityTests.Optional_claims_put_chosen_profile_fields_in_the_id_token_of_the_organisations_own_app_only`, `EntraParityTests.Extension_attributes_are_typed_values_on_people_that_go_away_with_their_definition`, `EntraParityTests.Application_owners_keep_their_app_running_without_an_admin_role_and_nothing_more`, `EntraParityTests.Guest_reviews_turn_off_the_guests_nobody_keeps_and_leave_members_alone`, `AdminOpenApiTests`. Gói 1.41.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.26 | 2026-12-07 | Thêm (yêu cầu R1, R2, R4, R6 của BlueChat, R-OFFICE-01 của BlueOffice; docs/00 D61–D65; mục 13.2): phạm vi và vai trò ứng dụng của BlueChat cho Bot API và API công khai (mục 3.1); mời khách từ sản phẩm — phạm vi `directory.guests.invite`, `POST /directory/v1/guests/invitations`, chính sách `GET|PUT /admin/v1/policies/guest-invitations` (mục 3.3, 4.1); API của ứng dụng tab `api://{clientId}` và sản phẩm được uỷ quyền trước, `GET|PUT /admin/v1/applications/{id}/api`, Token Exchange tới nó (mục 9.1); truy cập bên ngoài và kết nối trực tiếp trong cài đặt liên tenant, `GET /directory/v1/crossTenantAccess/{đối tác}`, `GET /directory/v1/external/users/by-address` (mục 4.6); sự kiện `tenant.cross_tenant_changed`, `app.preauthorization_changed` (mục 7.2); tài nguyên BlueOffice `BID_RESOURCE_OFFICE` (mục 3.1); mã lỗi mới (mục 12); OpenAPI cập nhật. Mặc định giữ nguyên hành vi cũ (chính sách mời khách chưa đặt = chỉ người có quyền mời khách; truy cập bên ngoài chưa đặt = tắt). Phép thử: `Contract126Tests`, `AdminOpenApiTests`. Gói 1.26.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.25 | 2026-12-07 | Thêm (yêu cầu B-19, B-20 của BlueAdmin, docs/00 D59, D60): nhóm đã xoá giữ 30 ngày — `GET /admin/v1/groups/deleted`, `POST …/groups/{id}/restore`, `DELETE …/groups/{id}/permanent`; `group.deleted` thêm `restoreUntil`, `permanent` (gửi lại với `permanent = true` khi xoá hẳn), sự kiện mới `group.restored` (mục 7.2, 8.7); chính sách tự đặt lại mật khẩu `GET|PUT /admin/v1/policies/self-service-reset` (mục 8.7) — mặc định giữ nguyên hành vi cũ; mã lỗi mới (mục 12); OpenAPI cập nhật. Phép thử: `Contract125Tests`, `AdminOpenApiTests`. Gói 1.25.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.24 | 2026-12-07 | Thêm (yêu cầu R10 của BlueMail, docs/00 D57): `POST /admin/v1/users/{id}/convert-to-shared-mailbox` — người thành hộp thư dùng chung, giữ `sub` và địa chỉ, mất mọi cách đăng nhập, vai trò và giấy phép (mục 8.6); sự kiện `user.converted` và lý do `user_converted` của `user.sessions_revoked` (mục 7.2); mã lỗi mới (mục 12); OpenAPI `docs/openapi/admin-v1.json` cập nhật. Phép thử: `Contract124Tests`, `AdminOpenApiTests`. Gói 1.24.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.23 | 2026-12-06 | Thêm (yêu cầu B-02…B-16 của BlueAdmin, docs/00 D56): `/admin/v1` nhận thẻ uỷ quyền `admin.read`/`admin.readwrite` của ứng dụng BlueAdmin, quyền vẫn theo vai trò của người (mục 8.7, B-02, B-07); **`/admin/v1` vào hợp đồng** bằng OpenAPI `/admin/v1/openapi.json` = `docs/openapi/admin-v1.json` (B-03); phạm vi `mail.admin`, `chat.admin`, `drive.admin` và vai trò ứng dụng `AdminCenter.Read` trên tài nguyên sản phẩm, chỉ cho BlueAdmin (mục 3.1, 3.5, B-04); thẻ ứng dụng của BlueAdmin cho danh bạ và tài nguyên sản phẩm của mọi tenant đang hoạt động, `/internal/v1/tenants` trả mọi tenant (mục 3.5, 10, B-06); `GET {issuer}/health/status` (mục 2, B-09); `GET /admin/v1/admin-roles` (B-10); `validFrom` ở `GET /admin/v1/subscriptions` (B-11); `GET /admin/v1/users?isAdmin=&licensed=`, `POST …/reset-password` không kèm mật khẩu → BlueID sinh, `GET /admin/v1/domains/{id}/usage`, `profile` ở `/admin/v1/tenant` (B-03); mã lỗi `app_role_reserved`, `profile_field_too_long`, `country_invalid`, `phone_invalid` (mục 12). Ghi rõ: `prompt=login`/`max_age` và `auth_time` (mục 4, B-08); thân `POST`/`PATCH /directory/v1/users` (mục 8.4, B-15); `bid_admin_roles` có cả khi không xin `resource`, `PLATFORM_ADMIN` cho người điều hành, vai trò quản trị chỉ gán cho người (mục 5.3). Không làm (D56): gán vai trò quản trị BlueID cho nhóm (B-10 — vai trò sản phẩm thì gán được cho nhóm), gửi mật khẩu qua thư (B-15); B-16: khởi tạo ở sản phẩm là việc của sản phẩm, BlueAdmin hỏi sản phẩm. Phép thử: `Contract123Tests`, `AdminOpenApiTests`. Gói 1.23.0 (không đổi API). Sửa cùng ngày (BUG-126, B-18 của BlueAdmin): refresh với `resource` khác không còn trả thẻ của tài nguyên cũ (`invalid_target`); BlueAdmin refresh được sang `<sp>.admin` (mục 3.2, 3.5). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.22 | 2026-12-06 | Thêm (yêu cầu B-01, B-05 của BlueAdmin): tài nguyên `BID_RESOURCE_ADMIN` (BlueAdmin, phạm vi `admin.center`, không SKU) để đăng ký ứng dụng `blueadmin` qua `BID_PRODUCT_CLIENTS_FILE`; claim `bid_admin_roles` (mục 5.3) — vai trò quản trị BlueID toàn tenant trong ID token và access token của mọi tài nguyên. Phép thử: `Contract122AdminRolesTests`, `Phase2Tests` (danh sách claim). Gói 1.22.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.21 | 2026-12-06 | Thêm (các mục để ngỏ của Phase 9/11, D51): SAML đăng xuất một lần cả hai chiều — `/saml/{tenantId}/slo` (BlueID là IdP) và `/federation/saml/slo` (BlueID là SP), trong metadata; `/logout` và `/connect/logout` đi qua các bên SAML trước khi về trang đích. Ứng dụng SAML có chứng chỉ ký phải ký AuthnRequest/LogoutRequest (`saml_request_unsigned`); BlueID ký AuthnRequest gửi IdP muốn thế. Assertion mã hoá: gửi tới ứng dụng có chứng chỉ mã hoá (AES-256-GCM/CBC, RSA-OAEP), đọc từ IdP (chỉ sau chữ ký Response). API quản trị: trường mới ở `/admin/v1/enterprise-apps` (`metadataXml`, `sloUrl`, `signingCertificate`, `encryptionCertificate`, `encryptionMethod`, `idp.sloUrl`) và `/admin/v1/federation` (`sloUrl`, `signAuthnRequests`, `serviceProvider.samlSloUrl`, `samlCertificates`) (mục 4.3, 4.5). SCIM (D52, mục 4.4): `meta.version`/`ETag`, `If-None-Match` → 304, `If-Match` → 412 (không bắt buộc), `sortBy`/`sortOrder`; `ServiceProviderConfig` báo `etag`, `sort` = có. Tên miền (R9 của BlueMail, D53): `supportedServices` ở `GET /directory/v1/domains`, `tenant.domain_verified`, sự kiện mới `tenant.domain_updated`; `POST /admin/v1/domains` nhận `supportedServices`, mới `PATCH /admin/v1/domains/{id}`. Phép thử: `Contract121DomainTests`, `Contract121Tests`, `SamlLogoutAndEncryptionTests`, `Phase10Tests` (phiên bản, sắp xếp). Gói 1.21.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có. Ghi rõ (R14 của BlueDrive): mục 1 quy tắc 4 — mã là chuỗi mờ (hiện UUID chữ thường), so nguyên chuỗi, không suy ra gì từ định dạng, cùng đối tượng cùng chuỗi ở mọi nơi; phép thử `Contract121IdentifierTests` |
| 1.20 | 2026-11-30 | Thêm gói (`BlueID.AspNetCore`, R10–R13 của BlueDrive): chú thích XML cho mọi kiểu/thành viên công khai trong gói NuGet; `docs/11` mục 7 "Tham chiếu gói" (đảm bảo, điều không được dựa vào, nhiều máy chủ, mẫu bộ lưu PostgreSQL/Valkey có phép thử); `IBlueIdTenants` (R5 qua gói), `BlueIdTokenClient.GetAsync(…, tenant, …)`, `DeltaRound.IsFullSync`, delta `orgUnits` trong `IBlueIdDirectoryClient`; bộ nhận đẩy trả 500 khi handler lỗi bất kể middleware của sản phẩm. Phép thử: `PackageGuaranteeTests`, `SharedStoreTests`, `PackageDocsTests`. Thêm (R4, R7 của BlueDrive, trước khi có sản phẩm nào phát hành bản dùng 1.19): `GET /directory/v1/orgUnits/delta` (mục 8.4, 8.5); hạn mức theo SKU — `skuLimits` khai với ứng dụng bí mật của sản phẩm, `limits` ghi đè ở gói của tenant (API gói của nền tảng), hạn mức hiệu lực trong `GET /internal/v1/tenants` và `tenant.subscription_changed` (mục 3.1); mã lỗi `subscription_limits_invalid`. Phép thử: `Contract120Tests`, `ProductClientsTests`. Gói 1.20.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.19 | 2026-11-30 | Thêm: máy khách công khai của sản phẩm (`"type": "public"` trong `BID_PRODUCT_CLIENTS_FILE`, mục 3.1, 4): ứng dụng desktop (loopback cổng tuỳ ý) và di động (scheme riêng, https), PKCE S256 bắt buộc, chỉ mã + refresh xoay vòng, chỉ tài nguyên của sản phẩm, không client credentials / Token Exchange / `/internal/v1` / `/events/v1/poll`; thời hạn refresh `publicClientRefreshTokenDays` theo tài nguyên (mục 5.4); mỗi sản phẩm một ứng dụng bí mật, nhiều máy khách công khai. Tài khoản tài nguyên (mục 8.6): `accountType` thêm giá trị `RESOURCE`, trường `resource { kind, capacity, location }` ở User, thuộc tính lọc `resourceKind`, `user.created` mang `accountType = "resource"` và `resourceKind`, `by-address` thêm `accountType` và `resource`, `POST /admin/v1/resource-accounts`, `POST /directory/v1/users` nhận `accountType`/`resource`, `PATCH` người dùng nhận `capacity`/`location`; không đăng nhập, không giấy phép, chủ sở hữu = `managerId`; mã lỗi mới (mục 12); cách chuyển hộp thư dùng chung và phòng của BlueMail (mục 13); ứng dụng bí mật của sản phẩm có thêm phạm vi uỷ quyền `directory.readwrite` (ghi theo vai trò quản trị của chính người dùng, mục 3.3) để sản phẩm tự chạy được bước chuyển đó. Yêu cầu của BlueDrive và BlueMail (mục 13.1): **BlueDrive và BlueSite thành một tài nguyên** — `BID_RESOURCE_DRIVE` mang phạm vi, giấy phép, vai trò của cả hai, `BID_RESOURCE_SITE` bỏ; **cách chuyển**: bỏ `BID_RESOURCE_SITE` (hoặc để nguyên giá trị cũ) và khởi động lại — tài nguyên BlueSite cũ (theo giá trị đó hoặc theo tên) được gộp vào BlueDrive trong một giao dịch: chủ của phạm vi `site.*`, gán vai trò ứng dụng, giữ pháp lý (ngày muộn hơn thắng), mật khẩu ứng dụng, luật đổi thẻ, ứng dụng gắn tài nguyên chuyển sang BlueDrive, dòng cũ bị xoá mềm; thẻ `aud = api.site…` đang lưu hành hết hạn theo thời hạn thường (chưa sản phẩm nào phát hành dùng `api.site`); mục `BID_PRODUCT_CLIENTS_FILE` trỏ `api.site…` phải đổi sang identifier BlueDrive (không thì không khởi động, có thông báo). Thêm: client credentials `tenant=<tid>` cho sản phẩm của nền tảng (mục 3.4), `GET /internal/v1/tenants` và phạm vi `internal.tenants.read`, `tenantStatusBaseUrl` (7.7), vai trò `Site.Read.All`/`Site.ReadWrite.All`/`Lists.ReadWrite.All`, `GET /directory/v1/orgUnits`, sự kiện `org_unit.*` và `tenant.subscription_changed`, `POST|DELETE /directory/v1/users/{id}/licenses`. Ứng dụng của sản phẩm Blue ký thẻ bằng ES256 khi tệp không khai thuật toán (mục 5.1; sản phẩm đã phải nhận ES256 từ 1.5). Phép thử: `Contract119Tests`, `ProductClientsTests`. Gói `BlueID.AspNetCore` và `@blueid/client` 1.19.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
| 1.17 | 2026-11-29 | Thêm (Phase 12): `GET|PUT /admin/v1/policies/tokens` và thời hạn theo tài nguyên (mục 5.4, đã hứa từ 1.0 nhưng chưa làm — BUG-050). Sửa cho đúng hợp đồng: phản hồi 429 `rate_limited` có `Retry-After` (BUG-048); thẻ của tenant đang tạm ngừng gọi `/directory/v1` nhận 403 `tenant_suspended` thay vì 401 (BUG-049). Phép thử: `Phase12ProductsTests.Token_lifetimes_…`, `RateLimitResponseTests`, `Phase12TenantSuspendTests`. Cũng theo soát hợp đồng ↔ mã: `user.disabled` từ nguồn cấp phát (SCIM, tác tử) mang `reason = sync` như đã ghi (trước đó phát `provisioning`, BUG-051); `count` vắng mặt khi không có `count=true` (trước đó `null`); `/events/v1/poll` chỉ nhận ứng dụng first-party như mục 7.4. Ghi rõ (đúng như đang chạy): lý do phiên khách ở `user.sessions_revoked`, chữ thường trong payload `user.created`, các mã không thử lại khi đẩy SET/đăng xuất kênh sau, đích của `given_name`/`family_name`/`ver`/`acct`, mã lỗi còn thiếu ở mục 12. Không đổi gì sẵn có |
| 1.16 | 2026-11-29 | Thêm (Phase 12): tài nguyên BlueDrive (`drive.read`, `drive.write`, giấy phép `drive.standard`, vai trò `Drive.Admin`) và BlueSite (`site.read`, `site.write`, `site.manage`, `site.standard`, `Site.Admin`) đăng ký sẵn như BlueMail/BlueChat; bảng tài nguyên đăng ký sẵn ở mục 3.1; ứng dụng first-party của sản phẩm khai qua `BID_PRODUCT_CLIENTS_FILE` (D36). Ghi rõ mục 7.1: nghĩa của mẫu `eventTypes` (`user.*`), đã có trong ví dụ từ 1.0 nhưng chưa được làm (BUG-046); bỏ điều kiện "tenant đã bật dịch vụ" chưa từng tồn tại — sản phẩm nền tảng nhận sự kiện của mọi tenant như đặc tả (BUG-047). Phép thử: `Phase12ProductsTests`. Không đổi gì sẵn có |
| 1.15 | 2026-11-29 | Thêm (Phase 12): `prompt=select_account` (OIDC Core 3.1.2.1) mở trang chọn tài khoản của BlueID; đăng xuất (RP-Initiated Logout) kết thúc mọi tài khoản đang đăng nhập trên trình duyệt đó. Không đổi gì sẵn có |
| 1.14 | 2026-11-29 | Thêm (Phase 12): `PUT /admin/v1/policies/cross-tenant` nhận `partnerDomain` (một tên miền đã xác minh của đối tác) thay cho `partnerTenantId`; mã lỗi `partner_not_found` (404), `partner_is_self`. Không đổi gì sẵn có |
| 1.13 | 2026-11-29 | Thêm (Phase 12): chính sách MFA có trường tuỳ chọn `allowedAaguids` (chỉ với `passkeyAttestation = packed`; bỏ trống khi gửi = giữ nguyên), mã lỗi `aaguid_allowlist_needs_packed`, `authenticator_not_allowed`. Không đổi gì sẵn có |
| 1.12 | 2026-11-29 | Ghi rõ (Phase 12): BlueID phát `tenant.suspended` (`{ "reason" }`, mặc định `admin_action`) và `tenant.resumed` khi người điều hành nền tảng tạm ngừng / mở lại tenant; trong lúc tạm ngừng, ứng dụng của tenant không nhận thẻ client credentials (`unauthorized_client`). Không đổi gì sẵn có |
| 1.11 | 2026-11-29 | Thêm/ghi rõ (Phase 12): mục 7.5a — sự kiện cũ của người bị xoá vĩnh viễn mất các trường dữ liệu cá nhân (`upn`, `mail`, `displayName`); `GET /me/v1/export` thêm `identityProviderLinks`, `assignedApplications`. Không đổi gì sẵn có |
| 1.10 | 2026-11-29 | Thêm (Phase 11): mục 4.5 — ứng dụng OIDC có thể bật "chỉ người được gán" (authorize `access_denied`, làm mới `invalid_grant`; mặc định tắt); BlueID làm SAML 2.0 IdP cho ứng dụng bên thứ ba của tenant; đẩy SCIM tới ứng dụng; `GET /me/v1/launch`; API quản trị `/admin/v1/enterprise-apps`; mã lỗi mới. Không đổi gì sẵn có |
| 1.9 | 2026-11-29 | Thêm (Phase 10): mục 4.4 — chi tiết SCIM 2.0 (đã có đường dẫn từ 1.0), yêu cầu ký của tác tử, kênh `/agent/v1`, xác thực chuyển tiếp, API quản trị `/admin/v1/provisioning`; người dùng `SCIM`/`LDAP_SYNC` bắt đầu xuất hiện (đã có trong enum từ 1.0); mã lỗi mới. Không đổi gì sẵn có |
| 1.8 | 2026-11-29 | Thêm (Phase 9): mục 4.3 — đăng nhập liên kết qua IdP của tổ chức (SAML 2.0, OpenID Connect): `amr` `fed` bắt đầu được phát (đã có từ 1.0) cùng `acr` tương ứng, người dùng `JIT`, mật khẩu BlueID của tên miền liên kết bị tắt; API quản trị `/admin/v1/federation`; mã lỗi mới. Không đổi gì sẵn có |
| 1.7 | 2026-11-29 | Thêm (Phase 7–8): mục 4.2 — truy cập có điều kiện thấy từ sản phẩm (authorize `access_denied`, làm mới `invalid_grant`, `reason: "blocked_by_policy"` mới ở kiểm mật khẩu ứng dụng); API quản trị chính sách, vị trí mạng, tài khoản khẩn cấp, what-if; mã lỗi mới. Không đổi gì sẵn có |
| 1.90 | 2026-12-31 | Thêm (yêu cầu B-54, B-62 của BlueAdmin; docs/00 D172; mục 8.2, 8.4, 13.63): `hasOwner` ở `GET /directory/v1/groups` và `GET /admin/v1/groups`, `withoutLicense` ở `GET /directory/v1/users`, `office`, `mobilePhone`, `usageLocation` khi tạo người, `Prefer: handling=strict`. Ghi rõ (B-53, B-55; mục 8.7, 12.1, 12.2): tên trường `count`, giới hạn `top`, mọi mã lỗi, `failureCode`. OpenAPI cập nhật. Phép thử: `Contract190Tests`, `ContractCodesTests`. Gói 1.90.0 (không đổi API). Không bỏ, không đổi nghĩa gì sẵn có |
