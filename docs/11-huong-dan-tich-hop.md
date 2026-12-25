# 11 — Hướng dẫn tích hợp cho sản phẩm (BFF, `BlueID.AspNetCore`, `@blueid/client`)

Hợp đồng là `docs/05` (tài liệu duy nhất bắt buộc đọc); tài liệu này chỉ chỉ cách dùng hai gói và mẫu BFF. Ví dụ chạy
được: `samples/SampleProduct` — chính nó là phép thử đầu-cuối của Phase 5 (docs/06 P5).

## 1. Chọn mô hình

| Ứng dụng | Mô hình | Vì sao |
|---|---|---|
| Web có máy chủ (BlueMail web, BlueDrive web) | **BFF** (khuyến nghị) | Máy chủ giữ thẻ, trình duyệt chỉ có cookie `__Host-` `HttpOnly` `SameSite=Lax`; XSS không lấy được thẻ (draft-ietf-oauth-browser-based-apps) |
| SPA/PWA không có máy chủ riêng | `@blueid/client` | Code + PKCE, thẻ chỉ trong bộ nhớ, làm mới bằng refresh token xoay vòng |
| API, máy chủ thư, worker | `BlueID.AspNetCore` | Kiểm thẻ, nhận sự kiện, danh bạ, mật khẩu ứng dụng |
| Ứng dụng desktop, di động (BlueDrive cho máy tính/điện thoại) | **Máy khách công khai** (1.19) + thư viện OAuth cho ứng dụng gốc (ví dụ AppAuth) | Không giữ được bí mật (RFC 8252): trình duyệt hệ thống, PKCE `S256`, redirect loopback `127.0.0.1` cổng tuỳ ý hoặc scheme riêng; refresh token xoay vòng; chỉ gọi API của chính sản phẩm (hợp đồng 3.1) |

## 2. Đăng ký sản phẩm ở BlueID

Một **tài nguyên** (identifier = `aud` của thẻ, ví dụ `https://api.mail.example.com`) với `eventEndpoint`
(`https://mail.example.com/blueid/events`), bearer của endpoint (tuỳ chọn, lưu mã hoá), loại sự kiện quan tâm, SKU, vai
trò ứng dụng; và một **ứng dụng** first-party, `private_key_jwt` (JWKS), **gắn với tài nguyên đó** — ứng dụng này vừa đăng
nhập người dùng (BFF) vừa gọi `/directory/v1`, `/internal/v1`, `/events/v1/poll` bằng client credentials. Sản phẩm Blue:
tài nguyên bật bằng `BID_RESOURCE_*`, ứng dụng khai trong `BID_PRODUCT_CLIENTS_FILE` (D36; từng bước ở `docs/12` mục 4).
Ứng dụng desktop và di động của sản phẩm là các mục `"type": "public"` trong cùng tệp (hợp đồng 1.19 mục 3.1, D43): không khoá,
không gọi `/directory/v1`, `/internal/v1`, `/events/v1/poll` — những việc đó luôn đi qua máy chủ của sản phẩm.

## 3. `BlueID.AspNetCore`

```csharp
builder.Services.AddBlueId(o =>
{
    o.Issuer = "https://id.example.com/";          // như discovery
    o.Resource = "https://api.mail.example.com";    // aud của thẻ và của SET
    o.ClientId = "bluemail";
    o.PrivateKeyPem = File.ReadAllText("/run/secrets/bluemail.key.pem");
    o.KeyId = "bluemail-2026-11";
    o.EventBearerToken = builder.Configuration["BLUEID_EVENT_TOKEN"]; // nếu tài nguyên cấu hình bearer
    o.PollEvents = false;                           // true: kéo thêm (RFC 8936) khi đẩy không tới được
});
builder.Services.AddScoped<IBlueIdEventHandler, MailboxEvents>();

app.MapBlueIdEvents();                              // POST /blueid/events (RFC 8935)
app.MapGet("/api/messages", ...).RequireBlueId(scopes: ["mail.read"], licenses: ["mail.standard"]);
// hoặc trên controller: [RequireScope("mail.read")] [RequireRole("Mail.Admin")] [RequireLicense("mail.standard")]
```

- **Kiểm thẻ** đúng docs/05 5.2: RS256/ES256, `typ at+jwt`, `iss` chính xác, `aud` = tài nguyên, lệch đồng hồ 60 giây,
  khoá từ JWKS (làm mới mỗi giờ, và ngay khi gặp `kid` lạ).
- **Thu hồi** (7.5): sự kiện `user.disabled`, `user.deleted`, `user.sessions_revoked`, `user.credentials_changed`
  (`password`), `tenant.suspended`/`resumed` được ghi vào `IBlueIdRevocations` *trước* khi gọi handler của sản phẩm; thẻ
  còn hạn nhưng đã bị thu hồi → `401` + `WWW-Authenticate: Bearer error="insufficient_claims", claims="…"` (7.6).
  Với BFF, kiểm cả cookie: `IBlueIdRevocations.CheckAsync(principal)` trong `OnValidatePrincipal` (xem ứng dụng mẫu;
  giữ claim `iat` của ID token: `o.ClaimActions.Remove("iat")`).
- **Sự kiện**: một sự kiện một lần cho handler (chống trùng `jti` 7 ngày, bỏ `bid_seq` cũ, xử lý tuần tự). Handler ném lỗi
  → không đánh dấu, bên nhận trả lỗi, BlueID gửi lại (ít nhất một lần) — handler phải **idempotent**.
- **Nhiều nút**: mặc định lưu trong bộ nhớ. Sản phẩm nhiều nút đăng ký `IBlueIdRevocations` và `IBlueIdEventStore` dùng
  chung (Redis/Valkey, PostgreSQL) **trước** `AddBlueId`. Bật `PollEvents` trên mỗi nút **không** thay được việc này (xem mục 7).
- **Danh bạ**: `IBlueIdDirectoryClient.DeltaAsync("users", deltaToken)` đọc hết các trang, tự đồng bộ lại từ đầu khi
  `410 delta_token_expired`; lưu `DeltaToken` cho lần sau.
- **Mật khẩu ứng dụng** (IMAP/SMTP/CalDAV): `IBlueIdAppPasswords.VerifyAsync(user, password, clientIp, "imap")` →
  `Valid`/`Sub`/`Tid` hoặc `Reason` (`invalid`, `locked`, `disabled_by_policy`). Luôn truyền IP thật của máy khách (chống dò
  theo IP). Đóng kết nối khi nhận `user.credentials_changed` (`app_password_revoked`) hoặc thu hồi người dùng.

## 4. Mẫu BFF (`samples/SampleProduct`)

1. Cookie phiên của sản phẩm + `AddOpenIdConnect`: code + PKCE, `resource` = tài nguyên, `private_key_jwt` ở
   `OnAuthorizationCodeReceived`, `SaveTokens = true` (thẻ nằm trong phiên máy chủ, không tới JavaScript).
2. Đăng xuất kênh sau (`/blueid/backchannel-logout`) và sự kiện (`/blueid/events`) cùng kết thúc phiên cookie.
3. API của sản phẩm chỉ nhận access token của BlueID (`RequireBlueId()`), trả `insufficient_claims` khi thẻ bị thu hồi.
4. Trình duyệt gặp `401 insufficient_claims` từ BFF → chuyển tới `/signin`; BFF gửi `claims` (đã giải base64url) ở
   `OnRedirectToIdentityProvider` để BlueID buộc đăng nhập lại.

Thật trong production: cookie `__Host-`, `Secure`, `SameSite=Lax`; chống CSRF cho mọi yêu cầu ghi; không bao giờ trả thẻ
cho trình duyệt.

## 5. `@blueid/client` (`clients/js`)

```ts
import { BlueIdClient } from "@blueid/client";

const blueid = new BlueIdClient({
  issuer: "https://id.example.com/",
  clientId: "drive-spa",
  redirectUri: location.origin + "/callback",
  scope: "openid profile offline_access drive.read",
  resource: "https://api.drive.example.com",
});

// trang /callback
const { returnTo } = await blueid.handleCallback(location.href);

// gọi API: tự gắn thẻ, tự làm mới, tự xử lý insufficient_claims (mặc định: đăng nhập lại ngay)
const res = await blueid.fetch("https://api.drive.example.com/files");
```

- Luôn khai `xms_cc = cp1`; `insufficient_claims` → `signIn({ claims })` với yêu cầu của API (có thể thay bằng
  `onReChallenge` để hỏi người dùng trước).
- Làm mới một lần cho nhiều lời gọi song song: BlueID xoay refresh token và coi hai lần dùng là đánh cắp (thu hồi cả chuỗi).
- Thẻ chỉ trong bộ nhớ; tải lại trang = đăng nhập lại im lặng nếu phiên BlueID còn (`prompt` không đặt).
- `signOut()` thu hồi refresh token rồi tới `end_session_endpoint`.

Kiểm thử: `cd clients/js && npm install && npx vitest run`.

## 6. Lấy gói từ GitHub Packages

Gói được phát hành khi đẩy thẻ `vMAJOR.MINOR.PATCH` (`.github/workflows/release-packages.yml`): `MAJOR.MINOR` **là** phiên bản
hợp đồng (`docs/05`, đầu tài liệu), `PATCH` là bản sửa của riêng gói trong cùng hợp đồng (D35). Gói 1.18.x hiểu mọi thứ của
hợp đồng 1.18; theo mục 1 của hợp đồng, sản phẩm dùng gói 1.x cũ vẫn chạy với BlueID mới hơn trong cùng bản lớn.

| Gói | Nguồn | Tên trên GitHub Packages |
|---|---|---|
| `BlueID.AspNetCore` | `https://nuget.pkg.github.com/minhhung19872002/index.json` | `BlueID.AspNetCore` |
| `@blueid/client` | `https://npm.pkg.github.com` | `@minhhung19872002/blueid-client` (GitHub Packages bắt buộc scope là chủ kho) |

**Bản đã phát hành.** Mới nhất: **1.20.0** (hợp đồng 1.20, 2026-11-30, lượt chạy
https://github.com/minhhung19872002/BlueID/actions/runs/46402511233): chú thích XML trong gói, `IBlueIdTenants`, `DeltaRound.IsFullSync`,
delta `orgUnits` (chỉ thêm, mục 7). Trước đó 1.19.0 (lượt 46379292417). Bản đầu tiên có trên GitHub Packages là **1.18.1** (2026-11-30, lượt chạy
`https://github.com/minhhung19872002/BlueID/actions/runs/46352753877`). Thẻ `v1.18.0` có trong kho nhưng lượt của nó dừng ở bước
đóng gói npm trước khi đẩy gì (BUG-120), nên không có gói 1.18.0. Cả hai gói để **công khai** (public) và gắn với kho
`minhhung19872002/BlueID`; dù công khai, nguồn NuGet/npm của GitHub Packages vẫn đòi token để tải (dưới).

GitHub Packages đòi đăng nhập kể cả khi đọc: mỗi người/máy CI dùng **một token cá nhân (classic) chỉ có quyền `read:packages`**,
đặt trong biến môi trường `GITHUB_PACKAGES_TOKEN` (máy dev: kho khoá của hệ điều hành hoặc hồ sơ shell; CI: secret của kho sản
phẩm). **Không ghi token vào kho** — các tệp dưới chỉ nhắc tên biến.

**.NET** — `nuget.config` ở gốc kho của sản phẩm:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="blueid" value="https://nuget.pkg.github.com/minhhung19872002/index.json" />
  </packageSources>
  <!-- Only BlueID packages come from GitHub Packages; everything else from nuget.org (no dependency confusion). -->
  <packageSourceMapping>
    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
    <packageSource key="blueid"><package pattern="BlueID.*" /></packageSource>
  </packageSourceMapping>
  <packageSourceCredentials>
    <blueid>
      <add key="Username" value="token" />
      <add key="ClearTextPassword" value="%GITHUB_PACKAGES_TOKEN%" />
    </blueid>
  </packageSourceCredentials>
</configuration>
```

```sh
dotnet add package BlueID.AspNetCore --version 1.20.0
```

NuGet thay `%GITHUB_PACKAGES_TOKEN%` bằng biến môi trường lúc chạy (Windows, Linux, macOS như nhau). Máy đã có nguồn tên `blueid`
ở cấu hình chung (nhất là khi nó nằm trong `disabledPackageSources`) thì nguồn của tệp này bị bỏ qua — báo `NU1100`; thêm
`<clear />` vào `packageSources`, `disabledPackageSources` và `packageSourceMapping` của tệp để chỉ dùng đúng các nguồn ở đây. Ai không muốn tệp có mục
`packageSourceCredentials` thì bỏ mục đó và chạy một lần trên máy:
`dotnet nuget update source blueid --username token --password "$GITHUB_PACKAGES_TOKEN" --store-password-in-clear-text --configfile ~/.nuget/NuGet/NuGet.Config`.

**npm** — `.npmrc` ở gốc dự án web của sản phẩm:

```ini
@minhhung19872002:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_PACKAGES_TOKEN}
```

`package.json` cài gói dưới **bí danh** `@blueid/client`, nên mã nguồn và ví dụ ở mục 5 giữ nguyên `import … from "@blueid/client"`:

```json
{ "dependencies": { "@blueid/client": "npm:@minhhung19872002/blueid-client@^1.18.0" } }
```

npm thay `${GITHUB_PACKAGES_TOKEN}` lúc chạy; thiếu biến thì `npm install` báo 401 thay vì lặng lẽ lấy gói khác. CI của sản phẩm
(GitHub Actions cùng chủ kho): đặt `GITHUB_PACKAGES_TOKEN: ${{ secrets.GITHUB_TOKEN }}` và cấp `permissions: packages: read`, sau khi
đã cho kho sản phẩm quyền đọc gói ở trang Package settings → Manage Actions access. Cách thay thế: lưu token `read:packages` thành
secret `BLUEID_PACKAGES_TOKEN` (GitHub cấm tên secret bắt đầu bằng `GITHUB_`) và đặt `GITHUB_PACKAGES_TOKEN: ${{ secrets.BLUEID_PACKAGES_TOKEN }}`
— kho BlueMail đã có secret này (2026-11-30).

## 7. Tham chiếu gói `BlueID.AspNetCore` (1.20)

Chú thích XML của mọi kiểu và thành viên công khai đi kèm gói NuGet (IDE hiện khi rê chuột). Mục này ghi **hợp đồng hành vi** của gói:
điều được **đảm bảo** (mỗi điều có phép thử, tên ở cuối dòng), điều **không được dựa vào** (chi tiết bên trong, có thể đổi trong bản
MINOR), và cách làm khi **chạy nhiều máy chủ**. Không cần dịch ngược gói: điều gì không ghi ở đây là chi tiết bên trong.

Phép thử: `PackageGuaranteeTests` (gói thật, SET thật do BlueID ký), `SharedStoreTests` (luật của bộ lưu, trên bộ nhớ, PostgreSQL,
Valkey thật), `Phase5PrimitivesTests` (luật thu hồi), `PackageDocsTests` (mọi kiểu công khai có chú thích; mọi interface có mục dưới).

### Đăng ký: `AddBlueId`, `MapBlueIdEvents`, `MapBlueIdTenantStatus`

```csharp
// Nhiều máy chủ: đăng ký bộ lưu dùng chung TRƯỚC AddBlueId (AddBlueId chỉ thêm bản trong bộ nhớ khi chưa có).
builder.Services.AddSingleton<IBlueIdRevocations>(sp => new PostgresBlueIdRevocations(data, sp.GetRequiredService<IOptions<BlueIdOptions>>()));
builder.Services.AddSingleton<IBlueIdEventStore>(new PostgresBlueIdEventStore(data));
builder.Services.AddBlueId(o => { o.Issuer = "https://id.example.com/"; o.Resource = "https://api.drive.example.com";
    o.ClientId = "bluedrive"; o.PrivateKeyPem = File.ReadAllText(keyFile); o.KeyId = "bluedrive-1"; });
builder.Services.AddScoped<IBlueIdEventHandler, DriveEventHandler>();
builder.Services.AddScoped<IBlueIdTenantStatusProvider, DriveTenantStatus>();
app.MapBlueIdEvents();                                   // POST /blueid/events
app.MapBlueIdTenantStatus();                             // GET /blueid/tenants/{tid}/status
```

**`MapBlueIdEvents`** — bộ nhận đẩy (RFC 8935). Đảm bảo: `202` khi nhận (kể cả trùng lặp hay sự kiện cũ đã được bao); `400 { err,
description }` khi từ chối hẳn — sai bearer (so trong thời gian cố định khi đặt `EventBearerToken`), sai `Content-Type`, SET không hợp lệ
(chữ ký, issuer, audience) — BlueID không gửi lại; **`500` khi một handler ném lỗi**, do chính gói trả, bất kể middleware lỗi của sản
phẩm — BlueID gửi lại (`The_push_endpoint_answers_202_400_and_500_as_documented`). Endpoint cho phép ẩn danh: chữ ký SET là xác thực.

**`MapBlueIdTenantStatus`** — đảm bảo: `401` nếu thiếu/sai thẻ hỏi (chữ ký BlueID, `typ = blueid-status+jwt`, `aud` = tài nguyên,
`tid` trùng đường dẫn, ≤ 2 phút); `404` khi chưa đăng ký `IBlueIdTenantStatusProvider`; `200 { provisioned, activeUsers, storageBytes }`.

**Thẻ truy cập** (`BlueIdDefaults.Scheme = "BlueID"`): RS256/ES256, `typ = at+jwt`, issuer và audience chính xác, lệch giờ 60 giây,
khoá từ JWKS (làm mới khi gặp `kid` lạ); thẻ bị thu hồi → 401 với `insufficient_claims` (hợp đồng 7.6).

### `IBlueIdEventHandler`

Phản ứng của sản phẩm với sự kiện (hợp đồng 7.2). Đăng ký bao nhiêu cũng được.

Đảm bảo:
- Chỉ nhận sự kiện **đã kiểm** (chữ ký từ JWKS của BlueID, `typ`, issuer, audience = tài nguyên của mình); sự kiện của tài nguyên khác
  hay chữ ký lạ bị từ chối, không tới handler (`Handlers_see_verified_events_once_in_subject_order_and_an_older_one_is_dropped`).
- **Thu hồi đã được ghi trước khi handler chạy**: trong handler của `user.disabled`, thẻ cũ của người đó đã bị từ chối
  (`The_revocation_is_recorded_before_the_handlers_run`).
- Mỗi tiến trình xử lý **một sự kiện một lúc**; mỗi sự kiện trong **một DI scope riêng**; các handler chạy theo thứ tự đăng ký
  (`One_event_at_a_time_per_process_each_in_a_scope_of_its_own`).
- Sự kiện của **cùng một đối tượng** tới handler theo `Seq` tăng dần: BlueID giữ sự kiện sau tới khi sự kiện trước được nhận hay bị bỏ
  hẳn, gói bỏ sự kiện trùng `jti` và sự kiện có `Seq` không lớn hơn số đã xử lý.
- **Handler ném lỗi** → sự kiện không được đánh dấu đã xử lý: đẩy trả 500, kéo không xác nhận; BlueID gửi lại (thử lại tới 72 giờ); khi
  đó **mọi** handler chạy lại, kể cả handler đã chạy xong lần trước
  (`A_failing_handler_leaves_the_event_unhandled_and_every_handler_runs_again`). → Handler phải **idempotent**.
- **Kéo (`PollEvents`)**: handler lỗi chỉ giữ lại sự kiện đó và các sự kiện sau của **cùng đối tượng**, thử lại sau 5 giây; đối tượng
  khác vẫn được xử lý và xác nhận. Lỗi của lần kéo (kể cả hết giờ) không bao giờ dừng ứng dụng
  (`A_failing_handler_holds_back_only_its_subject_when_polling`, `A_poll_that_times_out_never_ends_the_host`).

Không được dựa vào:
- **Đúng một lần** — chỉ "ít nhất một lần".
- Thứ tự giữa các đối tượng khác nhau; giữa các tiến trình.
- Mọi sự kiện đều tới: sự kiện cũ hơn một sự kiện đã xử lý của cùng đối tượng bị bỏ (BlueID đã bỏ cuộc với nó, hoặc tiến trình khác
  đã xử lý sự kiện mới hơn). Trạng thái đúng luôn đọc lại được ở `/directory/v1` (delta).
- Payload chỉ có những trường hôm nay: bản MINOR thêm trường, thêm loại sự kiện — bỏ qua cái không biết.
- Cách gói khoá thứ tự (một khoá trong tiến trình) — có thể đổi.

Nhiều máy chủ (R13 của BlueDrive): thứ tự "một sự kiện một lúc" chỉ **trong một tiến trình**; gói **không** có khoá phân tán. Một sự
kiện đẩy tới **một** tiến trình, nhưng cùng một sự kiện **có thể tới handler hai lần** ở hai tiến trình (BlueID gửi lại sau lỗi hay
quá giờ trong khi tiến trình kia vẫn đang xử lý; kéo và đẩy cùng bật) — bộ lưu dùng chung chỉ giảm chứ không loại trừ việc đó, vì
`SeenAsync` → handler → `MarkAsync` không nguyên tử. Handler idempotent là đủ và là cách được đảm bảo. Nếu một handler cần đúng thứ tự giữa các máy, dùng khoá phân tán theo đối tượng trong handler
(ví dụ `pg_advisory_xact_lock(hashtext(e.SubjectId))`).

### `IBlueIdEventStore`

Chống trùng `jti` (≥ 7 ngày) và `Seq` cao nhất đã xử lý của mỗi đối tượng. Mặc định trong bộ nhớ tiến trình (mất khi khởi động lại: sự
kiện tới lại được xử lý lại — handler idempotent).

Luật cho bản cài (R10 của BlueDrive — mọi bản cài đúng luật: `Every_store_deduplicates_and_never_lowers_a_subjects_sequence`):
- `SeenAsync(jti)`: `false` khi chưa từng đánh dấu; `true` sau `MarkAsync` cùng `jti`, ít nhất 7 ngày.
- `LastSeqAsync(subjectType, subjectId)`: `0` khi chưa có; ngược lại số lớn nhất đã đánh dấu, riêng theo **cặp** loại + mã đối tượng.
- `MarkAsync(jti, subjectType, subjectId, seq)`: ghi `jti`, nâng `seq` của đối tượng lên `seq` nếu lớn hơn — **không bao giờ hạ**.
- Gói gọi, cho mỗi SET hợp lệ: `SeenAsync` → (nếu chưa thấy) `LastSeqAsync` → (nếu `Seq` lớn hơn) ghi thu hồi → mọi handler →
  `MarkAsync`. Handler ném lỗi → không `MarkAsync`.
- `MarkAsync` **không cần** nguyên tử với `SeenAsync` (gói không dựa vào việc đó, xem `IBlueIdEventHandler` "Nhiều máy chủ"); chỉ phần
  "nâng không hạ" của `seq` cần là một bước (mẫu: `GREATEST`, Lua).

Không được dựa vào: gói gọi các hàm này bao nhiêu lần, khoá nào bao quanh.

Nhiều máy chủ: dùng bản chung để tiến trình B không xử lý lại điều A đã xử lý — mẫu PostgreSQL và Valkey dưới.

### `IBlueIdRevocations`

"Người / phiên / tenant này bị thu hồi lúc …" (hợp đồng 7.5), đọc ở **mỗi** yêu cầu có thẻ.

**Sự kiện gói tự ghi thu hồi** trước handler (R11 của BlueDrive — đầy đủ, `Exactly_the_listed_events_record_a_revocation`):

| Sự kiện | Gói gọi | `reason` |
|---|---|---|
| `user.disabled` | `RevokeUserAsync(tid, sub, toe, …)` | `user_disabled` |
| `user.deleted` | `RevokeUserAsync` | `user_deleted` |
| `user.credentials_changed` với `kind = password` | `RevokeUserAsync` | `password_changed` |
| `user.sessions_revoked` **không** có `sessionIds` | `RevokeUserAsync` | `sessions_revoked` |
| `user.sessions_revoked` **có** `sessionIds` | `RevokeSessionsAsync(sessionIds, toe, …)` — chỉ các phiên đó, **không** thu hồi người | `sessions_revoked` |
| `tenant.suspended` | `SuspendTenantAsync(tid, toe)` | `tenant_suspended` |
| `tenant.deleted` | `SuspendTenantAsync(tid, toe)` — không có `tenant.resumed` nào theo sau: từ chối mãi mãi | `tenant_suspended` |
| `tenant.resumed` | `ResumeTenantAsync(tid)` | — |

**Không** ghi thu hồi: `user.credentials_changed` loại khác (`mfa_added`, `app_password_revoked`… — mật khẩu ứng dụng là việc của
handler: xoá đệm của bạn), `app.consent_revoked` (BlueID dừng refresh token ngay; thẻ truy cập đang có sống tới hết hạn, ≤ 60 phút),
`user.license_changed`, mọi sự kiện khác. Muốn chặn ngay theo sự kiện nào khác thì gọi `IBlueIdRevocations` trong handler của bạn.
Thu hồi người dùng theo **`sub`** (duy nhất toàn hệ thống); `tid` được truyền để bản cài nào muốn chia theo tenant thì chia, không bắt
buộc. Giá trị `reason` mới có thể xuất hiện ở bản MINOR.

Đảm bảo (mọi bản cài — `Every_store_keeps_the_revocation_rules`, `Phase5PrimitivesTests`):
- Thu hồi người dùng từ chối thẻ có `iat` ≤ thời điểm sự kiện; thẻ cấp sau đó dùng được (người đăng nhập lại).
- Không bao giờ yếu đi: sự kiện cũ hơn không thay thu hồi mới hơn.
- Thu hồi phiên từ chối mọi thẻ của phiên (`sid`).
- Tenant tạm ngừng (`tenant.suspended`, `tenant.deleted`) từ chối mọi thẻ của tenant tới `tenant.resumed` (bị xoá: mãi mãi).
- Thẻ bị từ chối → 401 với `insufficient_claims` và `nbf` = thời điểm thu hồi
  (`Guards_answer_401_without_a_token_403_without_the_value_and_insufficient_claims_once_revoked`).

Không được dựa vào: thu hồi người dùng/phiên còn sau `RevocationRetention` (mặc định 31 ngày; tới gói 1.68 là 75 phút); khoá lưu và cách
gói tra.

**Kiểm cookie bằng `CheckAsync`** (BUG-177): `RevocationRetention` phải **dài hơn** `ExpireTimeSpan` của cookie, và kho phải **bền** qua khởi
động lại, kể cả khi chỉ có một tiến trình (kho trong bộ nhớ chỉ đủ cho API chỉ nhận thẻ). Không thì người đã bị vô hiệu hoá mở lại trình
duyệt sau khi thu hồi bị quên là vào được bằng cookie cũ. Gói cũ hơn 1.69: đặt `o.RevocationRetention = TimeSpan.FromDays(31)`.
Khi nâng một sản phẩm **đang chạy**: các thu hồi cũ đã bị quên không tự trở lại. Làm một lần: thu hồi lại phiên của mọi người đang bị vô hiệu
hoá (theo danh bạ), hoặc bắt mọi người đăng nhập lại (đổi tên cookie). Kho tự viết đừng đọc lại cả bảng theo chu kỳ: 31 ngày thì bảng lớn hơn.

Nhiều máy chủ: **bắt buộc bản dùng chung** — sự kiện đẩy tới một tiến trình, các tiến trình khác phải từ chối cùng thẻ
(`Two_processes_sharing_a_store_see_each_others_revocations_and_handled_events`). `PollEvents` **không** thay
được: một tiến trình xác nhận là sự kiện đã giao xong cho cả tài nguyên (hợp đồng 7.4), tiến trình khác có thể không bao giờ thấy nó
(sửa BUG-175; bản trước của tài liệu này nói ngược lại).

#### Mẫu PostgreSQL và Valkey

Mã đầy đủ, chép vào sản phẩm: `samples/SharedStores/PostgresBlueIdStores.cs` (bảng `blueid_event_jti`, `blueid_event_seq`,
`blueid_revocations`; tăng `Seq` bằng `GREATEST`, thu hồi không yếu đi bằng `ON CONFLICT … WHERE EXCLUDED.toe >= …`) và
`samples/SharedStores/ValkeyBlueIdStores.cs` (khoá `blueid:*`, bước nguyên tử bằng Lua, thu hồi người/phiên hết hạn theo
`RevocationRetention`, tenant không hết hạn). Bộ thử của BlueID biên dịch hai tệp này và chạy cùng luật với bản trong bộ nhớ trên
PostgreSQL 16 và Valkey 8 thật — đổi mẫu mà sai luật thì bộ thử đỏ.

```csharp
// PostgreSQL (Npgsql)
var data = NpgsqlDataSource.Create(builder.Configuration.GetConnectionString("Drive")!);
await PostgresBlueIdStores.EnsureSchemaAsync(data, CancellationToken.None);   // hoặc đưa DDL vào migration của bạn
builder.Services.AddSingleton<IBlueIdEventStore>(new PostgresBlueIdEventStore(data));
builder.Services.AddSingleton<IBlueIdRevocations>(sp => new PostgresBlueIdRevocations(data, sp.GetRequiredService<IOptions<BlueIdOptions>>()));

// Valkey (StackExchange.Redis) — Valkey phải giữ dữ liệu qua khởi động lại (AOF/RDB), không thì quên thu hồi
var valkey = await ConnectionMultiplexer.ConnectAsync(builder.Configuration["Valkey"]!);
builder.Services.AddSingleton<IBlueIdEventStore>(new ValkeyBlueIdEventStore(valkey));
builder.Services.AddSingleton<IBlueIdRevocations>(sp => new ValkeyBlueIdRevocations(valkey, sp.GetRequiredService<IOptions<BlueIdOptions>>()));
```

### `IBlueIdDirectoryClient`

API danh bạ bằng ứng dụng của sản phẩm (client credentials), **tenant của chính ứng dụng**; danh bạ của tenant khách: `IBlueIdTenants.Directory`.

Đảm bảo: `GetUserAsync` trả `null` khi 404, nhận `lan@acme.vn` hay `upn:lan@acme.vn`; `DeltaAsync` đọc **hết** các trang của một vòng
(`users`, `groups`, `orgUnits` từ 1.20) rồi mới trả, không trả nửa vòng; token hết hạn (410) → tự đồng bộ lại từ đầu và
**`DeltaRound.IsFullSync = true`** — khi đó mọi đối tượng của bạn không có trong `Items` đã không còn ở BlueID, xoá đi
(`The_directory_client_reads_a_served_tenant_and_says_when_a_round_is_a_full_sync`); lỗi khác → `BlueIdException`.

Không được dựa vào: kích thước trang, số lần gọi BlueID, thứ tự trong `Items`, độ dài/dạng của `DeltaToken` (chuỗi mờ).

Nhiều máy chủ: chỉ **một** tiến trình chạy vòng delta (công việc nền có khoá), lưu `DeltaToken` cùng giao dịch với dữ liệu vòng đó mang
về; mất token → `DeltaAsync(kind, null)` lại.

### `IBlueIdTenants`

(1.19, R5) Tenant sản phẩm phục vụ (hợp đồng 3.4): `ListAsync` (`GET /internal/v1/tenants`, kèm gói và hạn mức — 1.20) và
`Directory(tid)` — một `IBlueIdDirectoryClient` đọc danh bạ của tenant đó (client credentials với `tenant=<tid>`).

Đảm bảo: chỉ tenant đang hoạt động/dùng thử có gói còn hiệu lực; khi tenant thôi được phục vụ (gói hết, tạm ngừng) các lời gọi của
`Directory(tid)` ném `BlueIdException` ngay cả với thẻ đã có; thẻ được giữ riêng cho từng tenant.
(1.70) `ListAsync(cursor, includeSuspended: true, ct)` trả thêm tenant `SUSPENDED` đang có hoặc từng có gói của sản phẩm, để sản phẩm từng mất
sự kiện đồng bộ lại (hợp đồng 13.43). Tenant vắng mặt là không được phục vụ, **không** phải bị tạm ngừng.

(1.80) `Slug` và `FormerSlugs`: tên ngắn hiện tại và các tên cũ của tổ chức, để tra tên máy chủ ↔ tenant (hợp đồng 13.53). Khoá dữ liệu bằng `Id`.

Không được dựa vào: `Slug` không đổi; thứ tự trang ngoài "theo `id`"; số tenant mỗi trang.

Nhiều máy chủ: như `IBlueIdDirectoryClient` — một tiến trình đồng bộ, sự kiện `tenant.subscription_changed` báo tenant mới.

### `IBlueIdTokenExchange`

Gọi sản phẩm khác thay người dùng (RFC 8693, hợp đồng 9). Đảm bảo: một lần gọi BlueID mỗi lần đổi, không lưu đệm; bị từ chối →
`BlueIdException` (không có luật đổi: `invalid_target`; thẻ/phiên của người dùng hết hiệu lực: `invalid_grant`); `ExpiresAt` từ
`expires_in`. Không được dựa vào: thời hạn thẻ đổi (≤ 15 phút và không quá thẻ gốc) — đọc `ExpiresAt`. Nhiều máy chủ: không trạng thái.

### `IBlueIdAppPasswords`

Kiểm mật khẩu ứng dụng (IMAP, SMTP…). Đảm bảo: mật khẩu sai là **kết quả** (`Valid = false`, `Reason`), không phải ngoại lệ;
`BlueIdException` chỉ khi BlueID không trả lời được; BlueID đếm sai theo tài khoản và theo `clientIp` — luôn truyền địa chỉ thật của
máy khách. Không được dựa vào: danh sách `Reason` là đủ (giá trị lạ = "invalid"). Nhiều máy chủ: không trạng thái.

### `IBlueIdTenantStatusProvider`

Trả lời câu hỏi tình trạng tenant của người điều hành nền tảng (hợp đồng 7.7) qua `MapBlueIdTenantStatus`. Đảm bảo: chỉ được gọi sau
khi câu hỏi của BlueID đã được kiểm; BlueID chờ 5 giây. Không được dựa vào: tần suất hỏi.

### `RequireScope`, `RequireRole`, `RequireLicense`, `RequireServicePlan`, `RequireBlueId`

Canh endpoint. Đảm bảo: không có/sai thẻ → 401 `WWW-Authenticate: Bearer`; thẻ bị thu hồi → 401 `insufficient_claims`; trong **một**
danh sách, **một** giá trị là đủ; nhiều thuộc tính (MVC) hay nhiều danh sách (`RequireBlueId(scopes:…, roles:…)`) thì **tất cả** phải
đạt, thiếu → 403 (`RequireScope` kèm `insufficient_scope`)
(`Guards_answer_401_without_a_token_403_without_the_value_and_insufficient_claims_once_revoked`). `RequireScope` đọc cả `scp` lẫn
`scope`. So khớp phân biệt hoa thường. (1.54) `RequireServicePlan("mail.webmail")` đọc claim `plans`; chỉ dùng khi sản phẩm đã khai `servicePlans` (hợp đồng 3.1), nếu
không mọi yêu cầu bị từ chối.

### `BlueIdTokenClient` và metadata của BlueID

(R12 của BlueDrive) Gói **công bố** cách lấy thẻ ứng dụng và metadata — không cần tự làm client credentials:

```csharp
// Thẻ ứng dụng (private_key_jwt bằng BlueIdOptions.ClientId/PrivateKeyPem/KeyId), đệm sẵn:
var token = await tokens.GetAsync(options.Value.Issuer.TrimEnd('/') + "/directory", "internal.users.lookup", ct);   // BlueIdTokenClient tokens
// Metadata (discovery + JWKS, làm mới khi gặp kid lạ) — cùng bản gói dùng để kiểm thẻ:
var meta = await sp.GetRequiredService<ConfigurationManager<OpenIdConnectConfiguration>>().GetConfigurationAsync(ct);
// HttpClient đi qua BackchannelHandler (proxy, thử nghiệm):
using var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient(BlueIdDefaults.HttpClient);
```

Đảm bảo: thẻ lưu đệm theo tài nguyên + phạm vi + tenant tới 1 phút trước khi hết hạn; client assertion ký RS256/ES256 theo khoá, 2 phút,
`jti` riêng; bị từ chối → `BlueIdException`; metadata là một bản dùng chung (singleton) làm mới tự động mỗi giờ. Không được dựa vào:
thời điểm làm mới thẻ hay metadata.
