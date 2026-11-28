# 11 — Hướng dẫn tích hợp cho sản phẩm (BFF, `BlueID.AspNetCore`, `@blueid/client`)

Hợp đồng là `docs/05` (tài liệu duy nhất bắt buộc đọc); tài liệu này chỉ chỉ cách dùng hai gói và mẫu BFF. Ví dụ chạy
được: `samples/SampleProduct` — chính nó là phép thử đầu-cuối của Phase 5 (docs/06 P5).

## 1. Chọn mô hình

| Ứng dụng | Mô hình | Vì sao |
|---|---|---|
| Web có máy chủ (BlueMail web, BlueDrive web) | **BFF** (khuyến nghị) | Máy chủ giữ thẻ, trình duyệt chỉ có cookie `__Host-` `HttpOnly` `SameSite=Lax`; XSS không lấy được thẻ (draft-ietf-oauth-browser-based-apps) |
| SPA/PWA không có máy chủ riêng | `@blueid/client` | Code + PKCE, thẻ chỉ trong bộ nhớ, làm mới bằng refresh token xoay vòng |
| API, máy chủ thư, worker | `BlueID.AspNetCore` | Kiểm thẻ, nhận sự kiện, danh bạ, mật khẩu ứng dụng |

## 2. Đăng ký sản phẩm ở BlueID

Một **tài nguyên** (identifier = `aud` của thẻ, ví dụ `https://api.mail.example.com`) với `eventEndpoint`
(`https://mail.example.com/blueid/events`), bearer của endpoint (tuỳ chọn, lưu mã hoá), loại sự kiện quan tâm, SKU, vai
trò ứng dụng; và một **ứng dụng** first-party, `private_key_jwt` (JWKS), **gắn với tài nguyên đó** — ứng dụng này vừa đăng
nhập người dùng (BFF) vừa gọi `/directory/v1`, `/internal/v1`, `/events/v1/poll` bằng client credentials. Cách ứng dụng
mẫu được đăng ký: `OAuthSeeder` (khối `BID_SAMPLE_URL`).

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
  chung (Redis/Valkey, PostgreSQL) **trước** `AddBlueId`, hoặc bật `PollEvents` trên mỗi nút.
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
