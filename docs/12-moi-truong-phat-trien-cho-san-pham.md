# 12 — Bật BlueID cho môi trường phát triển của sản phẩm khác

Dành cho người phát triển BlueMail, BlueChat, BlueDrive, BlueSite… cần một BlueID chạy trên máy mình để đăng nhập, lấy thẻ, nhận
sự kiện. Hợp đồng là `docs/05`; gói và mẫu BFF ở `docs/11`. Mọi tên miền, mật khẩu dưới đây chỉ dùng cho dev (`deploy/.env.dev`).

## 1. Cần có

- Docker Desktop (hoặc Docker Engine) với Compose v2; .NET SDK **10.0.404** (`global.json`); Node 22 (cổng quản trị); Python 3.10+
  và `openssl` trên PATH (các script `scripts/dev-*`).
- Một bản sao kho BlueID: `git clone https://github.com/minhhung19872002/BlueID && cd BlueID`.
- Dòng hosts (Windows: `C:\Windows\System32\drivers\etc\hosts`, Linux/macOS: `/etc/hosts`):

  ```
  127.0.0.1 id.blue.test
  ```

## 2. Chạy BlueID

```sh
# Một lần
python scripts/dev-gen-ldap.py                                   # dữ liệu OpenLDAP (compose cần tệp này)
(cd web && npm ci && npm run build)                              # cổng tài khoản / quản trị -> src/BlueID.Web/wwwroot/portal

# Container: PostgreSQL, Valkey, Mailpit, Caddy (TLS của id.blue.test)
docker compose -f deploy/docker-compose.dev.yml --env-file deploy/.env.dev up -d postgres valkey mail caddy

# BlueID chạy trên máy (hai cửa sổ; web trước: nó tạo bảng và dữ liệu mẫu)
sh scripts/dev-run.sh web
sh scripts/dev-run.sh api
```

Chỉ cần bốn container trên; `keycloak`, `openldap`, `conformance-*` là để kiểm thử của BlueID (bỏ tên dịch vụ thì compose bật tất cả).
Dừng: Ctrl+C hai tiến trình, `docker compose -f deploy/docker-compose.dev.yml --env-file deploy/.env.dev stop`. Xoá sạch dữ liệu:
`… down -v`.

| Thứ | Địa chỉ |
|---|---|
| **Issuer** (discovery: `/.well-known/openid-configuration`) | `https://id.blue.test:54443` |
| Cổng tài khoản / quản trị | `https://id.blue.test:54443/portal/` |
| API danh bạ, nội bộ, quản trị (cùng origin, Caddy chia đường dẫn) | `https://id.blue.test:54443/directory/v1`, `/internal/v1`, `/admin/v1` |
| BlueID.Web / BlueID.Api trên máy (không qua Caddy, chỉ để gỡ lỗi) | `http://localhost:5090` / `http://localhost:5091` |
| Thư hệ thống (Mailpit: mã email, đặt lại mật khẩu, lời mời) | `http://127.0.0.1:54025` |
| PostgreSQL / Valkey | `127.0.0.1:54432` (`blueid` / `blueid-dev-pass`) / `127.0.0.1:54379` |

Luôn dùng issuer qua Caddy (`https://id.blue.test:54443`): thẻ mang đúng `iss` đó, cookie là `Secure`.

## 3. Sản phẩm của bạn nói chuyện với BlueID

**Tin chứng chỉ của Caddy dev.** Caddy ký `id.blue.test` bằng CA nội bộ của nó. Lấy gốc CA:

```sh
docker exec blueid-dev-caddy-1 cat /data/caddy/pki/authorities/local/root.crt > blueid-dev-root.crt
```

và cho sản phẩm tin **riêng** chứng chỉ đó (không tắt kiểm chứng chỉ): .NET — `HttpClientHandler` với `X509ChainTrustMode.CustomRootTrust`
(ứng dụng mẫu làm vậy qua `SAMPLE_CA_FILE`, `samples/SampleProduct`); Node — `NODE_EXTRA_CA_CERTS=blueid-dev-root.crt`; trình
duyệt — nhập vào kho tin cậy của máy dev, hoặc chấp nhận cảnh báo một lần.

**Sản phẩm chạy trên máy** (khuyến nghị): dòng hosts ở mục 1 là đủ; issuer `https://id.blue.test:54443`.

**Sản phẩm chạy trong container**: cổng 54443 chỉ mở trên `127.0.0.1` của máy, nên container phải vào mạng của BlueID dev, nơi Caddy
có bí danh `id.blue.test` (cùng issuer, cùng cổng):

```yaml
services:
  drive-api:
    networks: [default, blueid]
networks:
  blueid:
    external: true
    name: blueid-dev_bidnet
```

**Địa chỉ BlueID gọi tới sản phẩm** (đẩy sự kiện, đăng xuất kênh sau) được gọi từ tiến trình BlueID.Web trên máy: dùng
`http://localhost:<cổng>` khi sản phẩm chạy trên máy, hoặc cổng mà container của sản phẩm mở ra máy. Các địa chỉ này do người vận
hành khai (mục 4) nên không qua bộ chặn SSRF dành cho URL do tenant nhập.

## 4. Đăng ký sản phẩm

Hai phần (hợp đồng mục 3.1): **tài nguyên** (định danh = `aud` của thẻ, phạm vi, giấy phép, vai trò) và **ứng dụng** first-party
(`private_key_jwt`, gắn với tài nguyên).

1. **Tài nguyên** — đã bật sẵn trong `deploy/.env.dev`:

   | Sản phẩm | Tài nguyên dev | Phạm vi | Giấy phép | Vai trò |
   |---|---|---|---|---|
   | BlueMail | `https://api.mail.blue.test` | `mail.read`, `mail.send`, `mail.settings` | `mail.standard`, `mail.premium` | `Mail.Admin`, `Mail.ComplianceReader` |
   | BlueChat | `https://api.chat.blue.test` | `chat.read`, `chat.write` | `chat.standard` | `Chat.Admin`, `Chat.ComplianceReader` |
   | BlueDrive | `https://api.drive.blue.test` | `drive.read`, `drive.write` | `drive.standard` | `Drive.Admin` |
   | BlueSite | `https://api.site.blue.test` | `site.read`, `site.write`, `site.manage` | `site.standard` | `Site.Admin` |

   Sản phẩm mới chưa có trong bảng: thêm vào `OAuthSeeder.Products` qua một thay đổi hợp đồng (`docs/05` mục 1 và 14).

2. **Khoá của ứng dụng** (khoá riêng ở lại với sản phẩm, BlueID chỉ giữ khoá công khai):

   ```sh
   python scripts/dev-product-key.py bluedrive
   # -> deploy/dev/products/bluedrive.key.pem (sản phẩm dùng để ký client assertion), bluedrive.jwks.json (kid bluedrive-1)
   ```

3. **Ứng dụng** — chép `deploy/dev/products/product-clients.example.json` thành `deploy/dev/products/product-clients.json`, sửa cho
   sản phẩm của mình (một mục mỗi sản phẩm; thư mục này bị git bỏ qua, trừ tệp ví dụ):

   ```json
   [
     {
       "clientId": "bluedrive",
       "name": "BlueDrive",
       "resource": "https://api.drive.blue.test",
       "redirectUris": ["http://localhost:5200/signin-oidc"],
       "postLogoutRedirectUris": ["http://localhost:5200/signout-callback-oidc"],
       "backchannelLogoutUri": "http://localhost:5200/blueid/backchannel-logout",
       "eventEndpoint": "http://localhost:5200/blueid/events",
       "jwksFile": "bluedrive.jwks.json"
     }
   ]
   ```

   `redirectUris` so khớp **nguyên văn** (hợp đồng 4); `eventEndpoint` (tuỳ chọn, thêm `eventBearerToken` nếu endpoint đòi bearer,
   `eventTypes` như `["user.*", "group.*"]` để chỉ nhận một phần — bỏ trống là mọi loại, hợp đồng 7.1)
   và `backchannelLogoutUri` (tuỳ chọn) là nơi BlueID gọi tới. Trường lạ, khoá riêng trong JWKS, tài nguyên chưa bật → BlueID.Web
   **không khởi động** và nói lý do (D36).

4. **Khởi động lại** `sh scripts/dev-run.sh web` (nó tự thêm `BID_PRODUCT_CLIENTS_FILE` khi tệp có mặt). Ứng dụng có: code + PKCE,
   refresh, client credentials, token exchange; phạm vi OIDC, phạm vi của tài nguyên mình, `directory.read`, `directory.read.all`,
   `directory.delta`, `events.poll`, `internal.*`.

5. **Cấu hình sản phẩm** (gói `BlueID.AspNetCore`, `docs/11` mục 3 và 6):

   ```csharp
   o.Issuer = "https://id.blue.test:54443/";
   o.Resource = "https://api.drive.blue.test";
   o.ClientId = "bluedrive";
   o.PrivateKeyPem = File.ReadAllText("…/bluedrive.key.pem");
   ```

Production làm giống hệt: `BID_RESOURCE_DRIVE=https://api.drive.<domain>` và `BID_PRODUCT_CLIENTS_FILE` trỏ vào tệp gắn vào các bản
web (`deploy/docker-compose.yml`, `docs/04`), với URI `https://` thật của sản phẩm — ở Production BlueID không khởi động nếu tệp có
URI `http://` (dev chạy `ASPNETCORE_ENVIRONMENT=Development` nên `http://localhost` dùng được).

## 5. Tài khoản mẫu

Mật khẩu chung của dữ liệu mẫu: `Sample-User-Pass-2026` (`BID_SEED_USER_PASSWORD`).

| Tài khoản | Tenant | Vai trò |
|---|---|---|
| `admin@acme.test` | Công ty Acme (`acme.test`, tiếng Việt, Asia/Ho_Chi_Minh), 45 người | Quản trị viên toàn cục của tenant |
| `admin@bluemail.test` | Blue Mail Test (`bluemail.test`, tiếng Anh, Europe/London), 40 người | Quản trị viên toàn cục của tenant |
| `admin@blue.test` / `Kestrel-Dev-Pass-2026` | Tenant nền tảng | Người điều hành nền tảng (đổi mật khẩu ở lần đăng nhập đầu) |

Mỗi tenant mẫu có một đơn vị tổ chức và một nhóm bảo mật cho mỗi phòng ban, nhóm lồng "Toàn công ty"/"Everyone" và một nhóm động theo
phòng ban (chỉ có ở CSDL seed sau 2026-11-30; CSDL dev cũ giữ dữ liệu cũ — `down -v` để seed lại). Những người còn lại của mỗi tenant có tên sinh ngẫu nhiên (cố định giữa các lần seed): xem ở cổng quản trị → Người dùng khi đăng
nhập `admin@…`, hoặc `GET /admin/v1/users`. Người cuối cùng của mỗi tenant bị **tắt** (để thử trường hợp tài khoản bị khoá).

Để người dùng có thẻ của sản phẩm với giấy phép/vai trò: đăng nhập `admin@acme.test` → Người dùng → chọn người → Giấy phép
(`drive.standard`) / Vai trò ứng dụng (`Drive.Admin`); thẻ kế tiếp mang `licenses` / `roles` (hợp đồng 5.3). Khoá một người ở cổng
→ sản phẩm nhận `user.disabled` trong vài giây (hợp đồng 7).

## 6. Kiểm nhanh

```sh
python scripts/dev-product-check.py bluedrive https://api.drive.blue.test "drive.read drive.write"
```

Kiểm discovery, thẻ client credentials ký bằng khoá của sản phẩm (`aud` = tài nguyên, đúng phạm vi), thẻ danh bạ gọi
`/internal/v1`, và việc tài nguyên không gắn với ứng dụng bị từ chối. Kết quả: `PRODUCT CHECK: PASS`. Chưa thêm dòng hosts thì đặt
`--resolve id.blue.test=127.0.0.1` làm tham số đầu. Đã chạy thật 2026-11-29: 7/7 PASS; từ một container trong `blueid-dev_bidnet`,
`curl --cacert blueid-dev-root.crt https://id.blue.test:54443/.well-known/openid-configuration` trả đúng issuer.

## 7. Sự cố thường gặp

| Hiện tượng | Nguyên nhân / cách sửa |
|---|---|
| Trình duyệt không mở được `id.blue.test` | Thiếu dòng hosts (mục 1), hoặc Caddy chưa chạy (`docker ps`) |
| `502` từ `https://id.blue.test:54443` | BlueID.Web/Api chưa chạy trên máy (`dev-run.sh web`, `api`) |
| Cổng trắng sau `npm run build` | Khởi động lại `dev-run.sh web` (nó đọc `index.html` của cổng lúc khởi động) |
| `invalid_client` | `kid`/khoá không khớp JWKS đã khai; `iss`/`sub` của assertion ≠ `clientId`; `aud` ≠ issuer; `typ` phải là `client-authentication+jwt` (hợp đồng 4) |
| `invalid_target` / `invalid_request` "not allowed to use the specified resource" | `resource` không phải tài nguyên của ứng dụng (hoặc `{issuer}/directory`) |
| Sản phẩm trong container: lỗi chứng chỉ hoặc không tới được | Chưa vào mạng `blueid-dev_bidnet` hoặc chưa tin `blueid-dev-root.crt` (mục 3) |
| `dotnet build` của BlueID báo tệp bị khoá | Dừng `dev-run.sh` trước (nó giữ `bin/`) |
