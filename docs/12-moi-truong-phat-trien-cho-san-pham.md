# 12 — Bật BlueID cho môi trường phát triển của sản phẩm khác

Dành cho người phát triển BlueMail, BlueChat, BlueDrive, BlueSite… cần một BlueID chạy trên máy mình để đăng nhập, lấy thẻ, nhận
sự kiện. Hợp đồng là `docs/05`; gói và mẫu BFF ở `docs/11`. Mọi tên miền, mật khẩu dưới đây chỉ dùng cho dev (`deploy/.env.dev`).

## 1. Cần có

- Docker Desktop (hoặc Docker Engine) với Compose v2; .NET SDK **10.0.405** (`global.json`); Node 22 (cổng quản trị); Python 3.10+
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
   | BlueChat | `https://api.chat.blue.test` | `chat.read`, `chat.write`; (1.26) `channel.read`, `channel.messages.read`, `channel.messages.send`, `team.manage`, `meetings.readwrite`, `meetings.artifacts.read`, `presence.read` | `chat.standard` | `Chat.Admin`, `Chat.ComplianceReader`; (1.26, cho ứng dụng) `Chat.Messages.Read.All`, `Chat.Create.All`, `Channel.Messages.Read.All`, `Team.Read.All`, `Team.Manage.All`, `Meetings.ReadWrite.All`, `Presence.Read.All`, `Chat.Bot` |
   | BlueDrive + BlueSite (1.19: một tài nguyên) | `https://api.drive.blue.test` | `drive.read`, `drive.write`, `site.read`, `site.write`, `site.manage` | `drive.standard`, `site.standard` | `Drive.Admin`, `Site.Admin`, `Site.Read.All`, `Site.ReadWrite.All`, `Lists.ReadWrite.All` |
   | BlueOffice (1.26) | `https://api.office.blue.test` | `office.read`, `office.write` | `office.standard` | `Office.Admin` |
   | BlueAdmin (1.22) | `https://api.admin.blue.test` | `admin.center` | — | — (dùng `bid_admin_roles`; 1.23: `admin.read`/`admin.readwrite` ở `{issuer}/directory` cho `/admin/v1`, và `mail.admin`, `chat.admin`, `drive.admin`, (1.26) `office.admin`, `AdminCenter.Read` ở tài nguyên sản phẩm — chỉ ứng dụng BlueAdmin, docs/05 mục 3.5) |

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

   **Ứng dụng desktop và di động của sản phẩm** (hợp đồng 1.19, mục 3.1; D43): thêm mục `"type": "public"` vào cùng tệp — không
   khoá, không bí mật; BlueID bắt PKCE `S256`, chỉ cho mã + refresh tới tài nguyên của sản phẩm:

   ```json
   [
     { "clientId": "bluedrive", "name": "BlueDrive", "resource": "https://api.drive.blue.test", "jwksFile": "bluedrive.jwks.json",
       "redirectUris": ["http://localhost:5200/signin-oidc"], "publicClientRefreshTokenDays": 60 },
     { "type": "public", "clientId": "bluedrive-desktop", "name": "BlueDrive cho máy tính", "resource": "https://api.drive.blue.test",
       "redirectUris": ["http://127.0.0.1/oauth/callback"] },
     { "type": "public", "clientId": "bluedrive-mobile", "name": "BlueDrive cho điện thoại", "resource": "https://api.drive.blue.test",
       "redirectUris": ["vn.bluestar.bluedrive:/oauth", "https://drive.blue.test/app/oauth"] }
   ]
   ```

   - (1.31) Công cụ dòng lệnh: `{ "type": "public", "clientId": "blueadmin-cli", "name": "BlueAdmin CLI", "resource": "<BID_RESOURCE_ADMIN>",
     "deviceCode": true }` — grant device code, không cần `redirectUris` (docs/05 mục 3.1, 3.5).
   - Desktop: mở một cổng ngẫu nhiên trên `127.0.0.1` lúc đăng nhập, gửi `redirect_uri=http://127.0.0.1:{cổng}/oauth/callback`
     (cổng tuỳ ý, phần còn lại đúng như đã khai; `localhost` không được nhận — RFC 8252 mục 8.3), mở trình duyệt hệ thống tới
     `/connect/authorize`, đổi mã ở `/connect/token` với `client_id` và `code_verifier` (không `client_assertion`).
   - Di động: scheme riêng dạng tên miền đảo (phải có dấu chấm) hoặc liên kết `https` của ứng dụng (App Links/Universal Links).
   - Máy khách công khai không khai được `jwks`, `eventEndpoint`, `backchannelLogoutUri`, thời hạn thẻ; thời hạn refresh của
     chúng là `publicClientRefreshTokenDays` trên mục bí mật của sản phẩm (không có thì như `refreshTokenDays`).

   **Tình trạng tenant ở dev** (hợp đồng 7.7): identifier `https://api.drive.blue.test` không trỏ tới máy dev, nên khai thêm trên mục
   bí mật của sản phẩm `"tenantStatusBaseUrl": "http://localhost:5200"` — BlueID hỏi `http://localhost:5200/blueid/tenants/{tid}/status`
   (JWT vẫn có `aud` = identifier).

   **Danh bạ của từng tenant** (hợp đồng 3.4): ứng dụng sản phẩm xin thẻ client credentials với `tenant=<tid>`,
   `resource=https://id.blue.test:54443/directory`, `scope=directory.read.all directory.delta`; danh sách tenant có gói của sản phẩm:
   `GET /internal/v1/tenants` (phạm vi `internal.tenants.read`). BlueID dev cấp sẵn gói mọi SKU cho `bluemail.test` và `acme.test`
   (`BID_SEED_SAMPLE_LICENSES=true`, giấy phép gán cho nhóm toàn công ty) nên hai tenant này dùng được ngay; DB dev cũ được cấp ở lần
   khởi động `web` kế tiếp nếu tenant chưa có gói nào.

4. **Khởi động lại** `sh scripts/dev-run.sh web` (nó tự thêm `BID_PRODUCT_CLIENTS_FILE` khi tệp có mặt). Ứng dụng có: code + PKCE,
   refresh, client credentials, token exchange; phạm vi OIDC, phạm vi của tài nguyên mình, `directory.read`, `directory.read.all`,
   `directory.delta`, `events.poll`, `internal.*`.

   **Đổi thẻ sang sản phẩm khác** cần luật nền tảng (hợp đồng mục 9). Trên dev, luật dùng chung nằm trong `BID_SEED_DEV_EXCHANGE_RULES`
   của `deploy/.env.dev` (D71; hiện có BlueMail → BlueDrive `drive.write`), tạo một lần mỗi cặp ở lần khởi động `web` kế tiếp. Cần thêm
   cặp nào thì nhờ phiên BlueID; luật dev không bao giờ tự sang môi trường thật.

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
| `e2e-operator@blue.test` | Tenant nền tảng | Người điều hành nền tảng **cho chạy thử tự động** (B-21, D58): mật khẩu mẫu chung, không bắt đổi; tạo ở lần khởi động `dev-run.sh web` kế tiếp (`BID_SEED_DEV_OPERATOR`, chỉ Development). Đừng đổi mật khẩu của nó |

Mỗi tenant mẫu có một đơn vị tổ chức và một nhóm bảo mật cho mỗi phòng ban, nhóm lồng "Toàn công ty"/"Everyone" và một nhóm động theo
phòng ban (nhóm: chỉ có ở CSDL seed sau 2026-11-30; CSDL dev cũ giữ dữ liệu cũ — `down -v` để seed lại). **Đơn vị tổ chức** (từ 2026-12-06): tenant mẫu chưa có đơn vị nào được bù ở lần khởi động `dev-run.sh web` kế tiếp, không cần `down -v` — gốc là tên tổ chức, mỗi phòng ban một đơn vị con, người mẫu vào đơn vị phòng ban của mình (sự kiện `org_unit.created`, `user.updated`); tenant đã có đơn vị nào thì giữ nguyên. Những người còn lại của mỗi tenant có tên sinh ngẫu nhiên (cố định giữa các lần seed): xem ở cổng quản trị → Người dùng khi đăng
nhập `admin@…`, hoặc `GET /admin/v1/users`. Người cuối cùng của mỗi tenant bị **tắt** (để thử trường hợp tài khoản bị khoá).

**Nhóm phân phối, khách, passkey mẫu** (2026-12-14, BUG-138; bù ở lần khởi động `dev-run.sh web` kế tiếp, không cần `down -v`): mỗi tenant mẫu có
nhóm phân phối `newsletter@<tên miền>` ("Newsletter"/"Bản tin", 5 người đầu theo tên đăng nhập) và một **khách** đã nhận lời mời bằng tài khoản ở
tenant mẫu kia (`acme.test` mời `aarav.kim@bluemail.test`, `bluemail.test` mời `agnieszka.tupou@acme.test`). **Chỉ ở Development**: `passkey.sample@bluemail.test`
(Pat Passkey) **không có mật khẩu**, đăng nhập bằng passkey mẫu. Khoá P-256 của passkey: số bí mật `d = SHA-256("blueid-sample-passkey-v1/key")`, mã
thông tin xác thực = 16 byte đầu của `SHA-256("blueid-sample-passkey-v1/credential")`, user handle = id của người đó (16 byte big-endian) — nạp vào trình
xác thực ảo của Chrome (CDP `WebAuthn.addCredential`, `rpId` = `id.blue.test`, `isResidentCredential: true`) để thử đăng nhập bằng passkey. Khoá này công khai:
BlueID không bao giờ tạo người này ngoài Development, kể cả khi `BID_SEED_SAMPLE_DATA=true`.

**Gói và giấy phép mẫu** (hợp đồng 1.19, `BID_SEED_SAMPLE_LICENSES=true` trong `deploy/.env.dev`): hai tenant mẫu có gói **đang hiệu
lực, 1000 ghế, không hết hạn** cho mọi SKU đã đăng ký (`mail.standard`, `mail.premium`, `chat.standard`, `drive.standard`,
`site.standard`, (1.26) `office.standard` — chỉ SKU của các `BID_RESOURCE_*` đang bật; thêm `sample.standard` khi ứng dụng mẫu bật), và 11 người dưới đây có
sẵn giấy phép **`mail.standard`, `chat.standard`, `drive.standard`, `site.standard`, `office.standard`** (cùng `sample.standard`; không `mail.premium`). Luật chọn: quản trị viên, rồi 10 người đầu theo tên đăng nhập trong số người
tạo sẵn ở tên miền của tenant (không tính người đồng bộ LDAP `doitac.test` hay khách). CSDL dev đang có cũng được cấp ở lần khởi động
`sh scripts/dev-run.sh web` kế tiếp — **không cần `down -v`**: mỗi lần khởi động BlueID chỉ **điền phần còn thiếu** (SKU chưa có gói thì
tạo gói; gói đã có — kể cả số ghế bạn đặt — giữ nguyên; người mẫu thiếu giấy phép thì gán).

| Tenant | Người có giấy phép mẫu |
|---|---|
| `acme.test` | `admin@acme.test`, `agnieszka.tupou@acme.test`, `ana.ivanova@acme.test`, `ana.nguyen@acme.test`, `ana.sharma@acme.test`, `ana.wang@acme.test`, `aroha.muller@acme.test`, `aroha.nguyen@acme.test`, `bjorn.lindqvist@acme.test`, `bjorn.sato@acme.test`, `chloe.le@acme.test` |
| `bluemail.test` | `admin@bluemail.test`, `aarav.kim@bluemail.test`, `ahmet.ivanova@bluemail.test`, `ahmet.okafor@bluemail.test`, `amara.ivanova@bluemail.test`, `amara.ngata@bluemail.test`, `dmitri.garcia@bluemail.test`, `dmitri.haddad@bluemail.test`, `elif.sharma@bluemail.test`, `emma.smith@bluemail.test`, `fatima.garcia@bluemail.test` |

Gán thêm: đăng nhập `admin@acme.test` → Người dùng → chọn người → Giấy phép / Vai trò ứng dụng (`Drive.Admin`); hoặc bằng API
`POST /directory/v1/users/{id}/licenses` `{ "sku": "drive.standard" }` (hợp đồng 8.4, thẻ uỷ quyền `directory.readwrite` của quản trị
viên tenant). Thẻ kế tiếp mang `lic` / `roles` (hợp đồng 5.3). Khoá một người ở cổng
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
