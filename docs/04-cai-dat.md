# 04 — Cài đặt và vận hành

## 1. Yêu cầu

- Một máy Linux có Docker Engine 24+ và Docker Compose v2 (mục tiêu hiệu năng của PROMPT 7 đo trên 8 nhân / 16 GB).
- Tên miền trỏ về máy (ví dụ `id.example.com`), cổng 80 và 443 mở (Caddy xin chứng chỉ ACME).
- Máy gửi thư SMTP (STARTTLS cổng 587) cho thư đặt lại mật khẩu, mã đăng nhập, thông báo an ninh.
  Thư bị nơi nhận trả lại chỉ hiện trong BlueID khi máy gửi thư báo về (`POST /internal/v1/mail/returns`, contract 1.82; BlueMail làm việc này).
  Máy gửi thư chạy trên cùng máy chủ sau NAT: tên công khai của nó thường không tới được từ container. Khi đó thêm
  `extra_hosts: ["smtp.example.com:host-gateway"]` cho `worker` (tiến trình gửi thư) trong tệp compose riêng của máy; vẫn dùng tên công khai để kiểm chứng chỉ.

## 2. Cài lần đầu

```sh
git clone https://github.com/minhhung19872002/BlueID && cd BlueID
docker build -f deploy/docker/blueid.Dockerfile -t blueid/server:<tag> .     # chạy hết phép thử portal trong lúc build
cp deploy/.env.example deploy/.env    # điền: BID_IMAGE_TAG=<tag>, BID_HOST, BID_DB_PASSWORD, BID_MASTER_KEY (openssl rand -base64 32),
                                      # BID_PLATFORM_*, SMTP. Giữ BID_MASTER_KEY ở kho bí mật riêng (docs/03).
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
```

- `web` chạy migration và dữ liệu khởi đầu (tenant nền tảng, quản trị viên nền tảng buộc đổi mật khẩu lần đầu); `api` đợi `web`
  khoẻ. Có nhiều bản sao `web` cùng khởi động: một bản làm, các bản khác đợi (khoá tư vấn, D27).
- `BID_SEED_DEV_OPERATOR` (người điều hành có mật khẩu mẫu cho chạy thử tự động, D58) chỉ có tác dụng ở `Development`; đừng đặt ở
  bản cài thật.
- `BID_SEED_DEV_EXCHANGE_RULES` (luật đổi thẻ của dev dùng chung, D71) cũng chỉ có tác dụng ở `Development`; ở bản cài thật đặt luật
  qua `PUT /admin/v1/platform/exchange-rules`.
- **Dữ liệu mẫu** (thử nghiệm, đào tạo): `BID_SEED_SAMPLE_DATA=true` và `BID_SEED_USER_PASSWORD=…` → tenant `bluemail.test` (en) và
  `acme.test` (vi) với người dùng nhiều nước, phòng ban, quản lý, một người bị khoá (`docs/00` D13).
- Kiểm: `python scripts/dev-smoke-login.py https://<BID_HOST>` (tài khoản mẫu) hoặc đăng nhập quản trị viên nền tảng.
- **Đăng nhập bằng chứng chỉ** (thẻ thông minh, chứng chỉ cài sẵn; từ 1.42, D117) — tuỳ chọn: đặt `BID_CERTAUTH_HOST` (một tên **riêng**, vd.
  `certauth.id.example.com`, DNS trỏ cùng máy) và `BID_CERTAUTH_PROXY_SECRET` (`openssl rand -hex 32`). Compose khi đó cho Caddy nạp
  `deploy/caddy/certauth-on.caddy`: site đó (và chỉ site đó) hỏi trình duyệt chứng chỉ máy khách rồi chuyển cho BlueID kèm bí mật; site chính
  luôn xoá hai tiêu đề này khỏi yêu cầu. Host riêng để trình duyệt không hỏi chứng chỉ ở mọi trang. Đứng sau proxy khác (không dùng Caddy của
  compose): proxy phải làm đúng như `certauth-on.caddy` — TLS hỏi chứng chỉ (không tự kiểm chuỗi), gửi DER base64 ở `X-BlueID-Client-Cert` và
  bí mật ở `X-BlueID-Certauth-Proxy`, ghi đè giá trị trình duyệt gửi, và xoá cả hai ở host chính. Không đặt thì cách đăng nhập này không có. CRL ở mạng
  nội bộ (AD CS thường vậy) chỉ tải được khi mạng đó nằm trong `BID_OUTBOUND_ALLOWED_NETWORKS` — không tải được thì đăng nhập bị từ chối.

## 3. Sẵn sàng cao

| Thành phần | Cách chạy | Ghi chú |
|---|---|---|
| `web`, `api` | hai bản có tên mỗi loại: `web-a`, `web-b`, `api-a`, `api-b` (thêm bản: chép một khối dịch vụ và thêm tên vào `to` trong `deploy/caddy/Caddyfile`) | Không giữ trạng thái trong bộ nhớ: phiên, khoá cookie (Data Protection), khoá ký đều ở CSDL; việc nền (thư, sự kiện, đăng xuất kênh sau, đẩy SCIM, xoay khoá, dọn dẹp) an toàn khi nhiều nút cùng chạy (`FOR UPDATE SKIP LOCKED` hoặc khoá tư vấn) |
| Caddy | một bản | Hỏi `/health/ready` của từng bản mỗi giây, chỉ gửi tới bản sẵn sàng, thử bản khác khi một bản hỏng (đệm thân ≤ 1 MB, tối đa 10 giây) |
| Đóng êm | `stop_grace_period: 30s` | Khi nhận SIGTERM nút báo `/health/ready` = không sẵn sàng, trả `Connection: close`, đợi `BID_SHUTDOWN_DRAIN_SECONDS` (5), rồi xử lý nốt yêu cầu đang dở (tối đa 25 giây). Đã thử thật: dừng/bật từng bản giữa lúc tải, 0 yêu cầu lỗi (`scripts/ha-check.py`) |
| PostgreSQL | một bản (compose) | Nhiều máy: PostgreSQL có bản sao (Patroni hoặc dịch vụ quản lý) — `BID_DB_HOST` trỏ vào địa chỉ ghi; ngoài phạm vi compose |

- **Worker** (dịch vụ `worker`, D30): giao sự kiện, đăng xuất kênh sau, thư, đẩy SCIM, xoá hẳn người đã xoá. Một bản là đủ; thêm bản cũng
  an toàn (hàng đợi `SKIP LOCKED`). Dừng worker thì việc chờ trong PostgreSQL và chạy tiếp khi nó lên lại; đăng nhập không bị ảnh hưởng.
- **Valkey** (`BID_VALKEY_PASSWORD`, `openssl rand -hex 32`): bộ đếm giới hạn tốc độ dùng chung giữa các bản web/api (D29). Mất Valkey thì
  mỗi bản tự giới hạn riêng và ghi cảnh báo `Valkey not reachable for rate limiting`; không có dữ liệu cần sao lưu.
- **Số kết nối CSDL**: mỗi bản web/api giữ tối đa `BID_DB_MAX_POOL` (50) kết nối; PostgreSQL phải nhận
  số bản × `BID_DB_MAX_POOL` + phần dư cho sao lưu (`BID_DB_MAX_CONNECTIONS`, mặc định 250 cho 4 bản). Thêm bản thì tăng cả hai
  (BUG-039: thiếu thì "too many clients" dưới tải).
- **PostgreSQL trên máy khác** (nhiều máy): bật TLS và kiểm chứng chỉ máy chủ bằng chuỗi kết nối đầy đủ thay cho `BID_DB_HOST`…:
  `BID_DB_CONNECTION=Host=db.internal;Database=blueid;Username=blueid;Password=…;SSL Mode=VerifyFull;Root Certificate=/run/secrets/db-ca.crt`
  (gắn tệp CA vào container). Trong compose một máy, PostgreSQL chỉ nằm trên mạng nội bộ của Docker.
- **Web/api trên máy khác Caddy** (D34): mTLS bằng CA nội bộ. Một lần: `sh scripts/ops/internal-tls.sh deploy/internal-tls`
  (chạy bằng root để `node.key` thuộc nhóm 10001 của image), cất `ca.key` ra ngoài; rồi
  `docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.internal-tls.yml --env-file deploy/.env up -d`. Các bản nghe
  8443 (bắt buộc chứng chỉ máy khách của CA nội bộ) và `127.0.0.1:8080` (kiểm sức khoẻ). Trên nhiều máy: chép `ca.crt`, `node.crt`,
  `node.key` vào mỗi máy chạy web/api, đặt `BID_INTERNAL_TLS_*` như trong tệp lớp phủ, và ghi địa chỉ các nút vào dòng `to` của
  `deploy/caddy/Caddyfile` (tên trong chứng chỉ là `blueid-node`, không phụ thuộc địa chỉ). Valkey trên máy khác: thêm `ssl=true` vào `BID_VALKEY`.
- Nâng cấp không gián đoạn: build image mới, `docker compose up -d` thay từng bản (migration chỉ **thêm**: không sửa migration đã
  phát hành, quy tắc dự án) — bản cũ và bản mới chạy chung được trong lúc thay.
- Theo dõi: `/health` (sống), `/health/ready` (CSDL + không đang đóng); nhật ký JSON (Serilog) ra stdout. Docker giữ tối đa 5 file 50 MB cho mỗi container
  (BUG-194); cần giữ lâu hơn thì chuyển nhật ký sang nơi khác.
- Tuỳ chọn khác trong `.env` (để trống = mặc định): `BID_DATA_REGIONS` (các vùng dữ liệu bản này phục vụ, cách nhau dấu phẩy, `default`),
  `BID_DNS_SERVERS` (máy chủ DNS `ip[:port]` để kiểm bản ghi TXT, mặc định theo hệ thống), `BID_INTERNAL_LIMIT_PER_MINUTE` (6000) và
  `BID_SIGNIN_IP_LIMIT_PER_MINUTE` (300, mỗi địa chỉ).
- `BID_ACCESS_RECHECK_SECONDS` (mặc định 300): chính sách truy cập có điều kiện được đánh giá lại cho trang BlueID của một phiên
  tối đa mỗi chừng ấy giây (BUG-054). Nhỏ hơn = áp nhanh hơn, thêm truy vấn mỗi yêu cầu.
- Mục tiêu 99,95 %: hai bản mỗi loại trên ít nhất hai máy (Swarm/Kubernetes với cùng image) và PostgreSQL có bản sao; một máy chỉ
  chống được lỗi tiến trình, không chống được lỗi máy.

## 4. Cập nhật, dọn dẹp

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env pull   # hoặc build image mới, đổi BID_IMAGE_TAG
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
docker image prune -f                                                      # mỗi lượt triển khai dọn image cũ (bài học 14)
```

Sau mỗi lượt triển khai kiểm chính thứ vừa đổi trên máy thật (bài học 13).

## 4b. Nâng phiên bản hợp đồng (có migration)

Migration của BlueID chỉ thêm (bảng, cột, chỉ mục mới; không đổi định dạng thẻ, khoá ký, issuer). Web chạy migration khi khởi động. Cách làm
đã chạy thử từ 1.21 (`7d9950b`) lên 1.35 trên bản thử có dữ liệu mẫu (2026-12-08): thẻ refresh cấp ở bản cũ vẫn dùng được sau khi nâng.

Diễn tập trên bản sao dữ liệu thật: worker của bản diễn tập **gửi thật** sự kiện, đăng xuất, đẩy SCIM, luồng nhật ký và thư, ký bằng đúng khoá và issuer
thật nên bên nhận sẽ tin. Trước khi bật, trỏ mọi tên miền nhận về `127.0.0.1` (`extra_hosts` cho web, api, worker; BUG-191), tắt đẩy SCIM và luồng nhật
ký trong CSDL bản sao, đặt `BID_SMTP_HOST=127.0.0.1`.

1. Trước: `python scripts/ops/upgrade-check.py https://<BID_HOST> --save before.json --client <id>=<redirect> …` (mọi client sản phẩm;
   `BID_CHECK_USER`/`BID_CHECK_PASSWORD` của một người thử không có MFA để đi hết đường đăng nhập + đổi mã + refresh). Ghi lại tag image đang chạy.
2. Sao lưu: `scripts/ops/backup.sh` + bản sao `deploy/.env` và tệp sản phẩm (`BID_PRODUCT_CLIENTS_FILE`) — `.env` có khoá chủ, để 600 trên máy.
3. Image mới build **ngoài máy chủ** (`docker build -f deploy/docker/blueid.Dockerfile`), `docker save | gzip`, chép lên, `docker load`.
4. Đổi `BID_IMAGE_TAG`, `docker compose … up -d --no-build --wait`. Biến mới của bản mới chỉ thêm vào `.env` sau bước này, từng việc một.
5. Sau: `upgrade-check.py … --compare before.json` (cùng issuer, mọi khoá ký cũ còn công bố, mọi client còn bắt đầu được, đăng nhập được), rồi
   một lượt đăng nhập qua từng sản phẩm.
6. Quay lui (khi bước 5 hỏng): dừng web/api/worker, `scripts/ops/restore.sh <postgres> <user> <tên CSDL mới> <bản sao>` (không bao giờ đè
   CSDL đang chạy), `BID_DB_NAME=<tên CSDL mới>`, `BID_IMAGE_TAG=<tag cũ>`, trả `.env`/tệp sản phẩm về bản sao, `up -d`, chạy lại bước 5.
   Dữ liệu ghi sau lúc sao lưu mất: làm trong giờ ít người dùng và giữ khoảng giữa bước 2 và 5 ngắn.

## 4a. Đổi tên miền (issuer)

Đổi `BID_HOST` (issuer `https://<BID_HOST>`) của một bản cài đặt đang có dữ liệu (D54):

1. Sao lưu (`scripts/ops/backup.sh`), trỏ DNS tên mới về máy, đổi `BID_HOST`, `docker compose … up -d`. Lúc khởi động BlueID đổi tên
   tài nguyên danh bạ thành `https://<tên mới>/directory` (nhật ký: `Resource … renamed to …`) cùng quyền của các ứng dụng.
2. **Mọi sản phẩm** đổi issuer/authority và tài nguyên danh bạ trong cấu hình của mình (thẻ cũ hỏng vì `iss` đổi; người dùng đăng nhập lại).
3. **Passkey** gắn với tên máy cũ (RP ID của WebAuthn) không dùng được nữa: người dùng đăng nhập bằng mật khẩu + mã rồi đăng ký lại;
   người chỉ có passkey cần quản trị viên đặt lại cách đăng nhập. Báo trước cho người dùng.
4. IdP liên kết (SAML/OIDC của tổ chức khách) và ứng dụng SAML bên thứ ba: cập nhật metadata/địa chỉ chuyển về của BlueID ở phía họ.
5. Kiểm: `python scripts/dev-smoke-login.py https://<tên mới>`, rồi một lượt đăng nhập qua từng sản phẩm.

## 5. Sao lưu

Xem `docs/03`: `scripts/ops/backup-rotate.sh` theo lịch, khoá chủ để riêng, phục hồi thử định kỳ (`scripts/ops/backup-restore-check.py`
cho dev).

## 6. Môi trường phát triển

`README.md` (mục Dev environment): compose dev (PostgreSQL, Valkey, Mailpit, Caddy với CA nội bộ, Keycloak đối chứng, OpenLDAP 10 000
người, bộ kiểm thử tuân thủ OpenID), `scripts/dev-run.sh web|api|sample`, các script kiểm thật `scripts/dev-*-check.py`.

## 7. Thêm người vận hành nền tảng

Lúc cài đặt chỉ có một người vận hành (`BID_PLATFORM_ADMIN_UPN`). Nên có hai: một người quên mật khẩu hoặc mất điện thoại thì người kia đặt lại giúp.
Vai trò này không gán được qua cổng hay API (D77, D160), chỉ bằng lệnh trên máy chủ:

```sh
docker compose -f deploy/docker-compose.yml --env-file deploy/.env exec web-a blueid add-operator ten@ten-mien-nen-tang "Họ và Tên"
```

- Người **chưa có**: được tạo trong tổ chức nền tảng. Mật khẩu tạm hiện một lần ở màn hình lệnh, không vào nhật ký; lần đăng nhập đầu phải đổi.
  Tên đăng nhập phải thuộc một tên miền đã xác minh của tổ chức nền tảng.
- Người **đã có** trong tổ chức nền tảng và đang hoạt động: nhận vai trò, giữ mật khẩu cũ (không cần ghi họ tên).
- Người của tổ chức khác, người đang bị khoá, tên miền lạ: từ chối, không đổi gì (mã thoát 1).
- Nhật ký kiểm toán ghi người thực hiện là `server command add-operator`.
- Bớt một người vận hành: cổng, trang Tổ chức của tổ chức nền tảng → *Vai trò quản trị* → *Gỡ*. Người cuối cùng không gỡ, khoá hay xoá được.
