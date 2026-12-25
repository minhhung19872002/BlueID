# 03 — Sao lưu, phục hồi và khoá

Tài liệu vận hành cho người trực hệ thống. Mọi lệnh dưới đây đã được chạy thật (bằng chứng ở cuối).

## 1. Thứ cần giữ

| Thứ | Ở đâu | Mất thì sao |
|---|---|---|
| CSDL PostgreSQL | volume `pgdata` | Mất toàn bộ danh bạ, phiên, khoá ký (đã mã hoá), nhật ký |
| **Khoá chủ** `BID_MASTER_KEY` | biến môi trường (file `.env` của người vận hành, kho bí mật), **hoặc** HashiCorp Vault / OpenBao (mục 4a, D48) — **không** nằm trong CSDL hay bản sao lưu | Không đọc được khoá ký, bí mật TOTP, bí mật máy khách IdP khách, token đẩy SCIM, chứng chỉ ký SAML, khoá cookie (mục 5) |
| Cấu hình `.env` | máy chủ | Dựng lại được từ `deploy/.env.example` nếu còn khoá chủ và mật khẩu CSDL |
| Chứng chỉ TLS | volume `caddydata` | Caddy tự xin lại (ACME) |

Khoá chủ và bản sao lưu CSDL **phải ở hai nơi khác nhau**: ai có cả hai thì có mọi bí mật.

## 2. Sao lưu

```sh
scripts/ops/backup.sh <postgres-container> <db-user> <db-name> <thư-mục>
# ví dụ: scripts/ops/backup.sh blueid-postgres-1 blueid blueid /srv/backups
```

- `pg_dump` định dạng custom (nén, phục hồi chọn lọc được), không kèm chủ sở hữu/quyền (phục hồi được vào máy khác).
- Ngay sau khi ghi, `pg_restore` đọc lại bản sao tới dòng cuối; bản bị cụt thì ghi lại, tối đa ba lần, vẫn cụt thì lệnh báo lỗi (BUG-210).
- Kèm tệp `.sha256`.
- **Lịch**: `scripts/ops/backup-rotate.sh` (cùng tham số) sao lưu một lần rồi dọn bản cũ: giữ mọi bản trong 48 giờ, bản mới nhất mỗi ngày
  trong 35 ngày, mỗi tháng trong 12 tháng. Bản mới hỏng thì không xoá gì. Đặt vào cron, mỗi giờ:
  `17 * * * * sh ~/BlueID/scripts/ops/backup-rotate.sh blueid-postgres-1 blueid blueid ~/backups/blueid/scheduled >> ~/backups/blueid/scheduled.log 2>&1`
  Không cần dừng BlueID (`pg_dump` đọc một ảnh chụp nhất quán). Kiểm script: `sh scripts/ops/backup-rotate-check.sh <container> <user> <db>`.
- Cổng quản trị cảnh báo người điều hành nền tảng khi chưa có bản sao lưu nào hoặc bản gần nhất quá 26 giờ (`BID_BACKUP_LATE_HOURS`; 0 = tắt, khi sao lưu bằng công cụ khác).
- Lịch này giữ bản sao **trên cùng máy chủ**: hỏng ổ đĩa thì mất cả hai. Phải chép thêm ra máy khác: mục 2a.
- Mục tiêu: **RPO ≤ 1 giờ** với lịch trên; muốn nhỏ hơn thì bật lưu trữ WAL liên tục của PostgreSQL (ngoài phạm vi bản này).

## 2a. Bản sao mã hoá ở máy khác (D162)

`scripts/ops/backup-offsite.sh` mã hoá bản sao lưu mới nhất rồi gửi tới một máy khác qua SSH, hoặc chép vào một thư mục đã gắn (NAS). Máy chủ
chỉ giữ khoá công khai: máy chủ và nơi cất đều không đọc được bản sao. Cần OpenSSL 3 ở máy chủ và máy của người giữ khoá.

1. **Trên máy của người giữ khoá** (không phải máy chủ): `sh scripts/ops/backup-offsite.sh keys <thư-mục-mới>`. Lệnh hỏi một mật khẩu cho khoá riêng.
   Cất `backup-private.pem` và mật khẩu ở hai nơi an toàn: **mất khoá này thì không mở được bản sao nào**. Chép `backup-certificate.pem` lên máy chủ.
2. **Trên máy cất bản sao**: tạo một người dùng riêng và một thư mục của người đó, chép script vào, rồi thêm khoá SSH của máy chủ vào
   `~/.ssh/authorized_keys` với lệnh bắt buộc:
   `restrict,command="sh /home/keeper/backup-offsite.sh receive /srv/blueid" ssh-ed25519 AAAA…`
   Khoá đó chỉ **thêm** được bản sao mới; không đọc, ghi đè hay xoá được, kể cả khi máy chủ bị chiếm.
3. **Cron trên máy chủ**, sau lịch sao lưu mỗi giờ:
   `27 * * * * BID_BACKUP_DB="blueid-postgres-1 blueid blueid" BID_BACKUP_SSH="ssh -i $HOME/.ssh/blueid-offsite -o BatchMode=yes" sh ~/BlueID/scripts/ops/backup-offsite.sh send ~/backups/blueid/scheduled ~/backup-certificate.pem ssh:keeper@may-khac >> ~/backups/blueid/offsite.log 2>&1`

- **Khôi phục**: chép tệp `.dump.cms` về máy của người giữ khoá, `sh scripts/ops/backup-offsite.sh open <tệp> <backup-private.pem> <thư-mục>`, rồi
  `restore.sh` với tệp `.dump` vừa mở. Làm thử một lần ngay sau khi đặt lịch, và mỗi quý.
- **Khoá chủ không nằm trong bản sao**: cất riêng, nếu không bản sao phục hồi được nhưng các bí mật bên trong thì không (mục 5).
- Script không xoá bản sao cũ; máy cất tự dọn theo lịch của nó.
- Có `BID_BACKUP_DB` thì cổng quản trị biết bản sao nào đã tới nơi và cảnh báo người điều hành khi bản mới nhất ở đó quá 26 giờ. Lệnh lỗi thì trả mã khác 0 và
  ghi vào `offsite.log`.
- Kiểm script (không cần máy chủ): `sh scripts/ops/backup-offsite-check.sh`.

## 3. Phục hồi

Luôn phục hồi vào **CSDL mới**, không đè lên CSDL đang chạy:

```sh
scripts/ops/restore.sh <postgres-container> <db-user> <tên-csdl-mới> <tệp.dump>
```

Rồi trỏ BlueID vào CSDL mới (`BID_DB_NAME`), **cùng khoá chủ** lúc sao lưu, khởi động `web` trước (nó chạy migration nếu bản
sao lưu cũ hơn mã — một nút một lúc nhờ khoá tư vấn), rồi `api`. Kiểm:

1. `GET /health/ready` của mọi nút trả 200.
2. `/.well-known/jwks.json` công bố các khoá như trước (thẻ đang lưu hành vẫn kiểm được).
3. Đăng nhập một tài khoản thật, gọi `/me/v1`.

Script cũng đẩy số thứ tự sự kiện và thay đổi vượt lên (`after-restore.sql`, D150), để sản phẩm không bỏ qua sự kiện mới và mã delta cấp
sau lúc sao lưu nhận 410. Đừng phục hồi bằng `pg_restore` tay mà bỏ bước này.

Sau khi đổi sang bản phục hồi, mọi thay đổi **sau** lúc sao lưu đã mất. Phải làm lại, theo thứ tự:

1. **Khoá lại** người đã bị khoá, hạ quyền hay thu phiên trong khoảng đó: ở bản phục hồi họ lại hoạt động, và phiên đã bị thu lại dùng được.
2. Xoá lại người đã bị xoá hẳn theo yêu cầu trong khoảng đó.
3. Báo các sản phẩm đồng bộ delta lại từ đầu (không token): sản phẩm có thể đã nhận sự kiện của những thay đổi bị mất.

Người đăng nhập sau lúc sao lưu phải đăng nhập lại.

**Mục tiêu RTO** (một máy, CSDL vài GB): ≤ 30 phút — phần lớn là chép tệp và `pg_restore`.

## 4. Khoá ký và xoay khoá

- Khoá ký OIDC (RS256, ES256) nằm ở `keys.signing_keys`, khoá riêng mã hoá bằng khoá chủ (mục đích `signing-keys`).
- Xoay tự động: khoá kế tiếp được tạo và **công bố ≥ 48 giờ trước khi dùng**, dùng 90 ngày, còn trong JWKS tới khi mọi thẻ nó ký
  đã hết hạn. Một nút một lúc (khoá tư vấn).
- Xoay ngay (lộ khoá): Quản trị nền tảng → Vận hành → Xoay khoá (chỉ khi khoá kế tiếp đã công bố đủ 48 giờ; nếu không, sản phẩm
  đang lưu JWKS sẽ từ chối thẻ mới). Sau khi xoay vì lộ khoá: đặt `Retired` cho khoá cũ và yêu cầu sản phẩm tải lại JWKS.
- Chứng chỉ ký SAML của từng tenant (ứng dụng doanh nghiệp): 3 năm; xoay ở trang Ứng dụng doanh nghiệp, chứng chỉ cũ còn trong
  metadata 30 ngày — báo các ứng dụng SAML nạp lại metadata trong thời gian đó.
- Chứng chỉ TLS nội bộ Caddy ↔ web/api (D34, khi bật): 825 ngày. Gia hạn: chạy lại `scripts/ops/internal-tls.sh <thư mục>` (giữ `ca.key`
  cũ trong thư mục đó thì CA giữ nguyên, chỉ cấp lại `node.*`, `caddy.*`), rồi khởi động lại **từng bản** web/api (Caddy bỏ qua bản đang
  khởi động) và cuối cùng Caddy. Lộ `ca.key` hoặc khoá của một nút: xoá cả thư mục, tạo CA mới, thay tệp trên mọi máy rồi khởi động lại —
  không có danh sách thu hồi, chứng chỉ của CA cũ hết tác dụng khi không còn ai tin CA đó. Ghi lịch gia hạn trước ngày hết hạn
  (`openssl x509 -enddate -noout -in node.crt`).

## 4a. Khoá chủ trong Vault (D48)

Thay vì đặt khoá chủ vào biến môi trường, để Vault (hoặc OpenBao — cùng API) giữ: BlueID chỉ có **bản đã bọc** bằng khoá Transit
(không xuất được, không rời Vault) và một AppRole **chỉ được gỡ bọc**. Lúc khởi động BlueID đăng nhập AppRole, nhờ Transit gỡ bọc,
thu hồi token của mình; mỗi lần gỡ có trong nhật ký kiểm toán của Vault; gỡ AppRole là lần khởi động sau không có khoá.

1. Một lần, với token người vận hành (`VAULT_ADDR`, `VAULT_TOKEN` trong biến môi trường):
   `python scripts/ops/vault-master-key.py setup` → in `BID_VAULT_ADDR`, `BID_VAULT_TRANSIT_KEY`, `BID_VAULT_ROLE_ID`, `BID_VAULT_SECRET_ID`.
2. Bọc **khoá đang dùng** (không phải khoá mới — dữ liệu đã mã hoá vẫn đọc được): `BID_MASTER_KEY=… python scripts/ops/vault-master-key.py wrap`
   → `BID_MASTER_KEY_WRAPPED=vault:v1:…`.
3. Trong `.env` của bản triển khai: thêm các dòng trên, **xoá** `BID_MASTER_KEY` (đặt cả hai → BlueID không khởi động). Vault riêng
   tư: `BID_VAULT_CA_FILE` (gắn tệp CA vào container). Địa chỉ Vault phải `https` (http chỉ tới địa chỉ loopback).
4. Kiểm: `python scripts/ops/vault-master-key.py check` (gỡ bằng AppRole như BlueID, không in khoá); khởi động lại `web`, `api`, `worker`.

Vault chưa mở (sealed) hay chưa chạy: BlueID chờ tối đa khoảng 60 giây rồi dừng với lý do; Vault từ chối (sai secret, mất quyền): dừng
ngay. **Bản sao khoá chủ vẫn phải giữ** (mục 5): mất khoá Transit của Vault mà không có bản sao khoá chủ cũng là mất khoá chủ. Đổi
`BID_VAULT_SECRET_ID` định kỳ: tạo secret mới (`setup` chạy lại an toàn, in secret mới), cập nhật `.env`, khởi động lại, huỷ secret cũ.

## 5. Mất khoá chủ

Khoá chủ không thể lấy lại từ CSDL. Nếu mất (và không có bản nào ở kho bí mật):

1. **Đặt khoá chủ mới** (`openssl rand -base64 32`) vào `.env`; khởi động lại. BlueID không giải mã được dữ liệu cũ nên:
2. **Khoá ký**: đánh dấu mọi khoá cũ `RETIRED` (`UPDATE keys.signing_keys SET status = 'RETIRED'`), khởi động lại — BlueID tạo
   khoá mới và dùng ngay. Mọi thẻ cũ mất hiệu lực; mọi phiên cũ phải đăng nhập lại. Báo sản phẩm tải lại JWKS.
3. **Khoá cookie** (Data Protection): xoá các dòng của `auth.data_protection_keys`; cookie phiên và mã tạm (đặt lại mật khẩu, PAR) cũ hết hiệu lực.
4. **TOTP**: bí mật không đọc được → đặt lại MFA cho mọi người dùng TOTP (Quản trị → Người dùng → Đặt lại MFA, hoặc theo lô); passkey
   (WebAuthn) **không** bị ảnh hưởng (khoá công khai không mã hoá).
5. **Bí mật máy khách IdP khách (OIDC)**, **token đẩy SCIM**, **chứng chỉ ký SAML**: nhập lại bí mật/token; xoay chứng chỉ SAML và
   gửi metadata mới cho các ứng dụng.
6. Mật khẩu người dùng **không** bị ảnh hưởng (băm PBKDF2, không mã hoá bằng khoá chủ).

Phòng ngừa: giữ khoá chủ ở hai kho bí mật độc lập, kiểm định kỳ rằng bản lưu khớp (so dấu vân tay `sha256` của khoá, không in khoá).

## 6. Bằng chứng (2026-11-29)

`python scripts/ops/backup-restore-check.py` trên CSDL dev (10 179 người, 68 nhóm, 1 039 phiên): sao lưu → `pg_restore --list` →
phục hồi vào CSDL mới (kiểm SHA-256) → số người/nhóm/phiên giống hệt → một BlueID thứ hai (web 5190, api 5191) khởi động trên bản
phục hồi với cùng khoá chủ, công bố đúng 4 khoá ký đã sao lưu, người mẫu đăng nhập và gọi API (`dev-smoke-login.py`): **6/6 PASS**.
