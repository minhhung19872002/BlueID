# 09 — Giấy phép thành phần (Component licences)

Mọi gói NuGet/npm và image phải có ở đây trước khi dùng (từ Phase 1 có phép thử đối chiếu `Directory.Packages.props`).

## Chạy thật

| Thành phần | Phiên bản | Giấy phép | Dùng cho |
|---|---|---|---|
| PostgreSQL (image `postgres:16.16-alpine`) | 16.16 | PostgreSQL License | CSDL |
| Valkey (image `valkey/valkey:8.1.12-alpine3.24`) | 8.1.12 | BSD-3-Clause | Đệm, giới hạn tốc độ |
| Caddy (image `caddy:2.10.2-alpine`) | 2.10.2 | Apache-2.0 | TLS, reverse proxy |

## Chỉ trong dev / kiểm thử (không nằm trong image chạy thật)

| Thành phần | Phiên bản | Giấy phép | Dùng cho |
|---|---|---|---|
| OpenID Foundation conformance suite | release-v5.3.4 | MIT | Đối chứng tuân thủ OIDC |
| MongoDB (image `mongo:6.0.13`) | 6.0.13 | SSPL-1.0 | CSDL riêng của bộ kiểm thử tuân thủ (chạy nguyên bản, không phân phối) |
| Keycloak | 26.4.7 | Apache-2.0 | IdP SAML/OIDC đối chứng |
| osixia/openldap (OpenLDAP) | 1.5.0 | MIT (image) / OpenLDAP Public License | Thư mục khách cho Connect |
| Mailpit | 1.30.0 | MIT | Máy nhận thư dev |
| CoreDNS (image `coredns/coredns:1.12.1`) | 1.12.1 | Apache-2.0 | Máy chủ DNS thật trong phép thử tích hợp (xác minh tên miền bằng TXT) |
| HashiCorp Vault (image `hashicorp/vault:1.18.3`) | 1.18.3 | BUSL-1.1 | Vault thật trong phép thử khoá chủ (D48) — chỉ chạy thử, không phân phối. Bản triển khai dùng Vault hay OpenBao (MPL-2.0, cùng API) của người vận hành; BlueID chỉ nói HTTP API, không kèm mã của Vault |

## NuGet (`Directory.Packages.props`)

| Gói | Phiên bản | Giấy phép | Dùng cho |
|---|---|---|---|
| Microsoft.EntityFrameworkCore | 10.0.16 | MIT | ORM |
| Microsoft.EntityFrameworkCore.Design | 10.0.16 | MIT | Migrations (design time only) |
| Microsoft.EntityFrameworkCore.Relational | 10.0.16 | MIT | ORM |
| Npgsql.EntityFrameworkCore.PostgreSQL | 10.0.4 | PostgreSQL | PostgreSQL provider |
| EFCore.NamingConventions | 10.0.1 | Apache-2.0 | snake_case names |
| Microsoft.AspNetCore.DataProtection.EntityFrameworkCore | 10.0.16 | MIT | Data Protection key ring in PostgreSQL |
| MediatR | 12.5.0 | Apache-2.0 | Application features (12.5.0 = last Apache-2.0) |
| FluentValidation | 12.2.0 | Apache-2.0 | Validation |
| FluentValidation.DependencyInjectionExtensions | 12.2.0 | Apache-2.0 | Validation DI |
| Serilog.AspNetCore | 10.0.0 | Apache-2.0 | JSON logs |
| StackExchange.Redis | 3.4.35 | MIT | Máy khách Valkey: giới hạn tốc độ dùng chung giữa các bản web/api (docs/00 D29) |
| Swashbuckle.AspNetCore | 10.3.1 | MIT | OpenAPI |
| OpenIddict.AspNetCore | 7.9.0 | Apache-2.0 | Lõi máy chủ OAuth 2.0 / OIDC (đặc tả mục 1) |
| OpenIddict.EntityFrameworkCore | 7.9.0 | Apache-2.0 | Lưu ứng dụng, uỷ quyền, thẻ của OpenIddict (schema `oauth`) |
| Microsoft.AspNetCore.Authentication.OpenIdConnect | 10.0.16 | MIT | Chỉ ứng dụng mẫu `samples/SampleProduct` (máy khách OIDC) |
| Microsoft.AspNetCore.Authentication.JwtBearer | 10.0.16 | MIT | Gói tích hợp `BlueID.AspNetCore` (kiểm access token ở sản phẩm; từ Phase 5) |
| DnsClient | 1.8.0 | Apache-2.0 | Tra bản ghi TXT khi xác minh tên miền (.NET không có API TXT); không phụ thuộc gói nào trên net8+ (Phase 4, docs/00 D18) |
| System.DirectoryServices.Protocols | 10.0.16 | MIT | BlueID Connect đọc LDAP/AD và kiểm mật khẩu chuyển tiếp bằng bind (Phase 10, docs/00 D25) |
| Microsoft.Extensions.Hosting | 10.0.16 | MIT | Cấu hình và ghi nhật ký của BlueID Connect (Phase 10) |
| Microsoft.Extensions.Hosting.WindowsServices | 10.0.16 | MIT | BlueID Connect chạy như Windows service (vòng đời SCM, Event Log) — docs/00 D50 |
| Microsoft.Extensions.Hosting.Systemd | 10.0.16 | MIT | BlueID Connect chạy như unit systemd (`Type=notify`, nhật ký journald) — docs/00 D50 |
| Microsoft.IdentityModel.JsonWebTokens | 8.23.0 | MIT | BlueID Connect ký yêu cầu và giải mã JWE chuyển tiếp; trước đã có gián tiếp qua JwtBearer/OpenIddict (Phase 10) |
| Microsoft.Bcl.Cryptography | 10.0.16 | MIT | Không dùng trực tiếp: gói gián tiếp của Microsoft.IdentityModel.Tokens (bản 10.0.2), ghim lên bản vá CVE-2026-128145 bằng transitive pinning (2026-12-12) |
| Net.Codecrete.QrCodeGenerator | 3.2.1 | MIT | Mã QR (SVG) khi đăng ký ứng dụng xác thực TOTP; không phụ thuộc gói nào (Phase 3, docs/00 D17) |
| Microsoft.NET.Test.Sdk | 18.12.0 | MIT | Tests |
| xunit | 2.9.3 | Apache-2.0 | Tests |
| xunit.runner.visualstudio | 3.1.5 | Apache-2.0 | Tests |
| FluentAssertions | 7.2.0 | Apache-2.0 | Tests (7.2.0 = last Apache-2.0) |
| Testcontainers.PostgreSql | 4.17.0 | MIT | Integration tests |
| Microsoft.AspNetCore.Mvc.Testing | 10.0.16 | MIT | Integration tests |

## Dữ liệu đóng gói

| Thành phần | Phiên bản | Giấy phép | Dùng cho |
|---|---|---|---|
| SecLists `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` (Daniel Miessler và cộng sự; dữ liệu NCSC) | bản `master` tải ngày 2026-11-28 | MIT | Danh sách mật khẩu phổ biến/đã lộ, lọc ≥ 8 ký tự, chữ thường NFC, thêm vài mật khẩu tiếng Việt phổ biến → `src/BlueID.Infrastructure/Security/Data/common-passwords.txt.gz` (46 505 mục) |

## npm (`web/package.json`, cổng tài khoản/quản trị)

| Gói | Phiên bản | Giấy phép | Dùng cho |
|---|---|---|---|
| @tanstack/react-query | 5.108.3 | MIT | Chạy trong trình duyệt |
| antd | 5.29.3 | MIT | Chạy trong trình duyệt |
| i18next | 27.2.4 | MIT | Chạy trong trình duyệt |
| react | 18.3.1 | MIT | Chạy trong trình duyệt |
| react-dom | 18.3.1 | MIT | Chạy trong trình duyệt |
| react-i18next | 18.0.3 | MIT | Chạy trong trình duyệt |
| react-router-dom | 7.18.7 | MIT | Chạy trong trình duyệt |
| @types/node | 24.19.2 | MIT | Chỉ khi build/kiểm thử |
| @types/react | 18.3.31 | MIT | Chỉ khi build/kiểm thử |
| @types/react-dom | 18.3.7 | MIT | Chỉ khi build/kiểm thử |
| @vitejs/plugin-react | 6.3.0 | MIT | Chỉ khi build/kiểm thử |
| axe-core | 4.14.1 | MPL-2.0 | Chỉ khi kiểm tiếp cận (`scripts/dev-a11y-check.py` nạp vào trình duyệt kiểm); không vào bản build |
| jsdom | 31.0.1 | MIT | Chỉ khi build/kiểm thử |
| typescript | 5.9.3 | Apache-2.0 | Chỉ khi build/kiểm thử |
| vite | 8.3.8 | MIT | Chỉ khi build/kiểm thử |
| vitest | 5.1.1 | MIT | Chỉ khi build/kiểm thử |

## npm (`clients/js/package.json`, gói `@blueid/client`)

Gói chạy trong trình duyệt **không phụ thuộc** gói nào; dưới đây chỉ là công cụ build/kiểm thử (cùng phiên bản với `web/`).

| Gói | Phiên bản | Giấy phép | Dùng cho |
|---|---|---|---|
| @types/node | 24.19.2 | MIT | Chỉ khi build/kiểm thử `clients/js` |
| typescript | 5.9.3 | Apache-2.0 | Chỉ khi build/kiểm thử `clients/js` |
| vite | 8.3.8 | MIT | Chỉ khi build/kiểm thử `clients/js` |
| vitest | 5.1.1 | MIT | Chỉ khi build/kiểm thử `clients/js` |
