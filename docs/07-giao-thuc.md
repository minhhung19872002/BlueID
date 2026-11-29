# 07 — Giao thức và đặc tả (Protocol coverage)

Mỗi dòng: chuẩn, phase làm, trạng thái, bằng chứng. Trạng thái: ⬜ chưa làm · 🟨 đang làm · ✅ đã làm, có bằng chứng.

| Chuẩn | Phase | Trạng thái | Bằng chứng |
|---|---|---|---|
| OAuth 2.0 (RFC 6749), Bearer (RFC 6750) | 2 | ✅ | `Phase2Tests`, `Phase2NegativeTests`; bộ kiểm thử OpenID |
| PKCE (RFC 7636), `S256` bắt buộc | 2 | ✅ | `Missing_pkce_…`, `Plain_pkce_is_refused`, `Wrong_code_verifier_is_refused`; ngoại lệ D14 |
| Refresh token xoay vòng, phát hiện dùng lại | 2 | ✅ | `Refresh_token_reuse_…`, `Parallel_refresh_…` (BUG-010) |
| Client Credentials | 2 | ✅ | `Client_credentials_gives_an_application_token` |
| `private_key_jwt` (RFC 7523) | 2 | ✅ | `Private_key_jwt_works_…` (`typ: client-authentication+jwt`, `jti` một lần) |
| Resource Indicators (RFC 8707) | 2 | ✅ | `Resource_rules_of_the_contract` |
| JWT access token (RFC 9068) | 2 | ✅ | `Code_flow_with_pkce_…`, `Product_api_accepts_only_its_own_good_tokens` |
| Introspection (RFC 7662), Revocation (RFC 7009) | 2 | ✅ | `Code_reuse_…` (introspect), `Userinfo_answers_401_…` (revoke) |
| OAuth AS Metadata (RFC 8414) | 2 | ✅ | `Discovery_lists_only_…`; Config OP |
| OIDC Core 1.0, Discovery 1.0 | 2 | ✅ | Bộ kiểm thử OpenID: Basic OP, Config OP, Form Post OP (bảng dưới) |
| OIDC RP-Initiated Logout 1.0 | 2 | ✅ | Bộ kiểm thử OpenID (bảng dưới); `Logout_redirects_only_with_a_valid_id_token_hint` |
| OIDC Back-Channel Logout 1.0 | 2 | ✅ | Bộ kiểm thử OpenID (bảng dưới); `Sign_out_reaches_the_product_over_the_back_channel` |
| OAuth 2.0 Form Post Response Mode | 2 | ✅ | Bộ kiểm thử OpenID: Form Post OP |
| AMR values (RFC 8176) | 3 | ✅ | `Amr_and_acr_follow_rfc8176_and_the_contract`; session `amr` trong `Totp_enrolment_…`, `Passkey_registers_…`; `acr_values`: `Acr_values_mfa_steps_up_…` |
| TOTP (RFC 6238), HOTP (RFC 4226) | 3 | ✅ | Vector phụ lục B RFC 6238 (SHA-1/256/512) và phụ lục D RFC 4226: `TotpTests`; một lần dùng: `Same_code_used_twice_in_parallel_has_exactly_one_winner` |
| WebAuthn Level 2/3, CBOR (RFC 8949), COSE (RFC 9052/9053) | 3 | ✅ | **Trình xác thực ảo của Chrome**: `scripts/dev-webauthn-check.py` PASS 9/9; `CborTests` (RFC 8949 phụ lục A), `WebAuthnVerifierTests`, `Passkey_registers_and_signs_in_…`. ES256, RS256; EdDSA chưa (D17) |
| SET (RFC 8417), Push (RFC 8935), Poll (RFC 8936), Subject Identifiers (RFC 9493, định dạng `opaque`) | 5 | ✅ | `Phase5Tests` (P5-01…05): bên nhận là `BlueID.AspNetCore` thật trong ứng dụng mẫu; `typ secevent+jwt`, không `exp`, một sự kiện mỗi SET, lỗi `err` của RFC 8935 2.3, `ack`/`setErrs` của RFC 8936 |
| Thách thức lại `insufficient_claims` + tham số `claims` (OIDC Core 5.5) | 5 | ✅ | P5-01, P5-10, `RevocationTests`, `clients/js` |
| Device Authorization (RFC 8628) | 6 | ✅ | P6-04 `Device_flow_…` |
| Token Exchange (RFC 8693) | 6 | ✅ | P6-01…03 (`act` theo §4.1, `issued_token_type`) |
| PAR (RFC 9126) | 6 | ✅ | P6-05; trình duyệt thật qua PAR: `scripts/dev-events-check.py` (BUG-025) |
| OAuth for Native Apps (RFC 8252) | 2 → 6 | ✅ | Scheme riêng khớp chính xác; cổng loopback tuỳ ý trên `127.0.0.1`/`[::1]` (§7.3), không cho `localhost` (§8.3): P6-06 |
| SAML 2.0 SP (Web Browser SSO, Redirect + POST binding) | 9 | ✅ | AuthnRequest HTTP-Redirect (deflate), Response HTTP-POST, metadata SP/IdP: Keycloak 26.4 thật `scripts/dev-federation-check.py`; mẫu XSW1–8 và các lỗi cổ điển: `SamlTests`; P9-02…04 |
| OpenID Connect RP (BlueID là máy khách của IdP khách) | 9 | ✅ | Discovery, mã + PKCE S256, kiểm id token (OIDC Core 3.1.3.7): Keycloak thật; P9-05 |
| SCIM 2.0 (RFC 7643, 7644) | 10 | ✅ | Máy khách độc lập scim2-tester 0.6.6: 161 PASSED, 0 WARNING, 20 FAILED thuộc khác biệt có chủ đích (D25); kiểu Entra/Okta: P10-02…04; BlueID Connect với OpenLDAP 10 000 người: P10-08 |
| LDAP v3 (RFC 4511), Simple Paged Results (RFC 2696), lọc (RFC 4515) | 10 | ✅ | BlueID Connect đọc OpenLDAP dev 10 000 người, bind kiểm mật khẩu: P10-08 |
| SAML 2.0 IdP (Web Browser SSO: AuthnRequest Redirect/POST, Response POST, metadata) | 11 | ✅ | Keycloak 26.4 thật làm SP: `scripts/dev-saml-idp-check.py`; phản hồi qua bộ kiểm SP chịu XSW: P11-01, P11-02 |
| SCIM 2.0 phía máy khách (đẩy tới ứng dụng) | 11 | ✅ | P11-04 (tạo, nhận lại theo `userName`, PUT, `active=false`) |
| IDNA2008 / UTS #46 (A-label, `IdnMapping` trên ICU), địa chỉ UTF-8 (RFC 6531), Unicode NFC | 1 | ✅ | `IdentifierTests` (đối chứng Punycode với bộ mã hoá của Python) |
| UTS #39 (đồng hình), cảnh báo tên miền trộn hệ chữ | 4 | ✅ | `ConfusableTests`, `Look_alike_names_and_mixed_script_domains_are_refused` (ghi sót ở Phase 4) |
| Deprecation (RFC 9745), Sunset (RFC 8594) | khi cần | ⬜ | |

**Không hỗ trợ (có phép thử khẳng định bị từ chối):** implicit, hybrid trả thẻ ở front-channel, ROPC.

## Bộ kiểm thử tuân thủ OpenID (Phase 2, 2026-11-25)

`registry.gitlab.com/openid/conformance-suite:release-v5.3.4`, máy khách tĩnh (`client_secret_basic`), BlueID dev qua Caddy
`https://id.blue.test:54443`. Chạy lại: `sh scripts/conformance/run.sh` → `python scripts/conformance/summary.py <plan>`.

| Hồ sơ | Kế hoạch | Kết quả |
|---|---|---|
| Basic OP | `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]` | 21 PASSED · 5 REVIEW · 5 WARNING · 4 SKIPPED · **0 FAILED** |
| Config OP | `oidcc-config-certification-test-plan` | 1 PASSED · **0 FAILED** |
| Form Post OP | `oidcc-formpost-basic-certification-test-plan[…]` | 21 PASSED · 5 REVIEW · 5 WARNING · 4 SKIPPED · **0 FAILED** |
| RP-Initiated Logout | `oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]` | 3 PASSED · 8 REVIEW · **0 FAILED** |
| Back-Channel Logout | `oidcc-backchannel-rp-initiated-logout-certification-test-plan[…]` | 2 PASSED · **0 FAILED** |

**REVIEW** = bài đạt về máy, cần người xem ảnh chụp do bộ kiểm thử lưu (trang đăng nhập lại cho `prompt=login`/`max_age=1`;
trang lỗi của BlueID cho redirect URI sai, thiếu `response_type`, `post_logout_redirect_uri` sai; trang "đã đăng xuất" khi
không có `id_token_hint` hợp lệ). Đây là cách chứng nhận OpenID vận hành; ảnh nộp kèm khi chứng nhận chính thức.

**WARNING** (có chủ ý, không sửa):

| Bài | Cảnh báo | Lý do |
|---|---|---|
| `oidcc-server` (và các bài dùng luồng chuẩn) | id_token có claim không xin: `tid`, `acct`, `ver`, `oi_au_id`, `oi_tkn_id` | `tid`/`acct`/`ver` là hợp đồng docs/05 5.3 (sản phẩm cần biết tenant ngay từ id_token); `oi_*` là của OpenIddict (docs/05 ghi rõ không được dựa vào) |
| `oidcc-scope-email`, `oidcc-alternate-happy-flow` | `email` có trong id_token | Hợp đồng 1.0 đặt hồ sơ vào id_token khi phạm vi cho phép; bỏ đi là thay đổi phá vỡ. OIDC Core 5.4 cho phép |
| `oidcc-scope-profile` | userinfo thiếu một số claim chuẩn của `profile` (`nickname`, `picture`, `website`, `gender`, `birthdate`…) | BlueID không lưu các thuộc tính đó (đặc tả mục 4) |
| `oidcc-claims-essential` | Không có `name` khi xin qua tham số `claims` | Tham số `claims` không hỗ trợ (`claims_parameter_supported: false`); `name` có qua phạm vi `profile` |

Các cảnh báo và bỏ qua dưới đây được khai trong `tests/interop/conformance-expected-warnings.json` / `-skips.json`: CI chạy đủ
5 hồ sơ mỗi lần đẩy lên `main` và đỏ khi có bất kỳ failure nào, cảnh báo/bỏ qua mới, hoặc một mục đã khai không còn xảy ra.

**SKIPPED**: `oidcc-scope-address`, `oidcc-scope-phone`, `oidcc-scope-all` (BlueID không có phạm vi `address`/`phone`),
`oidcc-unsigned-request-object-…` (BlueID trả `request_not_supported` — được phép, OIDC Core 6.1).

Lỗi BlueID mà bộ kiểm thử tìm ra và đã sửa: BUG-012 … BUG-017 (docs/08).

Chạy lại 2026-11-29 (Phase 5, sau khi đổi trang `form_post` và thêm tham số `claims`): kết quả giống hệt bảng trên ở cả 5 hồ
sơ, **0 FAILED**. Bộ kiểm thử không áp CSP, nên không thấy BUG-024; bằng chứng cho trình duyệt thật là `scripts/dev-events-check.py`.

**Chạy lại sau Phase 3 (2026-11-28)**, luồng đăng nhập có MFA và `acr_values`: Basic OP 21 PASSED · 5 REVIEW · 5 WARNING ·
4 SKIPPED · **0 FAILED**; Form Post OP như vậy; Config OP 1 PASSED; RP-Initiated Logout 3 PASSED · 8 REVIEW; Back-Channel
Logout 2 PASSED — cảnh báo và bài bỏ qua đúng danh sách có chủ ý ở trên. Lượt đầu trượt
`oidcc-ensure-request-with-acr-values-succeeds` (BUG-019, đã sửa).

**Chạy lại sau Phase 4 (2026-11-28)**, thẻ có thêm `roles`/`lic`/`groups` theo tài nguyên: Basic OP và Form Post OP 21 PASSED ·
5 REVIEW · 5 WARNING · 4 SKIPPED · **0 FAILED**; Config OP 1 PASSED; RP-Initiated Logout 3 PASSED · 8 REVIEW; Back-Channel
Logout 2 PASSED.

Chạy lại 2026-11-29 (Phase 6: Device Authorization, Token Exchange, ES256, loopback, `bid_tenant`): Basic OP, Form Post OP,
RP-Initiated Logout, Back-Channel Logout giống bảng trên, **0 FAILED**; Config OP có một cảnh báo trường discovery lạ
(BUG-027), đã sửa và chạy lại: PASSED.

Chạy lại 2026-11-29 (Phase 7: bí mật máy khách có hạn, thương hiệu trang đăng nhập): 5 hồ sơ như bảng trên, **0 FAILED**.

Chạy lại 2026-11-29 (Phase 8: truy cập có điều kiện ở authorize và làm mới thẻ): 5 hồ sơ như bảng trên, **0 FAILED**.
