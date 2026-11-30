# 06 — Kịch bản kiểm thử (Test scenarios)

Trạng thái: ✅ đạt · ❌ không đạt · ⏭️ bỏ qua có lý do.

## Phase 0 — Hạ tầng dev

Chạy: `sh scripts/dev-phase0-check.sh` (dev stack đã `up`).

| Mã | Kịch bản | Mong đợi | Kết quả (2026-11-25) | |
|---|---|---|---|---|
| P0-01 | PostgreSQL | 16.x, có `citext`, `pg_trgm` | `16:citext,pg_trgm` | ✅ |
| P0-02 | Valkey | `PONG` | Như mong đợi | ✅ |
| P0-03 | Máy nhận thư | Thư gửi SMTP (tiêu đề tiếng Việt) tìm thấy qua API | Như mong đợi | ✅ |
| P0-04 | Keycloak OIDC | Discovery realm `doitac`, issuer `http://idp.doitac.test:54080/realms/doitac` | Như mong đợi | ✅ |
| P0-05 | Keycloak SAML | Metadata có `IDPSSODescriptor` | Như mong đợi | ✅ |
| P0-06 | OpenLDAP | 10 000 người, 8 nhóm | Như mong đợi | ✅ |
| P0-07 | Caddy | TLS `id.blue.test:54443` (502 khi BlueID chưa chạy) | 502 | ✅ |
| P0-08 | Tên trong mạng | `id.blue.test` → 10.78.0.20 từ container bộ kiểm thử | Như mong đợi | ✅ |
| P0-09 | Bộ kiểm thử OpenID | API trả 200; có đủ 5 kế hoạch của đặc tả mục 7 | Như mong đợi | ✅ |

## Phase 1 — Nền móng

Chạy: `dotnet test BlueID.slnx` (cần Docker; portal đã build: `cd web && npm run build`), `cd web && npx vitest run`,
`python scripts/dev-smoke-login.py [base-url]`.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P1-01 | Đăng nhập mật khẩu | Trang 2 bước → cookie phiên → `/me/v1` trả người dùng | `Password_sign_in_gives_a_session_the_api_accepts`; smoke | ✅ |
| P1-02 | Không lộ tài khoản | Sai mật khẩu và không có tài khoản: cùng thông báo, cùng HTML, không cookie | `Wrong_password_and_unknown_user_get_the_same_answer` | ✅ |
| P1-03 | Khoá tài khoản | Không đăng nhập được; phiên đang mở bị từ chối ngay; outbox `user.created`, `user.disabled` thứ tự 1, 2 | `Disabled_user_cannot_sign_in_and_loses_open_sessions_at_once` | ✅ |
| P1-04 | **Chéo tenant** | Đọc/sửa/khoá/thu hồi phiên người tenant khác → 404; danh sách không có; tạo người trong tên miền tenant khác → 422; khách hàng không vào API nền tảng | `Another_tenant_is_invisible_on_every_admin_endpoint` | ✅ |
| P1-05 | Quyền và CSRF | Người không có vai trò quản trị → 403; ghi thiếu `X-BlueID-CSRF` → 403; múi giờ sai → 400 có `field` | `User_without_admin_role_is_forbidden_and_writes_need_the_csrf_header` | ✅ |
| P1-06 | Đồng thời | 3 yêu cầu song song thật cùng tên đăng nhập (khác hoa thường) → đúng 1 thành công | `Three_truly_parallel_creations_of_one_sign_in_name_give_exactly_one_user` | ✅ |
| P1-07 | Dò mật khẩu | 6 lần sai song song đều được đếm; IP dò bị khoá mềm; chủ tài khoản ở IP khác vẫn vào | `Parallel_wrong_passwords_are_all_counted` | ✅ |
| P1-08 | Buộc đổi mật khẩu | Không có cookie trước khi đổi | `Required_password_change_gives_no_session_until_done` | ✅ |
| P1-09 | Nhật ký kiểm toán | Chuỗi băm hợp lệ; sửa một dòng bị phát hiện đúng dòng | `Audit_chain_verifies…`, `Tampering_with_an_audit_row_is_detected` | ✅ |
| P1-10 | Cửa vào | U+0000 trong query → 400; trong JSON bị bỏ | `Nul_characters_are_refused_at_the_door` | ✅ |
| P1-11 | Canh quyền | Mọi action API có `[RequirePermission]`/`[SelfGuarded]` | `Every_api_endpoint_states_its_guard` | ✅ |
| P1-12 | Migration | Mọi lớp có `[Migration]`; model không lệch migration | `Every_migration_class…`, `The_model_has_no_pending_changes…` | ✅ |
| P1-13 | Bộ lọc tenant đóng | Chưa đặt tenant → 0 dòng | `Tenant_filter_is_closed_when_no_tenant_is_set` | ✅ |
| P1-14 | Tiêu đề bảo mật, tiếng Việt | CSP, X-Frame-Options; trang `vi` không mã hoá thực thể | `Pages_send_strict_security_headers_and_answer_in_vietnamese` (BUG-003) | ✅ |
| P1-15 | Chuyển hướng mở | `ReturnUrl` ngoài bị bỏ | `Open_redirects_from_the_sign_in_page_are_refused` | ✅ |
| P1-16 | CSP portal | Nonce mới mỗi phản hồi, khớp CSP, không `unsafe-inline` | `Portal_index_carries_a_fresh_style_nonce_matching_its_csp` (BUG-005) | ✅ |
| P1-17 | Băm mật khẩu, IDNA, NFC | Tiền tố thuật toán, băm lại khi số vòng thấp, chuỗi hỏng không ném lỗi; Punycode khớp bộ mã hoá của Python | `PasswordHasherTests`, `IdentifierTests` | ✅ |
| P1-18 | Dịch | en/vi đủ khoá (máy chủ và portal, mọi cấp); mọi mã lỗi trong mã có câu dịch | `LocalisationTests`, `format.test.ts` | ✅ |
| P1-19 | Giấy phép | Mọi gói NuGet/npm có trong docs/09 | `LicenceListTests` | ✅ |
| P1-20 | Giờ của người dùng | Ngày giờ theo múi giờ và 12/24 giờ của người dùng | `format.test.ts` | ✅ |
| P1-21 | Giao diện | 1366×768 và 375×812: không cuộn ngang; tương phản header (BUG-007) | Ảnh chụp Playwright 2026-11-25 | ✅ |
| P1-22 | Triển khai thật | Image + compose production qua Caddy HTTPS: smoke PASS, HSTS, cookie `__Host-` | `dev-smoke-login.py https://localhost:58443` | ✅ |

## Phase 2 — Lõi OAuth/OIDC

Chạy: `dotnet test BlueID.slnx`; bộ kiểm thử tuân thủ: `sh scripts/conformance/run.sh` (dev compose + `scripts/dev-run.sh web`),
tóm tắt `python scripts/conformance/summary.py <plan-id>`.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P2-01 | Discovery | Chỉ `code`; PKCE chỉ `S256`; grant code/refresh/client credentials; có `backchannel_logout_supported`; RFC 8414 cùng nội dung; JWKS có khoá ACTIVE + NEXT | `Discovery_lists_only_what_the_contract_allows` | ✅ |
| P2-02 | Luồng code + PKCE | Access token `at+jwt`, RS256, `kid` ACTIVE, đúng một `aud`, claims đúng hợp đồng (không thừa), id token cùng `sid`, userinfo | `Code_flow_with_pkce_gives_contract_tokens_for_one_resource` | ✅ |
| P2-03 | Client credentials | `idtyp=app`, không refresh token | `Client_credentials_gives_an_application_token` | ✅ |
| P2-04 | Implicit, hybrid | `unsupported_response_type`, không thẻ trong redirect (5 dạng) | `Implicit_and_hybrid_are_refused` | ✅ |
| P2-05 | ROPC | `unsupported_grant_type` | `Password_grant_is_refused` | ✅ |
| P2-06 | Thiếu PKCE / PKCE `plain` | `invalid_request`, kể cả máy khách bí mật | `Missing_pkce_…`, `Plain_pkce_is_refused` | ✅ |
| P2-07 | Redirect URI lệch một ký tự (5 dạng) | Không bao giờ chuyển tới URI lạ; trang lỗi của BlueID | `Redirect_uri_one_character_off_never_redirects` | ✅ |
| P2-08 | Dùng lại mã | `invalid_grant`, thẻ đã cấp từ mã bị thu hồi | `Code_reuse_is_refused_and_revokes_what_it_gave` | ✅ |
| P2-09 | Dùng lại refresh token | Cả chuỗi bị thu hồi | `Refresh_token_reuse_revokes_the_whole_chain` | ✅ |
| P2-10 | Đổi refresh token song song | Đúng một bên thắng (BUG-010) | `Parallel_refresh_with_one_token_has_exactly_one_winner` | ✅ |
| P2-11 | Luật resource | Thiếu resource → `invalid_target`; scope tài nguyên khác → `invalid_scope`; hai resource → `invalid_target`; resource ngoài quyền client bị từ chối | `Resource_rules_of_the_contract` | ✅ |
| P2-12 | Xác thực máy khách | `client_secret_post` bị từ chối khi chưa đăng ký (D16); sai bí mật | `Client_secret_post_and_wrong_secrets_are_refused` | ✅ |
| P2-13 | `private_key_jwt` | Khoá đúng được; khoá lạ bị từ chối; assertion dùng lại bị từ chối (BUG-011) | `Private_key_jwt_works_and_a_foreign_key_does_not` | ✅ |
| P2-14 | Sản phẩm kiểm thẻ (ứng dụng mẫu) | Thẻ đúng 200; sai `aud`, hết hạn, sai `typ`, khoá lạ, `alg: none`, RS256→HS256 → 401 | `Product_api_accepts_only_its_own_good_tokens` | ✅ |
| P2-15 | Request object | `request_not_supported` về client, theo `response_mode` của yêu cầu (BUG-014) | `Request_object_is_refused_back_to_the_client` | ✅ |
| P2-16 | Userinfo | Không thẻ / thẻ rác / thẻ đã thu hồi → 401, không bao giờ chuyển hướng (BUG-015) | `Userinfo_answers_401_never_a_redirect` | ✅ |
| P2-17 | Đồng ý | Ứng dụng bên thứ ba: `prompt=none` → `consent_required`; trang đồng ý hiện tên ứng dụng và quyền; đồng ý được nhớ | `Third_party_app_asks_for_consent_once` | ✅ |
| P2-18 | `prompt` | `prompt=none` khi chưa đăng nhập → `login_required`; `prompt=login` buộc đăng nhập lại, chuyển `login_hint`; dấu `bid_reauth` giả hoặc dùng lại không lách được (BUG-009) | `Prompt_none_without_session_and_prompt_login_with_session` | ✅ |
| P2-19 | Đăng xuất kênh sau | Đăng xuất ở BlueID → ứng dụng mẫu nhận logout token hợp lệ và ngắt phiên của nó | `Sign_out_reaches_the_product_over_the_back_channel` | ✅ |
| P2-20 | Đăng xuất do ứng dụng khởi tạo | Chỉ chuyển hướng với `id_token_hint` hợp lệ (BUG-016) | `Logout_redirects_only_with_a_valid_id_token_hint` | ✅ |
| P2-21 | Giao logout token | 4xx dừng ngay; đổi URI huỷ hàng chờ (BUG-017) | `Refused_or_outdated_logout_deliveries_stop` | ✅ |
| P2-22 | Khoá tài khoản | Refresh bị từ chối; sự kiện `user.disabled` trong outbox | `Disabling_a_user_stops_refresh_and_tells_the_product` | ✅ |
| P2-23 | Trần 90 ngày | Refresh từ chối khi phiên đăng nhập quá 90 ngày | `Refresh_stops_after_ninety_days_from_sign_in` | ✅ |
| P2-24 | Xoay khoá | Thẻ mới ký bằng khoá mới ngay; khoá cũ vẫn trong JWKS; không khởi động lại | `Key_rotation_reaches_tokens_and_jwks_without_a_restart` | ✅ |
| P2-25 | D14 | Không tạo được máy khách miễn PKCE ngoài chế độ tuân thủ; máy khách mang cờ bị tắt khi khởi động | `Conformance_exemption_cannot_exist_outside_conformance_mode` | ✅ |
| P2-26 | Khoá chủ, khoá Data Protection | Mã hoá theo mục đích, phát hiện sửa; khoá cookie không còn ở dạng rõ | `MasterKeyTests` | ✅ |
| P2-27 | **Bộ kiểm thử tuân thủ OpenID** (5 hồ sơ) | Không bài nào FAILED; cảnh báo/REVIEW có lý do ghi trong docs/07 | `scripts/conformance/run.sh` | xem docs/07 |

## Phase 3 — Xác thực nhiều lớp, mật khẩu, chống dò

Chạy: `dotnet test BlueID.slnx`; trình duyệt thật: `python scripts/dev-webauthn-check.py` (dev compose, `scripts/dev-run.sh web`
và `api`, portal đã build).

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P3-01 | TOTP | Vector RFC 6238/4226; lệch ±1 bước; QR `otpauth://`; mã sai không đăng ký; đăng ký → 10 mã khôi phục, sự kiện `credentials_changed` (`mfa_added`), thư thông báo | `TotpTests`, `Totp_enrolment_then_sign_in_needs_the_code_and_each_code_works_once` | ✅ |
| P3-02 | Bước hai sau mật khẩu | Chưa có cookie sau mật khẩu; mã đúng → phiên `amr` = pwd, otp, mfa; nhật ký `mfa_used`; cùng mã lần hai bị từ chối | Như trên | ✅ |
| P3-03 | Một lần dùng, song song | Cùng mã TOTP 4 yêu cầu song song → đúng 1; cùng mã khôi phục → đúng 1 (không phân biệt hoa thường) | `Same_code_used_twice_in_parallel_has_exactly_one_winner` | ✅ |
| P3-04 | Thử sai bước hai | Sau nhiều mã sai: "quá nhiều lần thử", cả mã khôi phục đúng cũng phải đợi | `Wrong_codes_slow_the_account_down_and_recovery_codes_finish_the_sign_in` | ✅ |
| P3-05 | WebAuthn phía máy chủ | Đăng ký/khẳng định đúng (ES256, RS256, none, packed tự chứng, packed x5c); sai origin (cả cổng), challenge, type, crossOrigin, RP ID, UP, UV, BE/BS, chữ ký, byte thừa, khoá yếu/ngoài đường cong → từ chối đúng lý do | `WebAuthnVerifierTests`, `CborTests` | ✅ |
| P3-06 | Passkey | Đăng ký qua API; state dùng lại → 422; credential trùng → 409; đăng nhập không mật khẩu (`amr` hwk, user, mfa; `acr` phr); phát lại, bộ đếm lùi, user handle sai → từ chối; passkey làm bước hai | `Passkey_registers_and_signs_in_without_a_password_and_replays_are_refused` | ✅ |
| P3-07 | **Trình xác thực ảo của Chrome** | Portal thêm passkey; đăng nhập chỉ bằng passkey; bước hai; bộ đếm tăng; thư thật qua SMTP (Mailpit); 375 px không cuộn ngang | `scripts/dev-webauthn-check.py` PASS 9/9 (2026-11-28) | ✅ |
| P3-08 | Chính sách bắt buộc MFA | Mật khẩu → trang đăng ký (QR); xác nhận → mã khôi phục hiện một lần → phiên; "nhớ thiết bị 7 ngày" có tác dụng; tắt nhớ → hỏi lại ngay | `Required_mfa_makes_people_enrol_right_after_the_password` | ✅ |
| P3-09 | Mã qua thư | Bị cấm khi chính sách tắt (403); bật → đăng ký bằng mã trong thư, đăng nhập bằng mã mới; tắt lại → không còn tính | `Email_codes_only_when_the_tenant_allows_them` | ✅ |
| P3-10 | Quên mật khẩu | Có/không có tài khoản: cùng HTML, ≥ 400 ms; liên kết trong thư; mật khẩu phổ biến bị từ chối mà liên kết còn dùng được; đặt xong mọi phiên mất, thư thông báo, sự kiện; liên kết dùng lần hai vô hiệu | `Self_service_reset_hides_accounts_uses_single_links_and_ends_every_session` | ✅ |
| P3-11 | Đặt lại khi có authenticator | Bỏ qua bước TOTP không đổi được; qua TOTP → đổi được | `Reset_for_someone_with_an_authenticator_also_needs_the_authenticator` | ✅ |
| P3-12 | Chính sách mật khẩu | Độ dài theo ký tự hiển thị; danh sách lộ (kể cả hậu tố số); tên; loại ký tự; giá trị ngoài khoảng → 400; tối thiểu 16 có tác dụng ngay; lịch sử; quá tuổi → buộc đổi | `PasswordRuleTests`, `Password_policy_is_read_at_once_and_history_is_kept` | ✅ |
| P3-13 | Chống dò | IP sai trên 10 tài khoản → mật khẩu đúng cần thử thách thêm (mã thư); IP khác bình thường; 23 lần sai song song từ 23 IP → thiết bị lạ phải đợi, thiết bị của chủ vẫn vào | `Mass_guessing_from_one_ip_brings_an_extra_challenge_and_strangers_cannot_lock_the_owner_out` | ✅ |
| P3-14 | Thông báo, đăng nhập gần đây | Không thư ở lần đăng nhập đầu; trình duyệt mới → thư (giờ theo múi giờ); trình duyệt cũ → không; phiên cũ không đổi được phương thức (`recent_sign_in_required`) | `New_devices_send_a_notice_and_sign_in_method_changes_need_a_recent_sign_in` | ✅ |
| P3-15 | `acr_values` (hợp đồng 1.2) | Discovery có 1fa/mfa/phr; phiên 1fa + `acr_values=mfa` → đăng nhập lại `acr=mfa`; thẻ có `acr` mfa và `amr` pwd, otp, mfa; người chưa có MFA → đăng ký | `Discovery_lists_the_three_assurance_levels_of_contract_1_2`, `Acr_values_mfa_steps_up_a_password_session_and_the_token_tells_the_truth` | ✅ |
| P3-16 | Dịch, giấy phép | Khoá en/vi khớp (máy chủ và portal); mọi mã lỗi có câu; gói mới có trong docs/09 | `LocalisationTests`, `format.test.ts`, `LicenceListTests` | ✅ |

## Phase 4 — Danh bạ

Chạy: `dotnet test BlueID.slnx` (Docker: PostgreSQL và CoreDNS), `cd web && npx vitest run`.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P4-01 | Tên miền | Thêm chưa xác minh không chặn tenant khác; TXT sai → 422; TXT đúng (DNS thật) → xác minh, sự kiện; tenant khác không xác minh được nữa (409); đang dùng → không xoá | `Domain_is_verified_by_its_txt_record_and_then_belongs_to_one_tenant_only` | ✅ |
| P4-02 | Đổi tên, bí danh | Tên cũ thành bí danh, đăng nhập bằng tên mới; bí danh ngoài tên miền đã xác minh → 422; địa chỉ duy nhất toàn hệ thống → 409 | `Rename_keeps_the_old_address_as_an_alias_and_addresses_stay_unique` | ✅ |
| P4-03 | Xoá mềm / khôi phục / xoá hẳn | Phiên mất ngay; địa chỉ giữ chỗ; khôi phục; xoá hẳn → sự kiện `permanent: true`, địa chỉ được giải phóng; tự xoá hẳn sau 30 ngày | `Soft_delete_restore_and_purge_follow_the_contract`, `People_deleted_more_than_thirty_days_ago_are_purged` | ✅ |
| P4-04 | Quản lý | Không vòng; `directReports`, `manager` (cả `upn:`) | `Managers_cannot_loop_and_direct_reports_follow` | ✅ |
| P4-05 | Nhóm lồng | Bắc cầu; vòng → 422; quá 5 cấp → 422; lồng A↔B song song → đúng một bên thắng | `Nested_groups_are_transitive_acyclic_and_limited_in_depth_even_in_parallel` | ✅ |
| P4-06 | Nhóm động | Theo thuộc tính (không phân biệt hoa thường), theo trạng thái; không sửa tay; sự kiện thành viên | `Dynamic_groups_follow_attributes_and_say_so_in_events` | ✅ |
| P4-07 | Giấy phép, ghế | 3 lượt gán song song cho 2 ghế → đúng 2; không giảm ghế dưới số dùng; sự kiện tới đúng sản phẩm; claim `lic` | `Licences_never_exceed_the_seats_bought_even_in_parallel_and_reach_the_token` | ✅ |
| P4-08 | Vai trò ứng dụng | Qua nhóm lồng → `roles`, `groups` trong thẻ của đúng tài nguyên, không lọt sang tài nguyên khác; vai trò lạ → 400 | `App_roles_through_nested_groups_reach_only_their_own_resource` | ✅ |
| P4-09 | API danh bạ | Lọc + `select` + phân trang con trỏ + `count` cùng tập dòng; thuộc tính lạ → 400; ETag/If-Match → 412; tenant khác 404; thiếu phạm vi 403; thẻ rác 401 | `Directory_api_filters_selects_pages_counts_and_checks_etags` | ✅ |
| P4-10 | Delta | Vòng đầu đủ; mỗi thay đổi một lần ở trạng thái mới nhất; `@removed`; `membersDelta` ròng; không đổi → rỗng | `Delta_returns_each_change_once_with_removals_and_membership_changes` | ✅ |
| P4-11 | Thẻ uỷ quyền | Nhóm riêng ẩn (trừ khi là thành viên); ghi cần vai trò quản trị; thu hồi phiên → 401 ngay | `Delegated_tokens_see_public_groups_lose_access_with_the_session_and_need_admin_roles_to_write` | ✅ |
| P4-12 | Quản trị theo đơn vị | Chỉ thấy/sửa người trong cây đơn vị; ngoài → 404; chuyển ra ngoài → 403; nhóm cần phạm vi tenant | `Org_unit_administrators_reach_only_their_units` | ✅ |
| P4-13 | Ảnh | Sai kích thước → 400; ảnh đúng phục vụ kèm ETag; xoá → 404 | `Photos_are_checked_by_size_and_served_with_an_etag`, `ImageProbeTests` | ✅ |
| P4-14 | CSV, hàng loạt | Dòng lỗi báo đúng số dòng và mã; cột lạ → 400; xuất chống chèn công thức; hàng loạt theo từng người, trần 500 | `Csv_import_reports_each_bad_row_…`, `Bulk_actions_report_per_person_…`, `CsvTests` | ✅ |
| P4-15 | Ngôn ngữ lọc | Đúng nghĩa (hoa thường, null, in, not, ngày); mọi dạng sai → `filter_invalid`; sâu/dài bị chặn | `FilterTests` | ✅ |
| P4-16 | Tên đồng hình, tên miền trộn hệ chữ | `оwner` (o Kirin) cạnh `owner` → 422; trùng nguyên văn được; tên miền trộn → 422 trừ khi xác nhận | `Look_alike_names_and_mixed_script_domains_are_refused`, `ConfusableTests` | ✅ |
| P4-17 | Giao diện | 1366/375 không cuộn ngang; 0 vi phạm CSP | Playwright 2026-11-28 (BUG-020) | ✅ |

## Phase 5 — Sự kiện, thách thức lại, mật khẩu ứng dụng, gói tích hợp

Chạy: `dotnet test BlueID.slnx`, `cd clients/js && npx vitest run`, `cd web && npx vitest run`. Ứng dụng mẫu
(`samples/SampleProduct`) dùng gói `BlueID.AspNetCore` thật trong mọi phép thử dưới đây.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P5-01 | **Khoá tài khoản → ứng dụng mẫu ngắt** | `user.disabled` tới ứng dụng mẫu **< 5 giây**; thẻ cũ → `401 insufficient_claims` với `claims` mang `toe`; phiên cookie của ứng dụng mẫu bị bỏ | `Disabling_a_user_reaches_the_product_in_seconds_and_its_tokens_get_insufficient_claims` | ✅ |
| P5-02 | Thứ tự, không mất | 6 sự kiện liên tiếp của một người tới đủ, `bid_seq` tăng, đúng thứ tự thao tác | `Events_of_one_subject_arrive_in_order_and_none_is_lost` | ✅ |
| P5-03 | Thử lại / không thử lại | 503 + `Retry-After` → gửi lại, giao ở lần 2; 400 → `FAILED` sau 1 lần, thư cho quản trị viên nền tảng | `A_failed_push_is_retried_and_a_refused_one_is_not` | ✅ |
| P5-04 | Kéo (RFC 8936) | Sự kiện chưa đẩy được lấy bằng kéo qua gói; `ack` đóng dòng giao; thẻ thiếu `events.poll` bị từ chối | `Polling_returns_pending_events_and_acknowledgements_close_them` | ✅ |
| P5-05 | Bên nhận từ chối SET giả | Khoá lạ → `400 invalid_key`; thiếu bearer → `authentication_failed` | `The_receiver_refuses_sets_that_are_not_from_blueid` | ✅ |
| P5-06 | Mật khẩu ứng dụng | Chỉ hiện một lần; đúng cho tài nguyên của nó (bỏ dấu cách, hoa thường); sai → `invalid`; chính sách tắt → `disabled_by_policy` và không tạo được; dò từ một IP → `locked`, IP khác vẫn được; thu hồi → sự kiện + hết hiệu lực; đổi mật khẩu → thu hồi hết | `App_passwords_work_for_their_product_only_and_follow_policy_password_changes_and_limits` | ✅ |
| P5-07 | `/internal/v1` | Tra địa chỉ (không phân biệt hoa thường), 404; ứng dụng không phải sản phẩm → từ chối; trạng thái phiên đổi khi thu hồi | `Internal_api_answers_products_only` | ✅ |
| P5-08 | Giữ pháp lý | Xoá hẳn khi đang giữ → còn bản ghi tối thiểu, không mật khẩu, không khôi phục; không giữ → xoá hết | `A_legal_hold_keeps_a_minimal_record_when_the_user_is_purged` | ✅ |
| P5-09 | Dùng lại refresh token | `invalid_grant`, phiên kết thúc, `user.sessions_revoked` (`refresh_token_reuse`) tới sản phẩm, thẻ cũ bị từ chối | `A_reused_refresh_token_ends_the_session_and_tells_the_products` (BUG-022) | ✅ |
| P5-10 | Tham số `claims` | `nbf` sau lúc bắt đầu phiên → trang đăng nhập; trước → mã ngay; `xms_cc = cp1` vào thẻ | `The_claims_parameter_forces_a_new_sign_in_after_a_revocation_and_marks_capable_clients` | ✅ |
| P5-11 | Quy tắc thu hồi của gói | `iat ≤ toe` bị từ chối, sau thì không; sự kiện cũ không làm yếu thu hồi mới; phiên, tenant (và mở lại); khuôn `WWW-Authenticate` | `RevocationTests` | ✅ |
| P5-12 | `@blueid/client` | PKCE S256 + `resource` + `cp1`; `state` sai → lỗi; làm mới một lần cho lời gọi song song; `insufficient_claims` → đăng nhập lại với `claims` gộp; chuỗi bị thu hồi → quên thẻ; đăng xuất thu hồi refresh token | `clients/js/test/client.test.ts` (7) | ✅ |
| P5-13 | Máy khách danh bạ của gói | Đọc theo UPN, không thấy → null; delta vòng đầu đủ, vòng sau rỗng kèm token mới | `The_package_directory_client_reads_and_syncs_with_delta` | ✅ |
| P5-14 | Trang `form_post` dưới CSP chặt | Không script nội tuyến; `form-action` thêm đúng origin của client | `The_form_post_response_page_works_under_the_strict_csp` (BUG-024) | ✅ |
| P5-15 | Đầu-cuối trên trình duyệt thật | Đăng nhập mẫu qua Caddy (PAR + form_post) → khoá → mẫu ngắt < 5 s | `scripts/dev-events-check.py` PASS, 2,42 s | ✅ |

## Phase 6 — Token Exchange, Device Authorization, PAR, khách mời, truy cập liên tenant

Chạy: `dotnet test BlueID.slnx`.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P6-01 | Token Exchange theo luật | Không luật → `invalid_target`; có luật → thẻ `aud = B`, cùng `sub`/`sid`/`tid`, `act.client_id = A`, `exp` ≤ gốc, không refresh token; phạm vi ngoài luật → `invalid_scope`; subject token không của A → `invalid_grant`; máy khách công khai bị từ chối; người bị thu hồi → `invalid_grant` | `Token_exchange_follows_the_allow_list_and_keeps_the_user_session_and_actor` | ✅ |
| P6-02 | Luật đổi thẻ | Phạm vi không thuộc B, A = B → 400; ghi nhật ký kiểm toán | `Exchange_rules_take_only_scopes_of_the_target_and_are_audited` | ✅ |
| P6-03 | Gói `IBlueIdTokenExchange` | Ứng dụng mẫu (`private_key_jwt`) đổi thẻ người dùng sang danh bạ, đọc được hồ sơ; phạm vi ngoài luật → lỗi | `The_package_exchanges_a_user_token_to_read_the_directory_as_that_user` | ✅ |
| P6-04 | Device Authorization | `authorization_pending`; chưa đăng nhập → trang đăng nhập rồi quay lại; trang luôn hỏi kèm cảnh báo; cho phép → thẻ đúng người, đúng `aud`, có refresh token; mã một lần; từ chối → `access_denied`; mã sai → báo | `Device_flow_asks_the_signed_in_person_and_then_issues_tokens` | ✅ |
| P6-05 | PAR bắt buộc | Ứng dụng `require_par`: yêu cầu thường → `invalid_request`; qua `/connect/par` → có mã | `Applications_that_require_par_cannot_use_a_plain_authorization_request` | ✅ |
| P6-06 | Loopback, ES256 | Cổng bất kỳ trên `127.0.0.1` được, đường dẫn khác/`localhost` không; ứng dụng ES256 nhận id/access token ES256, JWKS có khoá EC, gói của sản phẩm nhận thẻ đó | `Native_apps_use_any_loopback_port_and_es256_applications_get_es256_tokens` | ✅ |
| P6-07 | Khách tài khoản | Mời từ API → thư có liên kết; chưa đăng nhập đúng tài khoản → yêu cầu đăng nhập; chấp nhận → `/switch` → phiên khách gắn phiên gốc; thẻ `acct = guest`, `tid` tổ chức mời, `home_tid`; danh bạ chỉ hồ sơ của mình (`guest_directory_limited`); thu hồi phiên gốc → phiên khách hết, làm mới thẻ `invalid_grant`, sự kiện cho người dùng khách | `An_invited_account_works_in_the_other_organisation_as_a_guest_tied_to_its_home_session` | ✅ |
| P6-08 | Cài đặt liên tenant, hạn, rà soát, MFA | Tổ chức gốc chặn ra / tổ chức mời chặn vào (mặc định) → phiên khách hết ngay; dòng đối tác thắng mặc định; hết hạn → hết; rà soát → lại được; tổ chức bắt MFA, không tin MFA gốc → mã tới địa chỉ được mời, phiên có `mfa` | `Cross_tenant_settings_expiry_and_review_decide_guest_access` | ✅ |
| P6-09 | Khách mã email | Mời trùng → `guest_already_invited`; mời thành viên → `guest_is_member`; mã sai → báo; mã đúng → phiên `amr = ["otp"]`; liên kết dùng một lần; `/guest/signin` trả lời như nhau cho địa chỉ không được mời | `People_without_an_account_join_and_sign_in_with_an_email_code` | ✅ |
| P6-10 | `bid_tenant` | Phiên ở tổ chức khác → `/switch`; `prompt=none` → `interaction_required` | `Applications_ask_for_an_organisation_with_bid_tenant` | ✅ |
| P6-11 | Quy tắc thuần | Loopback chỉ khác cổng; `localhost`/https/IP khác/fragment không; `amr` khi không tin MFA; mặc định cài đặt | `LoopbackRedirectTests`, `GuestRuleTests` | ✅ |
| P6-12 | Giao diện thật | Trang Khách mời 1366/375 không cuộn ngang; mời → thư (Mailpit) → mã → vào portal; 0 vi phạm CSP | `scripts/dev-guests-check.py` PASS | ✅ |

## Phase 7 — Tài khoản của tôi, trang quản trị, thương hiệu, nhật ký, báo cáo

Chạy: `dotnet test BlueID.slnx`; trên trình duyệt thật: `python scripts/dev-portal-check.py [shot-dir]`.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P7-01 | Tài khoản của tôi | Hoạt động đăng nhập có cả thành công và thất bại; nhóm; quên thiết bị; tệp dữ liệu có hồ sơ và nhóm, không có băm/bí mật/khoá | `My_account_shows_activity_groups_devices_and_exports_my_data_without_secrets` | ✅ |
| P7-02 | Gỡ quyền ứng dụng | Refresh token của ứng dụng thôi hiệu lực ngay; `app.consent_revoked`; danh sách rỗng | `Withdrawing_a_consent_stops_the_application_and_tells_the_products` | ✅ |
| P7-03 | Nhật ký, báo cáo | Lọc theo người/kết quả; phân trang theo `id`; bộ lọc sai → 400; báo cáo đăng nhập lỗi, độ phủ MFA, không hoạt động; nhật ký kiểm toán theo tiền tố; tenant khác không thấy gì; tổng quan | `Administrators_read_sign_in_and_audit_logs_and_reports_of_their_tenant_only` | ✅ |
| P7-04 | Ứng dụng của tenant | Đăng ký → bí mật dùng được; báo cáo sắp hết hạn; hết hạn → `invalid_client`; bí mật mới thay bí mật cũ; đồng ý cho cả tổ chức (phạm vi lạ → 400), rút → sự kiện; gỡ ứng dụng → bí mật chết | `Tenant_applications_have_secrets_that_expire_and_consents_the_administrator_controls` | ✅ |
| P7-05 | Thương hiệu | Màu nhạt → `branding_color_contrast`; logo sai kích thước → 400; trang đăng nhập của người trong tổ chức mặc tên, lời nhắn, theme, logo; tổ chức khác thì không; logo/theme phục vụ công khai | `Branding_dresses_the_sign_in_pages_of_the_organisation_only` | ✅ |
| P7-06 | Vận hành nền tảng | Sản phẩm, sức khoẻ sự kiện, khoá; xoay ES256 khi NEXT chưa đủ 48 giờ → 409, đủ → ACTIVE, RS256 không đổi; quản trị viên tenant → 403 | `Platform_operators_see_products_event_health_and_rotate_keys_only_when_published_long_enough` | ✅ |
| P7-07 | Giao diện thật | 12 trang portal ở 1366 và 375 không cuộn ngang, không lỗi console/CSP; trang đăng nhập acme.test mặc thương hiệu, không gợi ý thì không | `scripts/dev-portal-check.py` 30 PASS (BUG-029, BUG-030) | ✅ |

## Phase 8 — Truy cập có điều kiện

Chạy: `dotnet test BlueID.slnx`; giao diện: `python scripts/dev-portal-check.py` (có trang Truy cập có điều kiện).

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P8-01 | Chống tự khoá | Bật chặn khi chưa có tài khoản khẩn cấp → `emergency_account_required`; tài khoản không phải quản trị viên → 400; chính sách chặn chính người lưu → `policy_locks_you_out`; chỉ báo cáo lưu được; chính sách không làm gì → 400 | `Policies_need_an_emergency_account_and_cannot_lock_out_their_author` | ✅ |
| P8-02 | Chặn theo nhóm | Người trong nhóm bị chặn ngay ở trang đăng nhập, nói rõ do tổ chức; nhật ký `BLOCKED` có tên chính sách; tài khoản khẩn cấp trong cùng nhóm vẫn vào | `A_block_policy_stops_its_people_logs_why_and_never_touches_emergency_accounts` | ✅ |
| P8-03 | Chỉ báo cáo | Không chặn; nhật ký ghi "sẽ chặn" với trạng thái REPORT_ONLY | `Report_only_policies_are_logged_but_not_enforced` | ✅ |
| P8-04 | MFA, tần suất, làm mới | Authorize đưa về đăng nhập với `acr=mfa`; làm mới thẻ bị từ chối và ghi `BLOCKED`; phiên cũ hơn tần suất → đăng nhập lại | `Mfa_and_sign_in_frequency_send_people_back_to_sign_in_and_refresh_is_checked_again` | ✅ |
| P8-05 | Vị trí mạng, what-if | Dải sai → 400; trong vị trí tin cậy (IPv4, IPv6) không chặn, ngoài thì chặn; what-if nêu chính sách và kết quả; vị trí đang dùng không xoá được | `Named_locations_and_what_if_explain_which_policy_applies` | ✅ |
| P8-06 | Giao thức cũ | Mật khẩu ứng dụng hợp lệ → bị chặn khi chính sách đòi MFA cho loại "legacy" (`blocked_by_policy`) | `Legacy_protocols_cannot_satisfy_mfa_and_are_blocked` | ✅ |
| P8-07 | Giao diện | Trang Truy cập có điều kiện 1366/375 không cuộn ngang, không lỗi | `scripts/dev-portal-check.py` 32 PASS | ✅ |

## Phase 9 — Đăng nhập liên kết (SAML SP, OIDC RP, tìm nơi đăng nhập, JIT)

Chạy: `dotnet test BlueID.slnx`; IdP thật: `python scripts/dev-federation-check.py` (Keycloak realm `doitac`).

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P9-01 | Bộ mẫu XSW | XSW1–8, ID trùng, không ký, sửa sau khi ký, khoá khác, SHA-1, DTD/XXE, sai Audience/Recipient/hạn/InResponseTo/Issuer → từ chối hết; phản hồi đúng (ký assertion hoặc ký response) → qua | `SamlTests` (10) | ✅ |
| P9-02 | SAML JIT, chống phát lại, hợp đồng | Người mới được tạo `JIT`, liên kết subject; cùng phản hồi gửi lần hai → từ chối; thẻ có `amr ["fed"]`, `acr 1fa`; IdP được tin báo MFA → `["fed","mfa"]`, `acr mfa` | `Saml_sign_in_creates_the_person_just_in_time_and_a_response_counts_once` | ✅ |
| P9-03 | Liên kết người có sẵn, tìm nơi đăng nhập | Người có sẵn được liên kết (vẫn `LOCAL`); bước nhập tên chuyển tới IdP kèm `login_hint`; mật khẩu BlueID cũ bị từ chối | `An_existing_person_is_linked_and_no_longer_signs_in_with_a_blueid_password` | ✅ |
| P9-04 | Phạm vi của IdP | Tên ngoài tên miền của IdP, chữ ký khoá khác, phản hồi không có cookie trạng thái của trình duyệt → từ chối, không tạo ai | `The_idp_speaks_only_for_its_domains_with_its_key_and_in_this_browser` | ✅ |
| P9-05 | OIDC RP | PKCE S256 (IdP giả kiểm verifier), `login_hint`; sai nonce/aud/khoá → từ chối; không JIT → người lạ bị từ chối; `state` giả → từ chối | `Oidc_sign_in_uses_pkce_checks_the_id_token_and_needs_an_existing_person_without_jit` | ✅ |
| P9-06 | API quản trị | Thông tin SP đúng; chứng chỉ theo thumbprint; bí mật không bao giờ trả lại; IdP đang dùng không xoá được; metadata có DTD → 400; metadata SP phục vụ đúng | `Admin_sees_the_service_provider_details_and_cannot_delete_a_provider_in_use` | ✅ |
| P9-07 | Keycloak thật (trình duyệt) | SAML: an.nguyen gõ tên ở BlueID → Keycloak → portal, tạo `JIT`; OIDC: maria.garcia (có sẵn) → Keycloak → portal, được liên kết | `scripts/dev-federation-check.py` toàn PASS (13–15 mục tuỳ dữ liệu có sẵn; BUG-032) | ✅ |
| P9-08 | Giao diện | Trang Đăng nhập liên kết 1366/375 không cuộn ngang, không lỗi console/CSP | `scripts/dev-portal-check.py` 34 PASS | ✅ |

## Phase 10 — SCIM 2.0, BlueID Connect, xác thực chuyển tiếp

Chạy: `dotnet test BlueID.slnx`; nghiệm thu: `python scripts/dev-connect-check.py`; đối chứng SCIM: `.cache/venv-scim/Scripts/python scripts/dev-scim-conformance.py`.

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P10-01 | Khám phá, xác thực | ServiceProviderConfig/Schemas/ResourceTypes; token sai, tenant khác, token ở kênh tác tử → 401 dạng SCIM | `Discovery_endpoints_answer_only_a_provisioning_client_of_the_tenant` | ✅ |
| P10-02 | Vòng đời người kiểu Entra | Tìm theo `userName`, tạo (Location), trùng → 409, PATCH (`Replace`, `"False"`, value path, URN), PUT xoá phần bỏ qua và đổi tên, DELETE → 404 | `An_idp_creates_finds_patches_replaces_and_deletes_a_user_the_way_entra_does` | ✅ |
| P10-03 | Phạm vi | Người tạo tay không thấy, không tắt được; trùng tên → 409 `uniqueness`; lỗi lọc/JSON → `invalidFilter`/`invalidSyntax` | `A_client_sees_only_what_it_provisioned_and_bad_requests_get_scim_errors` | ✅ |
| P10-04 | Nhóm | Tạo với thành viên, PATCH thêm/bớt/đổi tên, lọc `members[value eq]`, `excludedAttributes=members`, thành viên lạ → 400 | `Groups_with_members_are_created_patched_filtered_and_listed_without_members` | ✅ |
| P10-05 | Chữ ký tác tử | Dùng lại JWT, sai thân, sai đường dẫn, khoá lạ → 401; tác tử tạo người `LDAP_SYNC`, token IdP không thấy | `Agent_requests_are_signed_bound_to_their_body_and_used_once` | ✅ |
| P10-06 | Chuyển tiếp | Tác tử nói đúng → vào; sai → không; không còn bản mã; tác tử vắng → `pass_through_unavailable` | `Pass_through_asks_the_agent_and_never_keeps_the_password`, `The_worker_answers_pass_through_checks_from_the_directory` | ✅ |
| P10-07 | Đồng bộ lặp lại | `SyncEngine` thật: lần 2 không tạo/sửa gì; đổi 1, rời 1, đổi thành viên → đúng những thay đổi đó; báo cáo lưu ở BlueID | `A_rerun_creates_nothing_twice_and_only_writes_what_changed` | ✅ |
| P10-08 | **Nghiệm thu: OpenLDAP 10 000 người** | Đúng 10 000 người, 10 000 `externalId`, 8 nhóm/10 000 thành viên; chạy lại 0 tạo 0 sửa; delta; chuyển tiếp trên trình duyệt | `scripts/dev-connect-check.py` 13 PASS | ✅ |
| P10-09 | Máy khách SCIM độc lập | scim2-tester 0.6.6: 161 PASSED, 0 WARNING; 20 FAILED chỉ thuộc khác biệt có chủ đích (D25) | `scripts/dev-scim-conformance.py`; `What_the_independent_scim_client_found_stays_fixed` | ✅ |
| P10-10 | Bộ lọc/PATCH, fuzz | Bộ lọc theo RFC, sai → `invalidFilter`; 5 000 bộ lọc ngẫu nhiên chỉ ra `invalidFilter`; PATCH kiểu Entra/Okta | `ScimTests` (27) | ✅ |
| P10-11 | Giao diện | Trang Cấp phát 1366/375 không cuộn ngang, không lỗi console/CSP | `scripts/dev-portal-check.py` 36 PASS | ✅ |

## Phase 11 — Ứng dụng bên thứ ba (SAML IdP, gán, đẩy SCIM)

Chạy: `dotnet test BlueID.slnx`; SP thật: `python scripts/dev-saml-idp-check.py` (Keycloak qua https).

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P11-01 | SP-initiated | Chưa đăng nhập → trang đăng nhập rồi quay lại; chưa gán → `saml_not_assigned`; gán qua nhóm → trang tự-POST tới ACS (CSP `form-action` gồm origin ACS), RelayState giữ nguyên; phản hồi qua bộ kiểm SP chịu XSW: NameID, `email`, `groups`, `givenName` | `An_sp_initiated_sign_in_gives_a_response_the_hardened_sp_validator_accepts_only_when_assigned` | ✅ |
| P11-02 | Từ chối, IdP-initiated, xoay | ACS lạ, SP lạ, request hỏng → trang lỗi; IdP-initiated không có InResponseTo; xoay chứng chỉ: metadata 2 chứng chỉ, phản hồi chỉ khớp chứng chỉ mới | `Requests_naming_another_acs_or_an_unknown_sp_are_refused_and_idp_initiated_works` | ✅ |
| P11-03 | OIDC chỉ người được gán | Trước khi bật: vào được; bật: `access_denied`; gán nhóm: vào, có refresh token; bỏ gán: làm mới → `invalid_grant` | `An_oidc_application_can_require_assignment_at_authorize_and_refresh` | ✅ |
| P11-04 | Đẩy SCIM | Token mã hoá; lần 1: tạo 1 + nhận tài khoản sẵn có 1 (không trùng); lần 2: không đổi; đổi chức danh → PUT; bỏ gán → `active=false`, không xoá | `Assigned_people_are_pushed_to_the_application_kept_up_to_date_and_switched_off_when_unassigned` | ✅ |
| P11-05 | SP thật | Keycloak môi giới SAML về BlueID: người được gán vào Keycloak với tên/họ/email từ thuộc tính; người chưa gán bị từ chối | `scripts/dev-saml-idp-check.py` 5 PASS (BUG-037) | ✅ |
| P11-06 | Giao diện | Trang Ứng dụng doanh nghiệp 1366/375 không cuộn ngang, không lỗi console/CSP | `scripts/dev-portal-check.py` 38 PASS | ✅ |

## Phase 12 — Hoàn thiện

| Mã | Kịch bản | Mong đợi | Bằng chứng | |
|---|---|---|---|---|
| P12-01 | Xoá vĩnh viễn | Sau khi xoá vĩnh viễn: không cột uuid nào của CSDL (trừ chuỗi kiểm toán, mã đối tượng trong luồng sự kiện/delta) và không cột văn bản/jsonb nào còn tên đăng nhập; nhật ký đăng nhập còn nhưng ẩn danh; sự kiện "đã xoá" vẫn còn | `A_purged_person_leaves_no_row_pointing_at_them_anywhere_but_the_audit_chain` | ✅ |
| P12-02 | Xuất dữ liệu | Gồm liên kết IdP và ứng dụng được gán | `Export_covers_identity_provider_links_and_assigned_applications` | ✅ |
| P12-03 | Việc nền nhiều nút | Hai lượt đẩy SCIM thật song song cho cùng ứng dụng: một người chỉ được tạo một lần | `Two_nodes_pushing_the_same_application_at_once_create_each_person_once` | ✅ |
| P12-04 | Sao lưu / phục hồi thật | Sao lưu → phục hồi vào CSDL mới → số liệu khớp → BlueID thứ hai chạy trên bản phục hồi với cùng khoá chủ, cùng khoá ký, người mẫu đăng nhập và gọi API | `scripts/ops/backup-restore-check.py` 6/6 PASS | ✅ |
| P12-05 | API danh bạ, tenant 100 000 người | p95 < 200 ms | k6 `tests/perf/directory.js`: 100 yêu cầu/giây trong 60 giây, p95 **71 ms**, 6 000/6 000 đúng | ✅ |
| P12-06 | Trang đăng nhập | p95 < 300 ms | k6 `tests/perf/login.js`: 200 yêu cầu/giây từ nhiều địa chỉ, p95 **2,8 ms**, 12 001/12 001 đúng | ✅ |
| P12-07 | Chống dò | Một địa chỉ phun mật khẩu vào nhiều tên bị chặn; người thật ở địa chỉ khác vẫn đăng nhập trong lúc đó | k6 `tests/perf/guessing.js`: kẻ dò bị chặn 1 101/1 201 lượt; người thật 81/81 đăng nhập được | ✅ |
| P12-08 | Cấp thẻ qua refresh | ≥ 500 lượt/giây | k6 `tests/perf/refresh.js`: 219–277 lượt/giây, sau khi gộp lượt đọc ứng dụng trong một yêu cầu (`ClientLookup`) **311 lượt/giây**, 100 % đúng — **chưa đạt** trên máy đo. Lần đo 2026-11-30 (chủ sản phẩm yêu cầu đo trên máy thật vì không có máy riêng; 42 container khác tạm dừng, BlueID dev dừng): **289 lượt/giây**, 100 % đúng, p95 545 ms — CPU máy 96–100 % suốt lượt đo vì k6 chạy cùng máy và các phiên phát triển khác vẫn build/test; không đo được năng lực thật. Máy ảo VirtualBox sẵn có (2 CPU, chung CPU vật lý) không thay được máy riêng — **chỉ tiêu bỏ khỏi đặc tả** (chủ dự án, 2026-11-30, D47) | ⏭️ |
| P12-08b | Refresh trên bản production (2 web sau Caddy, máy 8 nhân dùng chung) | ≥ 500 lượt/giây | 275 → (một transaction) 265 → (id token không lưu) 294 → (HMAC cho thẻ chỉ BlueID đọc) 352 → (bỏ savepoint, bỏ đếm rủi ro khi không có chính sách) **351–374 lượt/giây** (cách ly máy: 350; ứng dụng ES256, hợp đồng 1.5: **411** cùng điều kiện với RS256 327), 100 % đúng — **chưa đạt** (docs/00) — **chỉ tiêu bỏ khỏi đặc tả** (chủ dự án, 2026-11-30, D47) | ⏭️ |
| P12-08c | Ghi khi refresh nguyên tử, id token không lưu | Thẻ cũ "đã dùng" và thẻ mới cùng một transaction; không dòng id_token | `A_refresh_is_written_in_one_transaction_and_identity_tokens_get_no_entry` | ✅ |
| P12-08e | Số lượt CSDL của một refresh không tăng | ≤ 12 lệnh SQL (tài nguyên không SKU; có SKU 13) | 18 → 15 → 13 → **12** (2026-11-30; bước cuối: thời hạn thẻ tính từ chính sách tenant đọc kèm phiên và phần ghi đè của tài nguyên đã nạp): phiên + người dùng + tenant một truy vấn (`SessionService.LoadValidAsync`, cả Token Exchange), giấy phép trực tiếp + qua nhóm một `UNION ALL`, nhóm + vai trò ứng dụng một truy vấn (`GroupGraph.GroupsAndRolesOfUserAsync`), không đọc giấy phép khi tài nguyên không có SKU; `Phase12RefreshCostTests` đếm lệnh qua DiagnosticListener của EF. So sánh A–B–A cùng buổi (`prepare.py` + k6 `refresh.js`, máy phát triển đang tải nặng hơn lần đo trước): mới 214 → cũ (`348ca35`, 18 lệnh) 121 → mới 185 lượt/giây, cả ba 100 % đúng — chỉ là số tương đối, thông lượng chốt vẫn đo trên máy riêng | ✅ |
| P12-08d | Dọn dòng thẻ | Thẻ/uỷ quyền cũ hơn 30 ngày và không còn hiệu lực bị xoá; thẻ đã dùng gần đây còn để bắt dùng lại | `Housekeeping_prunes_old_token_rows_and_keeps_reuse_detection` | ✅ |
| P12-09 | Sẵn sàng cao (2 web + 2 api) | Dừng một bản web rồi một bản api giữa lúc có tải: không yêu cầu nào lỗi | `scripts/ha-check.py` trên image production thật: 4 298 / 0 và 4 373 / 0 (BUG-038) | ✅ |
| P12-11 | Tạm ngừng / mở lại tenant | Chỉ người điều hành nền tảng; tenant nền tảng 422; tạm ngừng: mọi phiên kết thúc, làm mới thẻ `invalid_grant`, đăng nhập bị từ chối, một `tenant.suspended` có lý do (làm lại không phát thêm); mở lại: `tenant.resumed`, đăng nhập lại được | `Suspending_a_tenant_ends_its_sessions_refuses_it_and_tells_products_resuming_lets_it_back` | ✅ |
| P12-12 | Giới hạn tốc độ dùng chung | Hai bản đếm chung một giới hạn qua Valkey; mất Valkey thì mỗi bản vẫn giới hạn (không bao giờ bỏ giới hạn) | `SharedRateLimitTests` (Valkey 8.1.12 thật) | ✅ |
| P12-13 | Vai trò tiến trình | `web`: phục vụ trang, không chạy việc nền; `worker`: chỉ `/health`, mọi đường khác 404 (kể cả OpenIddict); `BID_ROLE` sai dừng khởi động | `Phase12RoleTests` | ✅ |
| P12-14 | **Sập Worker giữa chừng** (PROMPT 10) | Không mất sự kiện, không đảo thứ tự trong một đối tượng | `A_worker_dying_half_way_loses_no_event_and_keeps_their_order`: phiên CSDL của lô đang giao bị cắt (`pg_terminate_backend`), 5 sự kiện tới đủ và đúng thứ tự | ✅ |
| P12-15 | CI | Mỗi lần đẩy lên `main`: build, kiểm thử đơn vị + tích hợp, portal, và **bộ kiểm thử tuân thủ OpenID** 5 hồ sơ (PROMPT 7, 10) | `.github/workflows/ci.yml`, `scripts/conformance/ci.sh`; lượt CI 46233690300 xanh (test + conformance): 5 hồ sơ, **0 failure**, chỉ các cảnh báo/bỏ qua có chủ đích của docs/07 (khai trong `tests/interop/conformance-expected-*.json`, thừa hay thiếu đều làm CI đỏ) | ✅ |
| P12-16 | Cảnh báo tài khoản khẩn cấp (PROMPT 3) | Mỗi lần tài khoản khẩn cấp đăng nhập, quản trị viên toàn cục của tenant (quản trị nền tảng với tenant nền tảng) nhận thư; chính tài khoản đó không | `A_block_policy_stops_its_people_logs_why_and_never_touches_emergency_accounts` | ✅ |
| P12-17 | Loại khoá được phép (AAGUID) | Danh sách chỉ lưu được với attestation packed; khoá có attestation hợp lệ ngoài danh sách bị từ chối có lý do; khoá trong danh sách đăng ký được | `Only_listed_authenticator_models_register_and_the_list_needs_verified_attestation` | ✅ |
| P12-18 | Cài đặt liên tenant theo đối tác (portal) | Thêm đối tác bằng tên miền đã xác minh, sửa, gỡ; tên miền lạ 404, của chính mình bị từ chối | `A_partner_is_named_by_its_verified_domain_and_removed_again`; trang Khách | ✅ |
| P12-19 | **Fuzz** (PROMPT 10): CBOR/WebAuthn, SAML, SCIM filter, JWT (SET) | Mọi đầu vào hỏng kết thúc bằng lời từ chối của chính bộ đọc, không ngoại lệ khác, không chấp nhận sai | `FuzzTests` (CBOR 20 000, WebAuthn 5 000, SET 2 000), `SamlTests.Edited_responses…` (3 000), `ScimTests.Random_filters…` (5 000); hạt cố định, `BID_FUZZ_SCALE`/`BID_FUZZ_SEED` để chạy sâu hơn; tìm ra BUG-043…045 | ✅ |
| P12-20 | Thông báo đăng nhập từ mạng mới (PROMPT 3) | Mạng (/24, /48) chưa gặp trong 90 ngày → thư; cùng mạng, lần đầu tiên, hay đã có thư thiết bị mới → không | `Phase12LocationTests` | ✅ |
| P12-21 | Chọn tài khoản (PROMPT 3) | Hai tài khoản trên một trình duyệt: liệt kê, chuyển, giữ tài khoản kia; `prompt=select_account` dẫn tới trang chọn; đăng xuất kết thúc cả hai | `Two_accounts_on_one_browser_are_picked_switched_and_signed_out_together` | ✅ |
| P12-22 | mTLS Caddy ↔ web/api (D34, ASVS 1.9) | Bật lớp phủ: nút nghe 8443 + 127.0.0.1:8080; HTTP từ mạng → từ chối kết nối; HTTPS không có chứng chỉ máy khách hay chứng chỉ của CA khác cùng tên → từ chối bắt tay; chứng chỉ của Caddy → 200; đăng nhập qua Caddy; dừng/bật từng bản | `InternalTlsTests` (Kestrel thật); `scripts/ops/internal-tls-check.sh` 16/16 PASS; `dev-smoke-login.py` PASS; `ha-check.py` lần đầu 4/0/1/2 lỗi (OBS-003, ở chặng máy → cổng), lần sau 8 lượt liên tiếp 0 lỗi (4 từ máy, 4 trong mạng: `scripts/ops/ha-check-in-network.sh`) | ✅ |
| P12-23 | Sản phẩm BlueDrive/BlueSite (hợp đồng 1.16, D36) | Tài nguyên có phạm vi, giấy phép, vai trò; ứng dụng sản phẩm từ `BID_PRODUCT_CLIENTS_FILE` ký `private_key_jwt` lấy thẻ đúng `aud`/phạm vi, gọi được `/internal/v1`; phạm vi sản phẩm khác, khoá lạ bị từ chối; tệp sai → không khởi động | `Phase12ProductsTests`, `ProductClientsTests`; `scripts/dev-product-check.py` 7/7 PASS trên dev thật | ✅ |
| P12-24 | Phát hành gói (D35) | Thẻ `vX.Y.Z` khác phiên bản hợp đồng → dừng; NuGet có id, phiên bản, repository; npm đổi tên `@<chủ kho>/blueid-client`, chỉ `dist` | `scripts/release/package-version.sh` (đúng/sai), `dotnet pack` + `npm pack` cục bộ như workflow; `ci.yml` đóng gói mỗi lần đẩy (từ BUG-120: đóng gói thật vào `out/` như phát hành). Phát hành 2026-11-30: thẻ `v1.18.0` hỏng trước khi đẩy (BUG-120), thẻ `v1.18.1` đẩy được `BlueID.AspNetCore` 1.18.1 và `@minhhung19872002/blueid-client` 1.18.1 (công khai, gắn kho; lượt 46352753877). Thử như sản phẩm bên ngoài (2026-11-30, thư mục tạm ngoài kho, `nuget.config` / `.npmrc` đúng docs/11 mục 6): `dotnet add package BlueID.AspNetCore --version 1.18.1` cài từ GitHub Packages, build và chạy (assembly 1.18.1.0); `npm install` bí danh `@blueid/client` → 1.18.1, `import { BlueIdClient }` được. Token dùng cho lần thử: token sẵn có của GitHub CLI trên máy (có `write:packages`), chỉ đặt trong biến môi trường của lệnh, không ghi vào tệp. Thẻ `v1.19.0` (hợp đồng 1.19): lượt 46379292417 đẩy `BlueID.AspNetCore` 1.19.0 và `@minhhung19872002/blueid-client` 1.19.0 (`latest`), kiểm bằng token chỉ `read:packages`. Thẻ `v1.20.0` (hợp đồng 1.20): lượt 46402511233, NuGet 1.20.0 có `lib/net10.0/BlueID.AspNetCore.xml` (167 mục chú thích), npm 1.20.0 `latest` | ✅ |
| P12-25 | Gói theo thời gian (D37) | Dùng thử cần ngày hết hạn; còn ≤ 14 ngày → một thư; quá hạn → thẻ mất SKU ngay, gói EXPIRED, ứng dụng mẫu nhận `user.license_changed` removed; gia hạn → có lại, `added` | `Phase12SubscriptionTests` | ✅ |
| P12-26 | Trình hướng dẫn tạo tenant (D38) | Vùng không phục vụ, thiếu nơi gửi thư mời → 400; tenant có TXT cho tên miền chính, tên miền ban đầu đã xác minh; thư mời → đặt mật khẩu → quản trị viên đầu tiên đăng nhập và quản trị được | `Phase12TenantAdminTests`; trình duyệt thật `scripts/dev-tenant-admin-check.py` | ✅ |
| P12-27 | Trang tenant, tình trạng sản phẩm (D39) | Tên miền, số người, kiểm toán; ứng dụng mẫu trả lời endpoint 7.7 với thẻ BlueID ký → "đã khởi tạo", sản phẩm khác "không báo"; quản trị viên tenant → 403 | `Phase12TenantLifecycleTests`; trình duyệt thật (375 px không cuộn ngang) | ✅ |
| P12-28 | Đăng nhập hộ (D41) | Lý do ngắn → 400; vé của người điều hành khác → 404 (không tiêu vé); mở một lần; phiên là người được hỗ trợ, `/me/v1` ghi → 403; thẻ `amr` support + `act.bid_support`; thư cho quản trị viên; kiểm toán tên người điều hành | `Phase12TenantLifecycleTests`; trình duyệt thật | ✅ |
| P12-29 | Kết thúc tenant (D40) | Xuất: mọi bảng, không cột bí mật; xoá: sai slug → 400, tạm ngừng ngay, huỷ → mở lại; hết hạn → không còn người/tên miền, tenant DELETED, ứng dụng mẫu nhận `tenant.deleted`, sự kiện cũ mất trường cá nhân | `Phase12TenantLifecycleTests`; trình duyệt thật (xuất, lên lịch, huỷ) | ✅ |
| P12-30 | Máy khách công khai của sản phẩm (hợp đồng 1.19, D43) | Desktop: loopback `127.0.0.1` cổng tuỳ ý + PKCE đăng nhập, refresh xoay vòng không bí mật, dùng lại → `invalid_grant`; di động: scheme riêng nhận mã; thiếu PKCE / `plain` / redirect sai (đường dẫn khác, `localhost`, scheme khác, máy khác) → từ chối; client credentials, Token Exchange, phạm vi danh bạ/nội bộ, gọi `/internal/v1` và `/events/v1/poll` bằng thẻ của nó → từ chối; tệp khai sai (khoá, sự kiện, thời hạn, redirect không hợp lệ, hai ứng dụng bí mật) → không khởi động; thời hạn refresh `publicClientRefreshTokenDays` | `Contract119Tests` (5 phép thử đầu), `ProductClientsTests` | ✅ |
| P12-31 | Tài khoản tài nguyên (hợp đồng 1.19, D44) | Quản trị viên tạo phòng (sức chứa, vị trí, chủ sở hữu), sửa qua `PATCH` người dùng; trường sai → 400; địa chỉ trùng với người/bí danh → 409; bí danh riêng; `by-address` trả `RESOURCE`; không đặt mật khẩu / vai trò quản trị, không đăng nhập, `SessionService` từ chối, phiên lọt vào không hợp lệ; không giấy phép (trực tiếp 422, qua nhóm không áp, không tính ghế); `/directory/v1` lọc `resourceKind`, delta mang nó; ứng dụng ghi danh bạ tạo hộp thư dùng chung, không nhận mật khẩu / `GUEST`; bước chuyển của mục 13 (thẻ uỷ quyền `directory.readwrite` của quản trị viên qua ứng dụng sản phẩm) | `Contract119Tests` | ✅ |
| P12-32 | Yêu cầu sản phẩm trong 1.19 (D45) | BlueDrive + BlueSite một tài nguyên (phạm vi, giấy phép, vai trò; tài nguyên cũ gộp vào: vai trò, giữ pháp lý — ngày muộn thắng, scope; idempotent); `tenant=<tid>`: thẻ mang tid, danh bạ/delta của tenant đó, tenant không có gói → `unauthorized_client`, phạm vi khác → `invalid_request`, gói hết → thẻ đang cầm bị từ chối ngay; `/internal/v1/tenants` chỉ tenant có gói; giấy phép qua `/directory/v1` (gán, gỡ, SKU lạ); giấy phép mẫu một lần; `/directory/v1/orgUnits` và sự kiện `org_unit.*`; `tenant.subscription_changed` chỉ tới sản phẩm của SKU; `tenantStatusBaseUrl` trong tệp (máy khách công khai không được khai) | `Contract119Tests`, `Phase12ProductsTests`, `ProductClientsTests` | ✅ |
| P12-33 | `response_mode=query` trên Chrome (BUG-122, R6 của BlueMail) | Đăng nhập bằng form của BlueID với `response_mode=query` → trình duyệt tới `redirect_uri` có `code` và `state`; trước khi sửa: bị CSP `form-action` chặn | `python scripts/dev-query-mode-check.py [base]` (Chromium thật): bản cũ FAIL, bản mới PASS 2026-11-30 (web tạm trên CSDL riêng); `Contract119Tests` (POST đăng nhập trả trang meta refresh) | ✅ |
| P12-34 | Hợp đồng 1.20 (D48) | Delta cây đơn vị: vòng đầu có mọi đơn vị, vòng sau chỉ đơn vị đổi (đổi tên, mới, `@removed`), token loại khác → `delta_token_invalid`; hạn mức theo SKU: mặc định của sản phẩm, ghi đè theo gói, không gửi giữ ghi đè, `{}` về mặc định, tên/giá trị sai → 400, `tenant.subscription_changed` mang `limits` | `Contract120Tests`, `ProductClientsTests` | ✅ |
| P12-35 | Khoá chủ trong Vault (D48) | Vault thật: gỡ bọc ra đúng khoá (dữ liệu mã hoá bằng khoá thường vẫn đọc được), AppRole không bọc được (403), sai secret → dừng với lý do, đặt cả hai nguồn → dừng, `http` tới máy khác → dừng, Vault không trả lời → dừng sau số lần thử; script vận hành `setup` (chạy lại an toàn) / `wrap` / `check` trên Vault dev | `VaultMasterKeyTests`; `scripts/ops/vault-master-key.py` (2026-11-30 trên `hashicorp/vault:1.18.3`) | ✅ |
| P12-36 | Tài liệu và hợp đồng hành vi của `BlueID.AspNetCore` (1.20, R10–R13 BlueDrive) | Mọi kiểu/thành viên công khai có chú thích XML, tệp XML nằm trong gói NuGet; mọi interface có mục ở docs/11; mỗi đảm bảo của docs/11 mục 7 có phép thử: chỉ sự kiện đã kiểm, trùng/cũ bị bỏ, thứ tự theo đối tượng, thu hồi trước handler, handler lỗi → giao lại và mọi handler chạy lại, một sự kiện một lúc và scope riêng, 202/400/500 của bộ nhận đẩy, đúng các sự kiện ghi thu hồi, 401/403/`insufficient_claims` của bộ canh, `IsFullSync` khi token hết hạn, danh bạ tenant được phục vụ; mẫu bộ lưu PostgreSQL/Valkey giữ đúng luật trên máy chủ thật | `PackageDocsTests`, `PackageGuaranteeTests`, `SharedStoreTests`, `Phase5PrimitivesTests` | ✅ |
| P12-10 | **Nghiệm thu: `docker compose up -d` có dữ liệu mẫu** | Hệ thống đầy đủ khoẻ, đăng nhập tài khoản mẫu qua Caddy | Image `blueid/server` + `deploy/docker-compose.yml` (`BID_SEED_SAMPLE_DATA=true`): 6 container khoẻ, `dev-smoke-login.py` PASS 10/10 | ✅ |

Refresh của ứng dụng công khai (SPA, không bí mật): `python tests/perf/prepare.py public`, rồi k6 với `-e PUBLIC=1`.
Chạy đo: `python tests/perf/prepare.py` (CSDL đo từ bản sao lưu dev, acme 100 055 người, web/api Release 5190/5191), rồi
`docker run --rm -v "$PWD/tests/perf:/perf" grafana/k6:1.4.2 run /perf/<kịch bản>.js`, cuối cùng `python tests/perf/prepare.py stop`.
Máy đo: máy phát triển 16 luồng / 32 GB, cùng lúc chạy PostgreSQL, Keycloak, OpenLDAP, bộ kiểm thử tuân thủ… trong Docker Desktop.

### Đo refresh trên máy riêng (chốt P12-08)

Mục tiêu PROMPT 7 là **một máy 8 nhân / 16 GB**; số đo trên máy phát triển (351–374 lượt/giây) có cả bộ tạo tải k6, Caddy TLS và
~40 container khác cùng máy (CPU 96 %). Phép đo chốt dùng hai máy:

1. **Máy BlueID** (8 nhân / 16 GB, Linux, Docker, Python 3, không chạy gì khác): sao kho mã, tạo tệp env như `deploy/.env.example`
   với `BID_SEED_SAMPLE_DATA=true`, `BID_SEED_USER_PASSWORD`, `BID_HOST`, `BID_HTTPS_PORT`; máy này phải phân giải được `BID_HOST`
   (DNS hoặc dòng hosts `127.0.0.1 <BID_HOST>`). Chạy `sh tests/perf/dedicated-refresh.sh server <env>`: dựng compose production
   trên CSDL rỗng (project `blueid-perf`), ghi 100 chuỗi refresh vào `tests/perf/out/tokens-public.json`, rồi ghi CPU từng
   container trong 4 phút (`tests/perf/out/cpu.txt`). Script in số container khác đang chạy — phải là 0.
2. **Máy k6** (máy khác cùng mạng): chép `tokens-public.json` vào cùng đường dẫn, trong 4 phút đó chạy
   `sh tests/perf/dedicated-refresh.sh load https://<BID_HOST>:<BID_HTTPS_PORT> [<địa chỉ máy BlueID>]`. Ngưỡng của k6:
   `http_reqs` ≥ 500/giây, `checks` > 99,9 %.
3. Xong: `sh tests/perf/dedicated-refresh.sh down <env>` trên máy BlueID. Mỗi lần `load` tiêu hết chuỗi: chạy lại `server` trước
   lần đo sau.

Đã chạy thử trọn script trên máy phát triển (2026-11-29): 21 075/21 075 lượt đúng; thông lượng ở đó (117/giây) không có ý nghĩa vì
tải đi vòng qua chuyển tiếp cổng của Docker Desktop trên Windows.
