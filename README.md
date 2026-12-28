# BlueID

Identity provider and organisation directory shared by the Blue product suite (BlueMail, BlueChat, BlueDrive,
BlueOffice…). Products talk to BlueID only through open standards (OIDC, OAuth 2.0, SCIM, SET) and the documented
directory API.

- Specification: [`PROMPT_BlueID_ClaudeCode.md`](PROMPT_BlueID_ClaudeCode.md)
- **Integration contract (the only document products need): [`docs/05-hop-dong-tich-hop.md`](docs/05-hop-dong-tich-hop.md)**
- Technical decisions: [`docs/00-quyet-dinh-ky-thuat.md`](docs/00-quyet-dinh-ky-thuat.md)

## Status

| Phase | Content | State |
|---|---|---|
| 0 | Dev infrastructure, reference systems, integration contract 1.0 | ✅ done |
| 1 | Foundation: solution, tenants, users, passwords, Razor sign-in, sessions, audit, i18n, React portal shell | ✅ done |
| 2 | OAuth/OIDC core (OpenIddict), key rotation, logout (RP-initiated, back-channel), consent, sample product; OpenID conformance suite: 5 profiles, 0 failures | ✅ done |
| 3 | MFA: TOTP, passkeys/WebAuthn (Chrome virtual authenticator), email codes, recovery codes, self-service reset, password policy, anti-guessing, security notices; contract 1.2 (`acr_values`) | ✅ done |
| 4 | Directory: domains (DNS TXT), users (rename, aliases, soft delete/restore/purge, photos, CSV, bulk), groups (nested, dynamic), org units, managers, licences and seats, app/admin roles, directory API + delta; contract 1.3 | ✅ done |
| 5 | Security events (SET push RFC 8935 / poll RFC 8936), re-challenge (`insufficient_claims`), `BlueID.AspNetCore`, `@blueid/client`, BFF sample, app passwords, `/internal/v1`, legal hold; contract 1.4 | ✅ done |
| 6 | Guests (B2B: account and e-mail code guests, guest sessions tied to the home session, expiry/review), cross-tenant access settings, Token Exchange, Device Authorization, PAR, ES256 per application, any loopback port; contract 1.5 | ✅ done |
| 7 | "My account" (activity, apps with access, groups, devices, download my data), admin portal (overview, sign-in and audit logs, reports, applications with expiring secrets and consents, settings, password/MFA policies), branding of sign-in pages, platform operations (event health, key rotation); contract 1.6 | ✅ done |
| 8 | Conditional access (one evaluator for sign-in, authorize, refresh, device, app passwords), named locations, report-only mode, "what if", emergency accounts and anti-lockout; contract 1.7 | ✅ done |
| 9 | Federation with customers' IdPs: SAML 2.0 SP (XSW-hardened `SignedXml`), OIDC RP (PKCE), home-realm discovery by domain, JIT and linking; contract 1.8 | ✅ done |
| 10 | SCIM 2.0 server (independent client: scim2-tester), BlueID Connect (AD/LDAP sync: 10 000 OpenLDAP people, rerun without duplicates), pass-through authentication over an outbound agent channel; contract 1.9 | ✅ done |
| 11 | Third-party applications: BlueID as SAML 2.0 IdP (checked with Keycloak as SP), assignment for SAML and OIDC applications, outbound SCIM push, "My applications"; contract 1.10 | ✅ done |
| 12 | Completion: `docker compose up -d` with sample data (smoke 10/10), high availability tried for real (2 web + 2 api, a copy stopped under load: 0 failed requests), erasure without trace (whole-database scan test), export, real backup/restore (6/6), k6 (directory p95 71 ms, sign-in page p95 2.8 ms, anti-guessing), SSRF guard, ASVS L2 + STRIDE, handover docs 01–04; contract 1.11 | ✅ done |
| After 12 | Security review of every area (BUG-065…123 fixed with tests); integration packages published (1.18.1 → 1.21.0); contract 1.19 (public product clients, resource accounts, BlueDrive + BlueSite one resource, per-tenant directory for platform products, Chrome `response_mode=query` fix) and 1.20 (org-unit delta, SKU limits, package reference); 1.21 (SAML single logout both ways, signed requests, encrypted assertions — D51; SCIM ETags and sort — D52; domains' `supportedServices` — D53); BlueID Connect as a Windows service / systemd unit (D50); master key in Vault/OpenBao (ASVS 6.4 ✅); ES256 default for Blue product applications | ✅ done |

All phases done. The "token refresh ≥ 500/s" target was dropped from the specification by the owner on 2026-11-30 (docs/00 D47: no
dedicated machine; measured 219–411/s on a shared, saturated machine — `tests/perf/dedicated-refresh.sh` is ready for a real one).

**State on 2026-12-06:**
- `main` = contract **1.36** (1.36: an organisation's confidential applications use client credentials with the application roles it assigned them, e.g. a bot with `Chat.Bot` — D76; 1.35: application catalog — publishers list multi-tenant apps, platform operators review them first, tenants browse `/admin/v1/applications/catalog` — D75; 1.34: blocked applications — an organisation blocks an application through `/admin/v1/applications/blocked`, sign-ins and refreshes get `access_denied`, refresh tokens are revoked — D74; 1.33: admin consent requests — people ask on the consent page, administrators approve or deny through `/admin/v1/consent-requests` — D73; 1.32: the BlueAdmin built-in exchange also gives `directory.read`/`directory.readwrite` for `/directory/v1` — D72; 1.31: `deviceCode` public product clients, the BlueAdmin CLI `blueadmin-cli` and its built-in token exchange for `admin.*`/`*.admin` — D70; 1.30: pronouns and name pronunciation behind a tenant policy, organisation helpdesk contact, `dataRegion` in the admin tenant — D69; 1.29: licence auto-claim policy, `bad_request` names the field — D68; 1.28: group naming and expiry policy, renewal, `group.expiring`/`group.renewed` — D67; 1.27: product admin roles `MAIL_ADMIN`…`OFFICE_ADMIN` in `bid_admin_roles` — D66; 1.26: BlueChat R1/R2/R4/R6 — guests invited through products, tab APIs with pre-authorized products, Bot API scopes and application roles, external access and direct connect; BlueOffice resource — D61–D65; 1.25: deleted groups restorable 30 days, self-service reset policy — D59, D60; 1.24: a person becomes a shared mailbox, `user.converted` — D57; BlueAdmin: `/admin/v1` with bearer tokens and its OpenAPI `docs/openapi/admin-v1.json`, product `*.admin` scopes, `/health/status` — D55, D56); packages `BlueID.AspNetCore` / `@blueid/client` **1.36.0** (no API change from 1.21.0; published when tag `v1.36.0` is pushed).
- Dev stack: web (5090) and api (5091) running; sample tenants have their org-unit tree; `doitac.test` (Acme) is sign-in only
  (`supportedServices: []`). Claude Code may stop host-run processes when memory is low — start them again with `sh scripts/dev-run.sh web|api`.

Open items (by decision, reasons in the docs):
- Country-level locations and a richer sign-in risk need an offline GeoIP / reputation source (D23, D32); "new network" notices are done.
- A guest directory policy wider than "own profile" (D21).
- SAML: SOAP back-channel single logout and encrypted NameIDs (D51); group push over outbound SCIM (D26).
- SCIM: the deliberate differences of D25; bulk is not offered (ETags and sort since 1.21, D52).
- Mail apps of other vendors (Thunderbird, Outlook, iOS Mail) only do OAuth with built-in providers: they use app passwords (docs/05 13.1).
- RPO below one hour needs continuous WAL archiving; multi-node PostgreSQL (Patroni) is left to the operator (docs/03, docs/04).
- Conformance REVIEW screenshots need a human review before an official OpenID certification (docs/07).
- OBS-001, OBS-002 (docs/08): unexplained one-off integration test failures, not reproduced since.
- Tests: 241 unit, 272 integration (real PostgreSQL, Valkey, Vault, Keycloak, CoreDNS, OpenLDAP containers), portal and
  `@blueid/client` vitest — all green; OpenID conformance 0 failed; real browser checks (`scripts/dev-*-check.py`) all PASS on 2026-11-30.

## BlueID Connect (Phase 10)

The agent a customer runs next to their Active Directory / LDAP (`src/BlueID.Connect`, needs only outbound HTTPS to BlueID):

```sh
blueid-connect keygen agent.pem      # prints the public JWK: register it in the portal (Provisioning → BlueID Connect agent)
blueid-connect sync                  # one full synchronisation (sync --delta: changes since the last run)
blueid-connect run                   # full sync, then changes every Sync:IntervalSeconds, and pass-through authentication
blueid-connect install              # as a Windows service (elevated prompt) or a systemd unit (root); uninstall removes it
```

Settings: `appsettings.json` next to the program or `CONNECT_<Section>__<Name>` variables — `BlueId:Issuer`, `TenantId`, `ClientId`,
`KeyFile`; `Ldap:Host`, `Port`, `Security` (ldaps | starttls), `BindDn`, `BindPassword`, `UserBase`, `GroupBase`, attribute names
(defaults: OpenLDAP inetOrgPerson; for AD set `IdAttribute=objectGUID`, `UserNameAttribute=userPrincipalName`,
`DepartmentAttribute=department`, `ChangedAttribute=whenChanged`, `AccountControlAttribute=userAccountControl`, filters);
`PassThrough:Enabled`; `Sync:MaxDisablePercent` (default 20: a full sync never switches off more of the active accounts in one run —
a short directory read is not a mass departure; raise it once for a real one). `keygen` writes the key for its owner only and never
overwrites an existing file. `install` (docs/00 D50) runs the agent as `NT SERVICElueid-connect` or a dedicated system user
in a systemd sandbox; it reads a relative `KeyFile` from the program folder and keeps its state in ProgramData / `/var/lib/<name>`.
Dev acceptance: `python scripts/dev-connect-check.py`; service install: `python scripts/dev-connect-service-check.py` (systemd in a
container) and `scripts/dev-connect-service-check.ps1` (elevated, real Windows service).

## Integration packages (Phase 5)

- .NET products: `src/BlueID.AspNetCore` (`services.AddBlueId(...)`, `app.MapBlueIdEvents()`, `RequireBlueId(...)`).
- Single-page apps without a BFF: `clients/js` (`@blueid/client`): `cd clients/js && npm install && npx vitest run`.
- How to integrate (BFF, events, app passwords): `docs/11-huong-dan-tich-hop.md`; contract: `docs/05`.
- End-to-end in a real browser: `python scripts/dev-events-check.py [shot-dir]` with `scripts/dev-run.sh web|api|sample` running.

## Dev environment (Phase 0)

Requirements: Docker, .NET SDK 10.0.405, Node 22, Python 3.

```sh
python scripts/dev-gen-ldap.py                     # OpenLDAP seed (10 000 users, git-ignored)
docker compose -f deploy/docker-compose.dev.yml --env-file deploy/.env.dev up -d
sh scripts/dev-phase0-check.sh                     # PHASE 0 CHECK: PASS
```

Add to the hosts file: `127.0.0.1 id.blue.test sample.blue.test idp.doitac.test localhost.emobix.co.uk`.

| Service | URL (host) |
|---|---|
| BlueID (issuer) | https://id.blue.test:54443 |
| Mail catcher (Mailpit) | http://127.0.0.1:54025 |
| Reference IdP (Keycloak, realm `doitac`) | http://idp.doitac.test:54080 |
| OpenLDAP | ldap://127.0.0.1:54389 (`cn=admin,dc=doitac,dc=test`) |
| OpenID conformance suite | https://localhost.emobix.co.uk:8443 |
| PostgreSQL / Valkey | 127.0.0.1:54432 / 127.0.0.1:54379 |

Dev credentials are in `deploy/.env.dev` (dev only, test domains only).

Other products (BlueMail, BlueChat, BlueDrive, BlueSite…) running BlueID for their own development: `docs/12-moi-truong-phat-trien-cho-san-pham.md`.

BlueID compared with Microsoft Entra ID, feature by feature, and the plan for the gaps: `docs/13-so-sanh-entra-id.md`.
Where the project stands and what is left: `docs/14-ban-giao.md`.

## Run BlueID (Phase 1)

```sh
cd web && npm ci && npm run build && cd ..      # portal → src/BlueID.Web/wwwroot/portal
sh scripts/dev-run.sh web                        # migrates + seeds, http://localhost:5090
sh scripts/dev-run.sh api                        # http://localhost:5091 (start after web)
python scripts/dev-smoke-login.py                # SMOKE: PASS
```

Open https://id.blue.test:54443/ (Caddy, internal CA). Sample accounts: `admin@acme.test` (vi) and
`admin@bluemail.test` (en), password `Sample-User-Pass-2026`; platform `admin@blue.test` / `Kestrel-Dev-Pass-2026`
(must change at first sign-in). Tests: `dotnet test BlueID.slnx` (Docker needed), `cd web && npx vitest run`.

Production: `deploy/docker-compose.yml` + `deploy/.env.example`; image `deploy/docker/blueid.Dockerfile`.

## OAuth / OIDC (Phase 2)

```sh
sh scripts/dev-run.sh sample                     # sample product on https://sample.blue.test:54443 (after web)
sh scripts/conformance/run.sh [plan-filter]      # OpenID conformance suite, 5 profiles (needs .cache, see CLAUDE.md)
```

Discovery: https://id.blue.test:54443/.well-known/openid-configuration · contract: `docs/05` (1.1).
