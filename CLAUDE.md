# CLAUDE.md — working notes for BlueID

Specification: `PROMPT_BlueID_ClaudeCode.md` (authoritative; work phase by phase, section 13, no skipping).
Decisions: `docs/00-quyet-dinh-ky-thuat.md`. Bugs (including our own): `docs/08-so-loi.md`.
Integration contract: `docs/05-hop-dong-tich-hop.md` — any change to claims, events or APIs goes there first
(MINOR bump, history row, contract test). Never a breaking change inside a major version.

## Ground rules (from the spec)
- OAuth/OIDC core = OpenIddict on ASP.NET Core Identity; crypto only from `System.Security.Cryptography`.
  Own code: directory, tenants, MFA (TOTP, WebAuthn), SCIM, SAML (on `SignedXml`), events, policies, UI, packages.
- PKCE S256 for every client, no implicit/hybrid-front-channel/ROPC, exact redirect URI match.
- No stubs, no TODOs. When a decision is needed: decide (safer option), record it in docs/00, continue (owner's
  instruction 2026-11-25).
- `tenant_id` in every business table; "only one …" rules are DB unique constraints; concurrency tests truly parallel.
- Every directory write through `IDirectoryWriter` (change_log + events.outbox in the same transaction).
- Secrets compared with `CryptographicOperations.FixedTimeEquals`. Never log passwords, OTPs, tokens, secrets.
- Code/comments/commits in English; docs in Vietnamese. Commit per phase `phase-N: …`, push to `origin main`
  (https://github.com/minhhung19872002/BlueID — **public repo**: no production secrets, ever).

## Dev environment
- Docker network `10.78.0.0/24` (BlueMail uses 10.77), project `blueid-dev`; IP/port plan in docs/00 Z1.
- Issuer `https://id.blue.test:54443` via Caddy (alias inside the network, same port on the host).
  Host-run processes: BlueID.Web 5090, BlueID.Api 5091, sample product 5095.
- Conformance suite: prebuilt images `release-v5.3.4` + mongo 6.0.13 (mongo 7 breaks it, BUG-002); its run scripts
  are in `.cache/conformance-suite` (git-ignored clone of the same tag).
- LDAP seed: `python scripts/dev-gen-ldap.py` before the first `up` (generated file is git-ignored).
- Windows/Git Bash: prefix docker exec with absolute container paths with `MSYS_NO_PATHCONV=1`.
- BlueMail (reference for conventions and the embedded identity being replaced): `D:\Source\BlueMail`.

## Layout (Phase 1)
- `src/BlueID.Domain` entities · `Infrastructure` (EF context + migrations, PBKDF2 hasher, Identifiers (NFC/IDNA), audit
  chain, JSON localiser `Localization/Resources/{en,vi}.json`) · `Application` (MediatR features, `IDirectoryWriter`,
  PasswordService/SessionService/SignInService, web plumbing, seeder) · `Web` (Razor sign-in, portal host) · `Api`
  (`/admin/v1`, `/me/v1`). Portal: `web/` (React + AntD), built into `src/BlueID.Web/wwwroot/portal` (git-ignored).
- Migrations: `dotnet ef migrations add <Name> -p src/BlueID.Infrastructure -s src/BlueID.Infrastructure -o Persistence/Migrations`.
  Never edit a committed migration. Unique indexes: explicit `ux_` names, mapped in `DirectoryWriter.SaveUniqueAsync`.
- New endpoint: `[RequirePermission]` or `[SelfGuarded("why")]` (scan test). New error code: `error.<code>` in en+vi.
  New package: list it in docs/09 with the exact version (test). New setting: only together with the code that reads it.
- Stop host-run processes before `dotnet build/test` (they lock bin/): PowerShell
  `Get-CimInstance Win32_Process | ? CommandLine -match 'BlueID\.(Web|Api)' | % { Stop-Process -Id $_.ProcessId -Force }`.
- Portal through Caddy needs one origin: Playwright with `--host-resolver-rules=MAP id.blue.test 127.0.0.1`.
- Long heredocs with many quotes break the shell; never write C# `\n` escapes through Python heredocs (they become real
  newlines). Write scripts to the scratchpad with the Write tool, or use Edit.
- Production trial: `docker compose -p blueid-trial -f deploy/docker-compose.yml --env-file <trial.env> up -d` with
  `BID_HTTPS_PORT=59443` (58443 belongs to BlueChat), then `python scripts/dev-smoke-login.py https://localhost:59443`; `down -v` and prune images after.


## OAuth/OIDC (Phase 2)
- OpenIddict 7.9 pass-through: `src/BlueID.Web/Controllers/OidcController.cs` decides; claims only via
  `Application/OAuth/TokenClaims.cs` (= docs/05 5.3; a change there is a contract change). Server options:
  `Application/OAuth/OAuthServer.cs`; register resources/clients only through `ApplicationRegistry` (apps.* + oauth.*).
- Errors raised while OpenIddict *validates* are never redirected to the client (it marks the redirect URI validated only
  afterwards); anything that must reach the client (e.g. request_not_supported) is refused in OidcController.
- Single-use things go through `auth.used_tokens` (refresh token ids, client assertion jti). Signing keys: `KeyRing`
  (rotation, change token → OpenIddict options). Master key purposes: signing-keys, openiddict-encryption, data-protection.
- Back-channel logout: `BackchannelLogoutQueue` (call it wherever a session ends; `IDirectoryWriter` paths already do) and
  `BackchannelLogoutSender` (tests call `RunOnceAsync`).
- Conformance suite: `.cache/conformance-suite` (clone of tag release-v5.3.4) + `.cache/venv` (`python -m venv`, then
  `pip install httpx pyparsing`); `sh scripts/conformance/run.sh <filter>`, `python scripts/conformance/summary.py <plan>`.
  Its run-test-plan.py splits arguments on ":" — keep the config path relative (Windows drive letters). Restart
  `dev-run.sh web` after code changes before a run. Pending logout deliveries from older runs can hit the suite: mark them
  FAILED in the dev DB if a client's URI changed while the web was down.
- Dev hosts: host-run processes map dev names through BID_DEV_HOSTS / SAMPLE_DEV_HOSTS (Development only); the browser
  needs the hosts-file line from README (or Playwright `--host-resolver-rules`).
- Never type `cat > file` without input in a shell command: it waits on stdin until the tool times out.

## MFA (Phase 3)
- Own code: `Infrastructure/WebAuthn` (CBOR, COSE, verifier), `Infrastructure/Security/Totp.cs`, password blocklist
  (`Security/Data/common-passwords.txt.gz`). Application: `MfaService`, `WebAuthnService`, `SignInService` (decides the second
  step, `CompleteAsync` ends every way in), `PasswordRules`/`PolicyReader`, `PasswordResetService`, `Mail/*` (queue + sender).
- Web pages: `/login` (passkey button), `/login/mfa`, `/login/enrol`, `/password/forgot`, `/password/reset`; state between
  steps = `PendingSignIn` ticket. Browser JS only in `wwwroot/js/webauthn.js` (CSP script-src 'self').
- WebAuthn RP ID/origin come from BID_ISSUER (tests: `id.test` / `http://id.test`; `tests/Shared/SoftAuthenticator.cs`).
- Real-browser check: `python scripts/dev-webauthn-check.py [shot-dir]` (dev web + api running, portal built).
- Mail: BID_SMTP_* (dev → Mailpit, UI 127.0.0.1:54025); tests record mail (`stack.MailToAsync`).
- Seed/test passwords must pass the policy (no part of the user's name ≥ 4 letters, not in the blocklist).
- acr_values are a preference list: first BlueID value counts (BUG-019).

## Directory (Phase 4)
- Writes: `Application/Directory/DirectoryWriter*.cs` (partial; one tenant advisory lock for membership/licence/dynamic-group
  changes). Reads: `DirectoryQueries` (shared by /admin/v1 and /directory/v1, delta). Filter language: `Directory/Filter.cs`
  (also dynamic group rules; one expression for SQL and memory).
- /directory/v1 uses bearer tokens (`DirectoryBearer`, `[RequireScope]`); admin user endpoints check `AdminReach` (org units).
- Tests: `DirectoryWorld` (tenant dir.test + clients), CoreDNS container for TXT (`StackFixture.DnsToken`).
- After `npm run build` restart `dev-run.sh web`: it reads portal index.html at start (else blank pages, BUG-020 probe).
- Python heredocs turn backslash-r / backslash-n escapes in C# strings into real newlines: use the Edit tool for those.
- Python `open(p, "w")` on Windows writes CRLF: pass `newline=""` (or the Edit tool). A CRLF `blueid-entrypoint.sh` breaks the image (the build
  copies the working tree); `git checkout -- <file>` rewrites a committed file with LF.

## Events, packages (Phase 5)
- Deliveries are inserted with the outbox row (`DirectoryWriter.ChangeAsync`); `EventPusher` (Web) pushes, `EventPoll` serves
  `/events/v1/poll`; SETs only via `Events/SecurityEvents.cs` `SetFactory`. App passwords: `Auth/AppPasswords.cs`; `/internal/v1`
  in `Api/Controllers/InternalController.cs` (caller = first-party app with `resource_id`).
- `src/BlueID.AspNetCore` references no BlueID code (contract only); the sample uses it. `clients/js` = `@blueid/client`
  (`npm install` needs its `.npmrc` legacy-peer-deps, BUG-023; `npx vitest run`).
- Tests: `stack.EventTarget` swaps the push receiver (null = sample); `ReceivedEvents` in the sample records what arrived;
  the sample reaches BlueID through a Caddy-like split handler (Web vs Api paths).
- Real-browser end-to-end: `python scripts/dev-events-check.py [shot-dir]` (dev web, api, sample running): disables a new
  acme.test user and expects the sample session to end in < 5 s. The browser flow uses PAR and form_post (BUG-024/025).

## Guests, exchange, device (Phase 6)
- Guests: `Application/Guests` (`GuestAccess` rules + cross-tenant settings, `Invitations` mail/codes), writer partial
  `DirectoryWriter.Guests.cs`; pages `/invite`, `/switch`, `/guest/signin` (`Web/Services/GuestSessions`). A guest session has
  `parent_session_id`; every way a session ends cascades to its guest sessions (keep it that way when adding one).
- Token Exchange: `OidcController.ExchangeAsync` + `ExchangeRules`; OpenIddict's authorized-party check is replaced by
  `AuthorizedParty` (subject tokens only). Device flow: `Pages/Device` + `DeviceRequests.cs`. Target rules: `OAuthTargets`.
- Key ring has RS256 and ES256 keys; `KeyRing.Active` is RS256, `ActiveOf("ES256")` for ES256 applications (`PerClientSigning`).
- Real-browser guest check: `python scripts/dev-guests-check.py [shot-dir]` (reads Mailpit at 127.0.0.1:54025).

## Portal and administration (Phase 7)
- /me/v1 additions: `Features/Me/MyAccountFeatures.cs`; admin: `Features/Admin/{InsightFeatures,AppFeatures,BrandingAndPlatformFeatures}.cs`,
  controllers `AdminInsightControllers.cs`, `AdminBrandingControllers.cs`. Consent withdrawal = writer + `OAuth/ConsentTokens`.
- Branding: `Tenant.Branding` jsonb + `tenant.logos`; sign-in pages get it via `Web/Services/BrandingLookup` (verified domains only);
  public `/branding/{tenant}/logo|theme.css` (`BrandingController`). Accent colours must contrast ≥ 4.5 with white.
- Portal: global CSS only in `web/src/portal.css` (BUG-029); new pages in `web/src/pages/{InsightPages,AppsPage,SettingsPage,PlatformOpsPage}.tsx`.
- Real-browser portal sweep: `python scripts/dev-portal-check.py [shot-dir]` (12 pages × 1366/375, CSP, branding).

## Conditional access (Phase 8)
- `Application/Access/ConditionalAccess.cs` is the only evaluator; call it from every new way in (lesson 8) and log refusals with
  `SignInService.LogPolicyBlockAsync`. Writes: `DirectoryWriter.Access.cs`; admin API `AdminAccessController` (`/admin/v1/access`).
- Policies are per tenant: tests that change them use their own tenant (`Phase8Tests`, ca.test) and clear them afterwards.
- jsonb columns normalise spacing: compare parsed JSON in tests, never text.

## Federation (Phase 9)
- `Application/Federation`: `Saml.cs` (SamlResponseValidator = the XSW rules of docs/00 D24; never read data outside the verified
  element), `OidcFederation` (RP, named HttpClient `blueid-federation`; tests swap it with `stack.FederationTarget`), `FederatedSignIn`
  (provider per domain, identity resolution/JIT, amr). Writes: `DirectoryWriter.Federation.cs`; admin API `AdminFederationController`.
- Web: `FederationController` (`/federation/{id}/start`, `/federation/oidc/callback`, `/federation/saml/acs|metadata`); request state in
  the protected `bid_fed` cookie. Home realm discovery in `Login` name step renders a meta-refresh page, never a redirect of the form
  post (BUG-032: form-action 'self'). A federated domain refuses BlueID passwords (`SignInService`).
- `System.Security.Cryptography.Xml` is in the .NET 10 shared framework: no PackageReference (NU1510).
- Real IdP check: `python scripts/dev-federation-check.py [shot-dir]` (dev web+api, Keycloak realm doitac; hosts line includes
  idp.doitac.test; it marks doitac.test verified directly in the dev DB).

## Completion (Phase 12)
- Several nodes: start-up work and outbound SCIM runs hold advisory locks; `ShutdownDrain` makes `/health/ready` fail on SIGTERM, sends
  `Connection: close`, waits `BID_SHUTDOWN_DRAIN_SECONDS` (tests set 0). Production compose: named copies web-a/b, api-a/b with Caddy
  active health checks (not `replicas`/`dynamic a`: no active checks there, BUG-038). HA trial: `scripts/ha-check.py <url> blueid-trial …`
  (sign-ins are paced under the 300/min per-address limit; wait a minute between runs). Trial port 59443 (58443 is BlueChat's).
- `BID_ROLE` (D30): `web` = HTTP only, `worker` = background senders only (+ /health), `all` = both (dev, tests). Production compose has a
  `worker` service and `valkey` (shared rate-limit counters, D29, `BID_VALKEY`). New background services: register only when
  `settings.RunsBackgroundWork`.
- Erasure: `PurgeUserAsync` must clear every new table that points at a user — `Phase12Tests` scans all uuid and text columns.
- Backup/restore: `scripts/ops/backup.sh|restore.sh`, real check `scripts/ops/backup-restore-check.py` (copy on web 5190 / api 5191).
- Upgrades (docs/04 4b): `scripts/ops/upgrade-check.py <url> --save|--compare state.json --client id=redirect…` before/after; rehearse with the
  old image tag in a throwaway compose project (`-p blueid-upg`, trial env) before touching a real install. A rehearsal with real product addresses maps them
  to 127.0.0.1 (`extra_hosts` of web, api, worker): its worker delivers events and logouts (BUG-191).
  `dev-run.sh` takes BID_RUN_DB, BID_RUN_WEB_PORT, BID_RUN_API_PORT, BID_RUN_CONFIGURATION.
- Performance: `tests/perf/prepare.py` (measurement DB, Release, tokens) → k6 `grafana/k6:1.4.2` → `prepare.py stop` (drops the DB).
  `prepare.py stop` also kills 5190/5191: do not run it between two measurements that share refresh chains.
- Docs added: 01 (users), 02 (administrators), 03 (backup, keys, master key loss), 04 (install, HA), 10 (ASVS L2).

## Third-party applications (Phase 11)
- SAML IdP: `Application/Apps/SamlIdp.cs` (per-tenant `SamlCertificates`, `SamlIdpMessages`, `AppAccess`), `Web/Controllers/SamlIdpController.cs`
  (`/saml/{tenantId}/metadata|sso|continue|apps/{id}/start`). Tests read its responses with the Phase 9 `SamlResponseValidator`.
- Assignment: `apps.assignments`; OIDC apps check `AssignmentRequired` in `OidcController` at authorize and refresh.
- Outbound SCIM: `Apps/OutboundScim` (Web background service; tests call `RunAsync` with `stack.OutboundTarget` as the fake application).
- Writes: `DirectoryWriter.Apps.cs`; admin API `AdminEnterpriseAppsController` (`/admin/v1/enterprise-apps`); portal `EnterpriseAppsPage.tsx`.
- SAML SLO, signed requests, encrypted assertions (D51, contract 1.21): `Federation/SamlProtocol.cs` (bindings, logout messages, XML
  encryption), `Federation/SamlSingleLogout.cs` (records `apps.saml_sessions` / `auth.federated_sessions`, builds the steps), browser walk
  `Web/Services/SamlLogoutChain.cs` (cookie `bid_slo`). A new way to end sessions that the person asked for should build steps too
  (as `/logout`, `/connect/logout`). Incoming LogoutRequests are always signed. Real check: `python scripts/dev-saml-slo-check.py`.
- Keycloak dev also answers on https://idp.doitac.test:54443 through Caddy (host name taken from the request, BUG-037); scripts that fetch it
  over 127.0.0.1:54080 must send `Host: idp.doitac.test:54080`. Real SP check: `python scripts/dev-saml-idp-check.py`.

## Provisioning (Phase 10)
- SCIM: `Application/Scim` (`ScimFilter` → expression tree, `ScimPatch` on the JSON form then saved like PUT, `ScimService` scoped by
  source: token clients own SCIM objects, agents own LDAP_SYNC). Api: `ScimController` `/scim/v2/{tenantId}`, `AgentController`
  `/agent/v1/{tenantId}`, guarded by `[RequireProvisioningClient(area)]` (caller + body in HttpContext.Items). Writes: `DirectoryWriter.Provisioning.cs`.
- Agent requests are JWTs bound to method, path+query and body hash (`ProvisioningAuth`); tests sign them like `SignedClient` does.
- SCIM versions/sort (D52): `Scim/ScimVersions.cs`. A new attribute a resource shows from another table must feed its version there; If-Match
  writes run in `GuardedAsync` (tenant directory lock + row lock); a new SCIM write path takes `ifMatch` the same way.
- Pass-through: `Provisioning/PassThrough` (JWE to the agent key, claim erases the ciphertext); `SignInService` uses it for LDAP_SYNC people
  whenever the tenant has a pass-through agent — never falls back to a local password.
- `src/BlueID.Connect` references no BlueID code. Integration tests run its `SyncEngine`/`PassThroughWorker` with a fake directory
  (`Phase10ConnectTests`); the real OpenLDAP 10 000-person check is `python scripts/dev-connect-check.py` (dev web+api, Caddy reloaded
  after a Caddyfile change: `docker restart blueid-dev-caddy-1`; Connect built). Its `BlueId:ResolveTo` replaces a hosts-file line.
- Connect as a service (D50): `ServiceInstaller` (`install`/`uninstall`, `run --name` under the .NET host). Real checks:
  `python scripts/dev-connect-service-check.py` (systemd PID 1 in a container) and `scripts/dev-connect-service-check.ps1` (needs an elevated
  prompt: `Start-Process pwsh -Verb RunAs -Wait -ArgumentList ...`, the owner clicks UAC; result in `.cache/connect-service-check.log`).


## Products and packages (Phase 12, contract 1.18)
- Blue product resources: `OAuthSeeder.Products` (BID_RESOURCE_MAIL/CHAT/DRIVE/SITE); a new product there is a contract change. Their
  first-party apps come only from the operator file `BID_PRODUCT_CLIENTS_FILE` (`Seeding/ProductClients.cs`, D36; dev: `deploy/dev/products/`,
  git-ignored except the example, `dev-run.sh` adds it when present). Keys: `scripts/dev-product-key.py`, real check `scripts/dev-product-check.py`.
- Packages: `.github/workflows/release-packages.yml` on tags `v<contract MAJOR.MINOR>.<patch>` (D35); keep the csproj/package.json version on the
  contract version. Other products' dev setup: docs/12.
- Optional mTLS Caddy ↔ web/api: `docker-compose.internal-tls.yml` + `scripts/ops/internal-tls.sh` (D34); real checks `scripts/ops/internal-tls-check.sh`, HA from inside the network `scripts/ops/ha-check-in-network.sh` (OBS-003).
- Token lifetimes: only through `OAuth/TokenLifetimes.ForAsync` (tenant `policy.token_policies` + resource overrides, shorter wins) at every
  issue in `OidcController`; a new way to issue tokens must call it too.
- Platform tenant administration (D37–D41): subscriptions over time `Directory/SubscriptionMonitor` (licences count only with a live
  subscription — `Licensing.EffectiveAsync`), wizard `Features/Tenants/TenantFeatures.cs` (initial domain `{slug}.{BID_PLATFORM_DOMAIN}`,
  `BID_DATA_REGIONS`), tenant page + product status `TenantDetailFeatures.cs` (client `blueid-product-status`, docs/05 7.7), support sessions
  and purge `DirectoryWriter.Tenants.cs`, `TenantPurger`, `Web/Controllers/SupportController.cs`. Real-browser check:
  `python scripts/dev-tenant-admin-check.py` (resets the dev operator's password by mail if needed).
- Support sessions (D41, BUG-065): the marker comes from `sessions.support_grant_id` on every cookie check (`SessionCookie.SupportClaimAsync`), never
  from how the cookie was built; any new write path (API filter, Razor POST) must refuse via `SessionCookie.SupportWriteRefused`. Tenant export
  drops secret-looking columns and jsonb properties (`TenantExport.IsSecret`): name new secret columns so they match, or add the table to `SkippedTables`.
- Legal holds are per product (`directory.legal_holds`, BUG-099): `users.legal_hold_until` is only the latest live one, written by
  `SetLegalHoldAsync`; never set the column directly.
- Array claims (amr, roles, lic, groups, xms_cc) go through `TokenClaims.SetArray` (JSON_ARRAY, BUG-056); read them with `TokenClaims.HasValue`.

## Contract 1.19 (public product clients, resource accounts)
- Public clients: `"type": "public"` entries of `BID_PRODUCT_CLIENTS_FILE` (`ProductClient.PublicClientRedirect`, D43): code + refresh, the
  product's resource only. `/internal/v1` and `/events/v1/poll` take only a product's **confidential** app — keep that on new product APIs.
  Refresh lifetime of public clients: `publicClientRefreshTokenDays` (`TokenLifetimes.From(..., publicClient)`).
- Resource accounts are users (`AccountType.Resource`, `ResourceKind`, D44). Never sign in: `SignInService.AccountGate`, `SessionService.CreateAsync`
  and session checks refuse them — a new way in must end in `CompleteAsync`/`CreateAsync`; anything that gives a credential calls
  `EnsureCanSignIn` in the writer. No licences (`Licensing` filters them; new seat/holder queries must too). Owner = `ManagerId`.
- Directory filter strings use double quotes (`accountType eq "RESOURCE"`); single quotes are taken literally (`filter_invalid`).
- Tests: `Contract119Tests`; product clients of the stack fixture include `bluedrive-desktop` (loopback) and `bluedrive-mobile`.
- BlueSite is part of the BlueDrive resource (D45): `BID_RESOURCE_SITE` only triggers `ApplicationRegistry.MergeResourceAsync` at start; a new
  table pointing at `apps.resources.id` with lasting meaning must be added to that merge.
- Platform products read one tenant's directory with client credentials `tenant=<tid>` (`ProductTenants`, checked at issue and in `DirectoryAuth`).
- Sample licences: `BID_SEED_SAMPLE_LICENSES=true` (dev only; the test stack leaves it off).
- Contract 1.20: `/directory/v1/orgUnits/delta` (same delta machinery, object type `org_unit`); SKU limits (`Directory/SkuLimits`, `skuLimits` in the
  product file, `limits` on subscriptions) are opaque named numbers — never interpret them in BlueID.
- Master key in Vault/OpenBao (D48): `Infrastructure/Security/VaultMasterKey` (Transit unwrap at start, AppRole decrypt-only), ops script
  `scripts/ops/vault-master-key.py setup|wrap|check`; tests `VaultMasterKeyTests` run a real `hashicorp/vault:1.18.3` container.
- Package `BlueID.AspNetCore` (D49): XML docs ship in the NuGet (CS1591 fails the build); docs/11 section 7 is its behaviour contract — a new
  public interface needs a "### `IName`" section there (`PackageDocsTests`), a new guarantee needs a test in `PackageGuaranteeTests`. Shared
  store examples `samples/SharedStores` are compiled and run by `SharedStoreTests` (real PostgreSQL and Valkey).
- Page POSTs that continue the protocol (`/connect/`, `/saml/`) answer with a meta-refresh page (`ProtocolContinuationFilter`, BUG-122): Chrome
  applies form-action to redirects after a form. Real-browser check: `python scripts/dev-query-mode-check.py [base]`. To try new code without
  touching the shared dev DB: `createdb` a copy name (+ citext, pg_trgm), `BID_RUN_DB=<name> BID_ROLE=web BID_RUN_WEB_PORT=5190
  BID_RUN_CONFIGURATION=Release sh scripts/dev-run.sh web`, browse http://127.0.0.1:5190, then `dropdb`.

## BlueAdmin (contracts 1.22–1.25, D55–D60)
- `/admin/v1` takes the admin center's delegated bearer token (`Web/AdminBearer.cs`, `admin.read`/`admin.readwrite`): same principal as the
  cookie, roles still decide. Product `*.admin` scopes and `AdminCenter.Read` are reserved for the app of `BID_RESOURCE_ADMIN` (`OAuth/AdminCenter.cs`).
- `/admin/v1` is contract: `docs/openapi/admin-v1.json` must equal `/admin/v1/openapi.json` (`AdminOpenApiTests`); after changing the admin
  API run that test with `BID_UPDATE_CONTRACT=1` and record it in docs/05 section 14. Admin roles go to people, or to groups made for it (1.86).
- Contract 1.24 (D57, BlueMail R10): `DirectoryWriter.ConvertToSharedMailboxAsync` turns a person into a SHARED_MAILBOX (same id/addresses).
  A new table holding a way to sign in, a role or a licence of a person must be cleared there too (as in `PurgeUserAsync`).
- Dev-only platform operator `e2e-operator@blue.test` (BlueAdmin B-21, D58): `BID_SEED_DEV_OPERATOR`, seeded only in Development.
- Contract 1.25: deleted groups restorable 30 days (`DirectoryWriter.GroupRestore.cs`; whatever is soft-deleted with a group must carry the group's exact
  `DeletedAt`); tenant self-service reset policy (`PolicyReader.SelfServiceResetAsync`, enforced only in `PasswordResetService`).

## BlueChat, BlueOffice, BlueAdmin (contracts 1.26–1.29, D61–D68)
- Guests invited by a person through a product: `Guests/GuestInvitationRules` (tenant policy + both cross-tenant sides), `Invitations.InviteForPersonAsync`,
  `POST /directory/v1/guests/invitations` (delegated `directory.guests.invite`, exchanged by any first-party product without a rule).
- Tab APIs `api://{clientId}`: `OAuth/TabApis` (pre-authorized Blue product resources; replaces OpenIddict's Exchange.ValidateResourcePermissions
  only for those), `OidcController.TabExchangeAsync`. External access/direct connect: extra keys in `policy.cross_tenant` jsonb, partner null = default,
  `GuestAccess.ExternalDecisionAsync`; a guest-only write must keep them (`SetCrossTenantPolicyAsync`). BlueOffice = `BID_RESOURCE_OFFICE`.
- Product admin roles (1.27, D66): `AdminRoles.ProductAdmins`, empty permissions, tenant-wide; a new Blue product adds one there.
- Group policy (1.28, D67): `policy.group_policies`; naming via `GroupNaming.Apply` in `CreateGroupAsync`/`UpdateGroupAsync` only (a new way to
  create or rename groups must pass there); SCIM/LDAP groups and privileged groups are outside. Expiry is computed (`GroupExpiry.ExpiresAt`), never
  stored; `GroupExpiryMonitor.RunOnceAsync` reminds/deletes (tests call it). Anything that brings a group back must reset `RenewedAt` like restore.
- Licence auto-claim (1.29, D68): `LicenseAutoClaim.TryAsync` from `DirectoryClaims.ForUserAsync` (every user token for a resource), in its own DI scope
  (the writer clears the change tracker on failure). Members only, once per person and SKU (any past direct assignment row stops it).
- Dev runs Debug (`dev-run.sh`), tests Release: `dotnet test -c Release` works with dev still running; stop dev only for a Debug build or migrations
  that dev must not see yet.
- Contract 1.30 (D69): optional person fields `pronouns`/`namePronunciation` only while `policy.profile_field_policies` has them on (writer refuses
  `profile_field_disabled`, queries hide them; turning one off erases it). A new optional person field follows the same policy pattern and is
  cleared in `PurgeUserAsync`. `profile.helpdesk` is kept when a PATCH omits it (older clients); `{}` clears it.
- Contract 1.31 (D70): public product clients may set `"deviceCode": true` (device grant, redirect URIs optional). The admin center's
  built-in exchange (`AdminCenter.ExchangeScopesAsync`) gives reserved `admin.*`/`<sp>.admin` scopes only for subject tokens issued to its own
  first-party apps (`blueadmin-cli`); exchange rules still refuse those scopes. Dev `product-clients.json` has `blueadmin-cli`.
- Shared-dev exchange rules (D71): `BID_SEED_DEV_EXCHANGE_RULES` in `deploy/.env.dev`, Development only, created once per pair (a pair that ever
  had a rule is left alone). A product asking for a dev rule: add it there (owner's go), restart web.
- Contract 1.32 (D72): `AdminCenter.ExchangeScopesAsync` also gives delegated `directory.read`/`directory.readwrite` (never `.all`) for the
  directory; /directory/v1 still applies the person's roles. Token Exchange skips OpenIddict's per-app scope/resource permissions (BUG-128):
  the platform rule and the built-in exchanges in `OidcController` decide — keep every new exchange path deciding there.
- Contract 1.33 (D73): admin consent requests `apps.consent_requests` (writer `DirectoryWriter.ConsentRequests.cs`, service `OAuth/ConsentRequests`
  for scopes and mails). Where a person may not consent, authorize redirects to `/consent` in request mode (never writes consent there);
  `prompt=none` and the device flow keep their errors. Decisions settle every pending request of the application.
- Contract 1.34 (D74): blocked applications `apps.blocked_applications` (writer `DirectoryWriter.BlockedApps.cs`). Every way that issues tokens in a
  tenant asks `OAuth/BlockedApps.IsBlockedAsync` (a new grant path must too) and answers `access_denied` + `BlockedApps.Description`, logging
  `app_blocked`; the API revokes the tenant's refresh tokens after the block (`ConsentTokens.RevokeTenantAsync`). Consents/assignments are kept.
- Contract 1.35 (D75): application catalog `apps.catalog_listings` (writer `DirectoryWriter.Catalog.cs`, service `Apps/AppCatalog`). Operators approve
  first; the catalog shows the approved snapshot (canonical JSON text). Changes are found by comparing snapshots (`AppCatalog.EffectiveStatus`), so a
  new field that other tenants should review must go into `CatalogSnapshot`. Reviews: `PLATFORM_ADMIN` + `PlatformGuard`.
- Contract 1.36 (D76, BlueChat R7): an organisation's confidential apps use client credentials only for resources whose app roles their own tenant
  assigned them (no scope, no `tenant`; `OidcController` decides, `TabApis.ResourcePermissions` lets it). Older apps get the grant at start.
- Contract 1.37 (D78, BlueChat R8): app tokens carry `app_displayname` (`TokenClaims.ForApplication`), a label only. A contract bump also bumps the
  `**Phiên bản hợp đồng**` line at the top of docs/05 (release tags read it, BUG-132; `PackageDocsTests` checks it).
- Contract 1.38 (D79, BlueAdmin B-31): `launcher.read` of the admin center's resource is reserved; only the built-in exchange in `OidcController`
  (`AdminCenter.LauncherAllowed`, first-party product apps, members only) gives it.
- Language (D80): English unless the person chose (ui_locales, page picker cookie, own setting); never the browser or the tenant default.
  `ui_locales` is kept for the next pages in the browser-session cookie `bid_lang` (`Web/LanguageCookie`, BUG-215).
  Layout: `python scripts/dev-layout-check.py [shot-dir] [--only 375x812,...]` (every page, 375/768/1366/1920, light/dark; overflow,
  clipping, overlap) after any UI change — keep screenshots off C:. `LayoutGuardTests` keeps CSS from forcing boxes wider than 320 px.
- Accessibility (BUG-142): `python scripts/dev-a11y-check.py [--only 1366x768] [--pages ...]` (axe-core WCAG 2.1 AA, Tab focus rings, keyboard-only
  sign-in, RTL) after any portal UI change; colours only through the theme tokens in `App.tsx`, labels on every unlabeled field (`aria-label`).
- Contract 1.40 (D84, docs/13 Entra comparison): "stay signed in" = `auth.sessions.persistent`; every `SignInAsync` of the session cookie uses
  `IsPersistent = session.Persistent` (never `true`), the choice travels in `StaySignedIn` (cookie `bid_kmsi`), CA `neverPersistentBrowser` wins.
- Bearer paths (`AdminBearer`, `DirectoryAuth`, any new one) check the session only through `SessionService.LoadValidAsync` (BUG-144); a page that
  asks for the current password uses `SignInService.VerifyCurrentPasswordAsync` (lockout counters, BUG-143). Security sweep: `SecuritySweepTests`, docs/10.
- Application owners (contract 1.41, D105): `apps.app_owners`; `/me/v1/owned-applications/{id}/…` sends `EnsureMyOwnedApp` then the very
  admin command (same checks, audit with the owner as actor). A new per-app admin action that owners may do: add it there, nothing else.
- Extension attributes (1.41, D107): definitions `directory.extension_attributes`, values `users.extensions` jsonb (sorted keys) written only by
  `UpdateUserAsync` (`UserPatch.Extensions`); deleting a definition erases values + `user.updated` per holder. Not in tokens/SCIM/filters yet.
- Optional claims (1.41, D108): `OAuth/OptionalClaims.ApplyAsync` after `TokenClaims.ForUser` wherever an id_token is issued (authorize, refresh,
  device); id_token only, own-tenant people, `profile` scope, never first-party apps. A new way to issue id_tokens must call it too.
- Custom security attributes (1.41, D110): values in `users.security_attributes` (never in User DTO, /directory/v1, events, tokens, SCIM, export),
  only `ATTRIBUTE_ASSIGNMENT_ADMIN/READER` (not GLOBAL_ADMIN); audit names only. A new read path of users must not add that column.
- API roles (1.42, D112): `ClientApplication.ApiRoles` + `apps.api_role_assignments` (owner tenant only); tab exchange adds `roles` via
  `TabApis.RolesForUserAsync`. Rows go with the group's exact `DeletedAt`; purge and shared-mailbox conversion clear a person's rows.
- Self-service sign-up (1.42, D113): `policy.self_service_signup_policies` + `auth.signup_requests` (proof before any account), service
  `Auth/SelfServiceSignUp`, pages `/signup`, `/signup/complete`, writer `SignUpUserAsync` (create + spend + groups in one transaction). No session
  after sign-up; privileged/dynamic/synced groups never receive self-made people; purge clears the person's rows (by id and address).
- Caller's own roles (1.42, B-32, D114): `GET /admin/v1/me/admin-access` from `PermissionService.AssignmentsAsync` — same rule as RequirePermission
  (unit roles open only `Permissions.OrgUnitScoped`, reach = unit subtree). A change to what unit roles may do changes this answer too.
- Lifecycle workflows (1.42, D115): `Directory/LifecycleWorkflows.cs` (runner + hourly `LifecycleWorkflowMonitor`, tests call `RunDueAsync`), writer
  `DirectoryWriter.Lifecycle.cs`; dates `users.employee_hire_date/leave_date`. A new task type goes into `LifecycleTasks.ByKind` and must go through the
  writer, never hand out a credential, and keep skipping admin-role holders. Scheduled runs are claimed by `ux_lifecycle_runs_scheduled`.
- HR-driven provisioning (1.42, D116): SCIM Bulk `Scim/ScimBulk.cs` (in order, back-references only) + HR extension (`ScimResources.HrSchema`,
  `ScimService.ReadHr`); Bulk POST /Users upserts on the caller's own `externalId` (`UpsertUserAsync`). A new SCIM extension needs
  `ScimFilter.NormalizePath`, `ScimPatch.Resolve`, `ScimResources.Project`/`AllSchemas`/`ResourceTypes` (Schemas count in `Phase10Tests`).
- Certificate sign-in (1.42, D117): `Auth/CertificateSignIn.cs` (ticket/code, chain to the tenant's own roots, CRL), writer `DirectoryWriter.CertificateAuth.cs`,
  pages `/login/certificate` (only page of `BID_CERTAUTH_HOST`, needs the proxy secret header) and `/login/certificate/complete` (nonce cookie `bid_cba`).
  Caddy: `certauth-on.caddy` (prod, opt-in) / `Caddyfile.dev` site `certauth.id.blue.test`; the main site strips both headers — keep that on any new site.
- Password change grant (1.42, D119): `grant.requirePasswordChange` → `AccessDecision.PasswordChangeRequired` (part of `Satisfied`, not of
  `SatisfiedExceptTerms`). A new interactive way in sends the person to `SignInFinisher.ChangePasswordUrl`; one without a page refuses.
- Photos (1.43, D120, B-34): the sender crops and scales (exactly 48/96/240 px, PNG/JPEG, ≤ 256 KB each); BlueID only probes the header
  (`ImageProbe`), never decodes. Tests: `Contract143Tests`.
- Group addresses (1.44, D122, B-36): `user_addresses` rows with `group_id`; a Group answer comes only from `DirectoryQueries.GroupDtoAsync|GroupDtosAsync`
  (they load `addresses`). A primary change releases only the primary address. Tests: `Contract144Tests`.
- Licence errors (1.45, D123, B-37): `Licensing.ErrorsAsync` is computed, never stored; a new reason why an assignment gives nothing goes into
  `EffectiveAsync` and there together. Seats are never overdrawn (409), so "no seat" is not in the list. Tests: `Contract145Tests`.
- Licence requests (1.46, D124, B-38): `tenant.license_requests`, writer `DirectoryWriter.LicenseRequests.cs`, mails `Directory/LicenseRequests.cs`; approving assigns
  through `AssignLicenseAsync` in the same transaction. Tests: `Contract146Tests`.
- Support approval (1.47, D125, B-39): `tenants.support_approval_required` + `auth.support_requests`, writer `DirectoryWriter.SupportApproval.cs`; `GrantSupportAsync` itself
  refuses without an approved request, so any new way to open support passes there. Deciding needs `roles.write`. Tests: `Contract147Tests`.
- Groups in org units (1.48, D126, B-40): `groups.org_unit_id`; a group endpoint opens to unit roles only with `[RequirePermission(…, Units = true)]` and its handler must go
  through `AdminReach.GroupAsync` (new members/owners: `UserAsync`/`GroupAsync`); add it to the list in `Contract148Tests`.
- Owners invite guests (1.49, D127, B-42): `GuestInvitationPolicy.OwnersMayInvite`; every invitation by a person goes through `Invitations.InviteForPersonAsync` (`groupId` =
  a group they own, joined in the same transaction). What owners may manage themselves: `Directory/SelfServiceGroups` only. Tests: `Contract149Tests`.
- Scheduled subscription changes (1.50, D128, B-41): `tenant.subscription_changes`, writer `DirectoryWriter.SubscriptionChanges.cs`, made by `SubscriptionMonitor`. Any new place
  that stores a SKU per tenant must be added to `SwitchSkuAsync`; the end is only `validTo` (END is computed). Tests: `Contract150Tests`.
- Themes for groups (1.51, D129, B-43): `tenant.themes` + `tenant.logos.theme_id`, writer `DirectoryWriter.Themes.cs`; what a person sees comes only from `Directory/Themes.cs`
  (never the sign-in pages: they know no person yet). Pictures go through `EnsureLogo`/`ReplaceLogoAsync`. Tests: `Contract151Tests`.
- Profile card (1.52, D130, B-44): `profile_field_policies.card_fields`, all in `Directory/ProfileCards.cs`; a new field = one entry in `BuiltIn` + its value there + portal text
  `profile_card.field_<name>`. Never security attributes or the leave date. Tests: `Contract152Tests`.
- Ownerless groups (1.53, D131, B-45): `directory.group_owner_claims`, rules in `Directory/OwnerClaims.cs`, writer `DirectoryWriter.OwnerClaims.cs`; a new way to give a group an
  owner takes the tenant lock. App scope `AdminCenter.OwnerClaimsScope` is reserved for BlueAdmin. Tests: `Contract153Tests`.
- Service plans (1.54, D132, B-46): declared per SKU in the product file (`servicePlans`, `apps.resources.service_plans`), an assignment stores only what is off; all rules in
  `Directory/ServicePlans.cs` (`LicenseSet` from `EffectiveAsync`). A new place that copies or creates an assignment must keep `DisabledPlans`. Tests: `Contract154Tests`.
- Platform domains (1.55, D133, B-48): `domains.is_platform/is_fallback`, rules in `Directory/PlatformDomains.cs` (reserved names shared with slugs; a name is never handed to
  another tenant), writer `DirectoryWriter.PlatformDomains.cs`. Anything that treats a verified domain as proof of identity must exclude `IsPlatform`. Tests: `Contract155Tests`.
- Managed devices (1.56, D134, BlueDrive R16): `Auth/ManagedDevices.cs`, `Web/Controllers/DeviceCheckController.cs`; state on `auth.sessions.device_*`, claim `managed_device` (absent = not
  known). CAs are for people or for devices (`ForDevices`), never both. A new way to issue tokens gives the claim only when the application runs on the session browser's
  device. Tests: `Contract156Tests`.
- Own licence request process (1.57, D135, B-49): `policy.license_request_policies`; refused in `RequestLicenseAsync` itself, waiting requests are still decided. Tests: `Contract157Tests`.
- Use reports (1.58, D136): every way that opens an application logs `LogTokenIssuedAsync` with its client id (authorize, device code, refresh, SAML); a new way in must too. The
  sign-in page's own row never names an application. Tests: `Contract158Tests`.
- Filter by extension attributes (1.59, D137): `extensions.<name>` through `db.WithExtensionsAsync` before every `Filter.Parse` on users; never the security attributes.
  `JsonText.Of` is one meaning for SQL and memory. Tests: `Contract159Tests`.
- Repeating access reviews (1.60, D138): the newest round holds `next_start_at`; `RepeatAccessReviewsAsync` (called by `AccessReviewMonitor`, which sends the mails) starts the next
  through `StartAccessReviewAsync`; a round that cannot start is skipped with `repeat_problem`. Tests: `Contract160Tests`.
- Requests to join private groups (1.61, D139): `directory.group_join_requests`, opt-in per group by an owner; which groups and requests count comes only from
  `Directory/GroupJoinRequests.cs` (`Open`, `Waiting`), writer `DirectoryWriter.JoinRequests.cs`. A group that takes none answers 404. Tests: `Contract161Tests`.
- Access packages with two approvals (1.62, D140): who decides comes only from `AccessPackageRules.MayApprove` / `AtSecondStep`; a request stays PENDING between the steps
  (`first_decided_*`). Tests: `Contract162Tests`.
- Approval of role activations (1.63, D141): `policy.role_activation_requests`; which ones count and who decides come from `Directory/RoleActivationRequests.cs`; a role becomes
  active only in `DirectoryWriter.StartActivationAsync`. Tests: `Contract163Tests`.
- My data export (1.64, D142): a new entity with `UserId` goes into `ExportMyData` or, with its reason, into the list of `Contract164Tests`. Jobs that take something from people
  because nobody answered must skip suspended tenants (BUG-160).
- Mail health (1.65, D144): `GET /admin/v1/platform/mail-health`, rules in `PlatformHandlers.Handle(GetMailHealth)`; a broken mail server never fails `/health/ready`. Tests: `Contract165Tests`.
- Extension attributes over SCIM (1.66, D145): `ScimService.ReadOrganisationAsync`; block absent on PUT/POST = untouched, present = the whole set. Never the security attributes. Tests: `Phase10OrganisationTests`.
- Extra fields of the SCIM push (1.67, D146): `Apps/OutboundAttributes.cs` (sources, allowed targets), nothing extra by default; a new source must not be a security attribute, a new core target must not decide access. Tests: `Phase11Tests`.
- Group push (1.68, D147): `apps.provisioned_groups`, `OutboundScim.PushGroupsAsync` after the people; a group of the same name that BlueID did not create is never taken over. Tests: `Phase11GroupPushTests`.
- Background work (BUG-168..171): one item (tenant, application, person) that fails is logged and never stops the others (writer loops: `DueItemAsync`); outside calls have a time limit and a lane
  per receiver; what already happened is recorded with `CancellationToken.None`; work that is claimed first must be resumable (`LifecycleWorkflows.ResumeInterruptedAsync`). Tests: `BackgroundWorkTests`.
- Loops of a `BackgroundService` catch `when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)` (BUG-174): an HttpClient timeout is an OperationCanceledException, and one that
  escapes stops the host. `BackgroundWorkTests` scans the sources for the short form.
- Contract 1.69 (D148, BUG-177): products check 14-day cookies against the package's revocation store, so `RevocationRetention` is 31 days; never lower the default to the access token lifetime.
- Calls to addresses customers type in (BUG-178): register the HttpClient with `Limit(c, timeout, MB)` in `OAuthServer.cs`; a body read as a stream needs its own time limit; every failure of a customer's
  identity provider becomes a `FederationException` (refused sign-in), never a 500; an identity without a subject is nobody. Tests: `Phase9Tests`.
- Retention (D149, BUG-180): a new table that only grows (a queue, a log, mailed links) gets its line in `KeyRingRefresher.ForgetOldRowsAsync`; `ChangesKept` must stay longer than
  `DeltaTokenLifetime`. Tests: `Phase12HousekeepingTests`.
- Event health (1.70, D151): what operators must notice goes into `web/src/pages/PlatformAlerts.tsx` (every page), never only into a mail. Optional string options of the package treat
  "" as not set. Tests: `Contract170Tests`.
- Backup health (1.71, D153): `backup.sh` notes its start in the comment of the database, `GET /admin/v1/platform/backup-health` reads it (no table). Tests: `Contract171Tests`.
- Expiring credentials (1.72, D154): the report and the reminder mails (30, 7, 1 days) read `Monitoring/ExpiringCredentials.ListAsync`; a new thing with an end date goes there, plus
  `mail.credentials_expiring.kind_<kind>` and portal `reports.kind_<kind>`. Tests: `Contract172Tests`.
- Connection health (1.73, D155): `Monitoring/ConnectionHealth.LookAsync` says what does not work now, `ConnectionMonitor` keeps `auth.connection_problems` and mails once per outage. A new kind of
  connection goes into `LookAsync`, plus `mail.connections_broken.<KIND>_<PROBLEM>` and portal `connections.<KIND>_<PROBLEM>`. Tests: `Contract173Tests`.
- Background health (1.74, D156): every loop of a `BackgroundService` in Application calls `Monitoring.JobHealth.Ran("NAME")` after a good pass and `.Failed("NAME", e)` in its catch; the name goes into
  `JobHealth.Names` and portal `platform.job_<NAME>` (`BackgroundWorkTests` scans). Tests: `Contract174Tests`.
- Own HTTPS certificate (1.75, D157): `Monitoring/OwnCertificate` looks at BID_ISSUER from outside; only the platform tenant's list has it. Tests: `Contract175Tests`.
- Disk space (1.76, D158): `Monitoring/DiskSpace` (tests set `Read`); mails to operators go through `PlatformNotices.ToOperatorsAsync`. Every service in the production compose has `logging: *logging` (BUG-194). Tests: `Contract176Tests`.
- Audit chain (1.77, D159): `Monitoring/AuditChain` walks it daily; never UPDATE/DELETE `audit.audit_logs` (a migration included), never change `AuditWriter.ComputeHash`: old rows would show as forged. Tests: `Contract177Tests`.
- BlueID Connect (BUG-172, 173): `PassThroughWorker` answers up to 16 checks at once (one poller, slot first); a run that stops still sends its report, and `SyncReport.Error` keeps reports under the
  16 KB the server takes. The portal shows the report's `errors`: what an administrator must know goes there, not only into the agent's log. Tests: `Phase10ConnectTests`.
- Images (D152): `sh scripts/ops/scan-images.sh [blueid-image]`, weekly workflow `scan-images`. Front proxy header limit = Kestrel's (`max_header_size 40KiB`, BUG-183); read Caddy's breaking changes before a bump.
- Settings (BUG-163): what Application/Infrastructure/Api read must be in `appenv` of `deploy/docker-compose.yml` (`ComposeSettingsTests`); a stack where web and api share settings hides the gap.
- Tenant isolation (D143): `TenantIsolationSweepTests` calls every admin, account and directory operation of docs/openapi (and SCIM) with somebody else's ids; a new kind of object goes into its `Kinds` and `Seeds`.
- Portal coverage (BUG-198): a new admin or account endpoint gets its button in the portal too, not only in BlueAdmin (`PortalCoverageTests`). Policy cards: `web/src/pages/TenantPolicies.tsx`.
- Portal words (BUG-201): devices through `deviceName`, refusal codes through `failureText` (`web/src/readable.ts`); a new failure code of the sign-in log gets `failure.<code>` in en+vi.
  `canLeave` (1.78) must stay what `LeaveGroup` does (`Contract178Tests`).
- Role and permission names (BUG-203): `roleName`/`permissionName`; a new admin role or permission gets `role.*`, `role_about.*`, `permission.*` in en+vi (`PortalWordsTests`). The last active holder of
  GLOBAL_ADMIN or PLATFORM_ADMIN is never removed (`EnsureNotLastGlobalAdminAsync`, BUG-204): a new way to take a role or a person away calls it under the tenant lock.
- Portal dates (BUG-205): shown and typed only through `web/src/format.ts` (the person's time zone, never the browser's); `format.test.ts` scans the pages.
- Emergency accounts (1.79, BUG-206): who counts comes only from `Access/EmergencyAccess.cs`; the last usable one is kept by `EnsureNotLastGlobalAdminAsync` and `RemoveAdminRoleAsync`. Tests: `Contract179Tests`.
- Second platform operator (D160): only `blueid add-operator` inside a web container (`Seeding/OperatorCommand.cs`, docs/04 section 7); never an API or a portal button. Tests: `OperatorCommandTests`.
- Short names (1.80, D161): `tenant.tenant_slugs` holds present and former ones under one unique index and survives a purge; renamed only by `RenameSlugAsync`. Never look an organisation up by a fixed slug
  (it can change). Portal tiles of products: `Directory/LaunchTiles.cs`, declared in the product file. Tests: `Contract180Tests`.
- Backups (BUG-210, D162): `docker exec` can cut its output short with exit code 0, so anything written through it is read back whole (`backup.sh`); copies on another machine:
  `backup-offsite.sh` (public key on the server, add-only; notes `blueid.offsite_backup` on the database for the portal, contract 1.81, D163, `Contract181Tests`). Checks: `backup-rotate-check.sh`, `backup-offsite-check.sh` (CI). Never export `MSYS_NO_PATHCONV` around native `openssl`.
- Mail retries (BUG-213, D164): `Mail/MailRetry` only; a new mail with a code or link that ends sooner than two days gets its line in `UsefulFor`. Tests: `MailRetryTests`.
- Returned mail (1.82, BUG-214, D165): `Mail/MailReturns.cs`, known by the random `MessageId` stored when queued (never derive or change it later). A mail that "left" is `Sent` or `Returned`. Tests: `Contract182Tests`.
- Release track (1.83, D166): `Directory/ReleaseTracks.cs` says who gets new features early; never a permission. Tests: `Contract183Tests`.
- Collaboration groups (1.84, D167): `GroupType.Collaboration` holds people only, guests only with `AllowGuests`; a new way to add members calls `EnsureMayJoinAsync`. Tests: `Contract184Tests`.
- Admin role event (1.85, D168): every path that changes `admin_role_assignments` takes `LockTenantAsync` first in its transaction and ends with `AdminRolesChangedAsync`; what a token and the
  event say comes only from `AdminRoles.InTokens`. Tests: `Contract185Tests`.
- Admin roles of groups (1.86, D169): `groups.assignable_to_roles` (set at creation only); a member's role is its own `admin_role_assignments` row with `UserId` and `GroupId`, kept right only by
  `SyncGroupRolesAsync` (every path that changes such a group ends there). Never count rows with a `GroupId` for the last administrator or emergency accounts. Tests: `Contract186Tests`.
- Partners (1.87, D170): `Access/PartnerAccess.cs` says which roles may be delegated and whether an `AccountType.Partner` account works now; writer `DirectoryWriter.Partners.cs`. A new query of an
  organisation's people leaves these accounts out; a new way to give a credential, a licence or a token refuses them. Tests: `Contract187Tests`; real browser: `python scripts/dev-partners-check.py [shot-dir]`.
- Manager and direct reports in `/admin/v1` (1.88): `DirectoryQueries.ManagerAsync|DirectReportsAsync` take the reach of the administrator; a new read that names other people passes it too. Tests: `Contract188Tests`.
- Pages between sign-in and code (BUG-218): a pushed request (PAR) keeps its `prompt`/`max_age` and hides its parameters from the URL, so a new step in `OidcController` returns through
  `AuthorizeUrlWithout` (keeps the markers) with a marker of its own, and gets what it shows as a parameter. Tests: `ReauthenticationLoopTests`.
- Guests in collaboration groups (1.89, D171): `CollaborationGuests.BlockedAsync` is the organisation's switch; who joins by hand passes `EnsureMayJoinAsync`, by a rule the two `RecomputeDynamic*`;
  products read `guestAccess`, never `allowGuests`. Tests: `Contract189Tests`.
- Contract 1.90 (D172): every `error.*` text has its code in docs/05 section 12, every portal `failure.*` in 12.2 (`ContractCodesTests`). Unknown body fields are ignored unless the
  caller sends `Prefer: handling=strict` (`Web/StrictBody.cs`); never refuse them by default. Tests: `Contract190Tests`.
- `IgnoreQueryFilters` on any table of a LINQ query switches the tenant and the deleted filter off for the whole query (BUG-217): then write both conditions out, or read the names in a query of their own.
- Portal tabs: `web/src/PageTabs.tsx`, never antd's `Tabs` directly (BUG-147).
