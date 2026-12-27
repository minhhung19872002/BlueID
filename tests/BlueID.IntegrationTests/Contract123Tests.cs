using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.23 (BlueAdmin B-02…B-15, docs/00 D56): /admin/v1 with the admin center's delegated token, its *.admin scopes on the Blue
/// products, its own tenant tokens, max_age, the public status, the role catalogue and the administration additions.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract123Tests(StackFixture stack)
{
    private const string AdminClient = "blueadmin";
    private const string AdminRedirect = "https://admin.test/signin-oidc";
    private const string Drive = "https://api.drive.test";
    private readonly DirectoryWorld world = new(stack);
    private readonly OAuthHelper oauth = new(stack);

    private static string DirectoryResource => DirectoryWorld.DirectoryResource;

    private static JsonElement Payload(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement.Clone();

    private static string Assertion(RSA key, string client, string kid) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
    });

    /// <summary>The admin center signs the person in (code + PKCE + private_key_jwt) and gets a token for <paramref name="resource"/>.</summary>
    private async Task<TokenResult> AdminCenterTokenAsync(string cookie, string scope, string resource)
    {
        var (verifier, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(AdminClient, scope, resource, challenge, redirect: AdminRedirect));
        OAuthHelper.ErrorOf(a).Should().Be("none", a.Location ?? a.Body);
        return await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = AdminRedirect, ["client_id"] = AdminClient,
            ["code_verifier"] = verifier, ["resource"] = resource,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.AdminKey, AdminClient, "admin-test"),
        });
    }

    private Task<TokenResult> AdminCenterAppTokenAsync(string resource, string? scope, Guid? tenant)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = AdminClient, ["resource"] = resource,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.AdminKey, AdminClient, "admin-test"),
        };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        if (tenant is { } t)
        {
            form["tenant"] = t.ToString("D");
        }

        return oauth.TokenAsync(form);
    }

    private static string Code(JsonElement body) => body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    // ---- Bearer tokens follow every session rule at once (security sweep 2026-12-15) -------------------------------------------------

    [Theory]
    [InlineData("operator_disabled")]
    [InlineData("grant_ended")]
    [InlineData("session_expired")]
    public async Task Bearer_tokens_stop_at_once_when_their_session_no_longer_holds(string change)
    {
        // The admin center's token (/admin/v1) and a delegated directory token (/directory/v1) must apply the same session rules as the
        // cookie (SessionService): a support session ends with its grant or operator (BUG-069), and an expired session ends its tokens.
        await world.TenantAsync();
        var cookie = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var admin = await AdminCenterTokenAsync(cookie, "openid admin.read", DirectoryResource);
        admin.Status.Should().Be(HttpStatusCode.OK, admin.Body.ToString());
        var directory = (await world.UserTokenAsync(cookie, "openid directory.read", DirectoryResource)).AccessToken!;
        var sid = Guid.Parse(Payload(admin.AccessToken!).GetProperty("sid").GetString()!);

        var (_, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var session = await db.Sessions.IgnoreQueryFilters().SingleAsync(s => s.Id == sid);
            if (change == "session_expired")
            {
                await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sid).ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
            }
            else
            {
                var op = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == opUpn);
                var grant = new SupportGrant
                {
                    TenantId = session.TenantId, UserId = session.UserId, OperatorId = op.Id, OperatorName = opUpn, Reason = "bearer hardening check",
                    EndsAt = DateTimeOffset.UtcNow.AddMinutes(10), TicketHash = RandomNumberGenerator.GetBytes(32), TicketExpiresAt = DateTimeOffset.UtcNow,
                };
                db.SupportGrants.Add(grant);
                await db.SaveChangesAsync();
                await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sid).ExecuteUpdateAsync(s => s.SetProperty(x => x.SupportGrantId, grant.Id));
                (await world.CallAsync(admin.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK, "the grant holds");
                (await world.CallAsync(directory, HttpMethod.Get, "/directory/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK, "the grant holds");
                if (change == "operator_disabled")
                {
                    await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>().SetUserEnabledAsync(op.TenantId, op.Id, false, "left", BlueID.Application.Directory.Actor.System, default);
                }
                else
                {
                    await db.SupportGrants.IgnoreQueryFilters().Where(g => g.Id == grant.Id).ExecuteUpdateAsync(g => g.SetProperty(x => x.EndsAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
                }
            }
        }

        (await world.CallAsync(admin.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.Unauthorized, change);
        (await world.CallAsync(directory, HttpMethod.Get, "/directory/v1/users?top=1")).Status.Should().Be(HttpStatusCode.Unauthorized, change);
    }

    [Fact]
    public async Task BlueIDs_own_apis_refuse_forged_tokens()
    {
        // Security sweep 2026-12-15: the forged-token set of the sample API, now against BlueID's own resource servers. Each forgery starts
        // from a real token's claims; re-signing those claims with the real key is the control that the harness itself makes valid tokens.
        await world.TenantAsync();
        var cookie = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var adminToken = (await AdminCenterTokenAsync(cookie, "openid admin.read", DirectoryResource)).AccessToken!;
        var directoryToken = (await world.UserTokenAsync(cookie, "openid directory.read", DirectoryResource)).AccessToken!;
        var active = stack.Web.Services.GetRequiredService<BlueID.Infrastructure.Security.KeyRing>().Active;
        using var stranger = RSA.Create(3072);
        var publicPem = Encoding.UTF8.GetBytes(((RsaSecurityKey)active.Key).Rsa.ExportSubjectPublicKeyInfoPem());

        static string Resign(string real, SecurityKey key, string alg, Action<Dictionary<string, object?>>? change = null, Dictionary<string, object>? header = null)
        {
            var claims = JsonSerializer.Deserialize<Dictionary<string, object?>>(Base64UrlEncoder.Decode(real.Split('.')[1]))!;
            change?.Invoke(claims);
            var h = new Dictionary<string, object> { ["typ"] = "at+jwt" };
            foreach (var (k, v) in header ?? [])
            {
                h[k] = v;
            }

            return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(JsonSerializer.Serialize(claims), new SigningCredentials(key, alg), h);
        }

        static string Unsigned(string real) => Base64UrlEncoder.Encode("""{"alg":"none","typ":"at+jwt"}""") + "." + real.Split('.')[1] + ".";
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        foreach (var (real, path) in new[] { (adminToken, "/admin/v1/users?top=1"), (directoryToken, "/directory/v1/users?top=1") })
        {
            (await world.CallAsync(Resign(real, active.Key, SecurityAlgorithms.RsaSha256), HttpMethod.Get, path)).Status.Should().Be(HttpStatusCode.OK, "control: " + path);
            var forgeries = new Dictionary<string, string>
            {
                ["stranger key with the active kid"] = Resign(real, new RsaSecurityKey(stranger) { KeyId = active.Kid }, SecurityAlgorithms.RsaSha256),
                ["stranger key named by jku/x5u/jwk"] = Resign(real, new RsaSecurityKey(stranger) { KeyId = "attacker" }, SecurityAlgorithms.RsaSha256, header: new()
                {
                    ["jku"] = "https://evil.test/jwks", ["x5u"] = "https://evil.test/cert", ["jwk"] = JsonSerializer.Deserialize<JsonElement>(
                        JsonSerializer.Serialize(JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(stranger.ExportParameters(false))))),
                }),
                ["alg none"] = Unsigned(real),
                ["HS256 keyed with the public key"] = Resign(real, new SymmetricSecurityKey(publicPem) { KeyId = active.Kid }, SecurityAlgorithms.HmacSha256),
                ["expired"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, c => { c["exp"] = now - 300; c["iat"] = now - 1200; c["nbf"] = now - 1200; }),
                ["not yet valid"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, c => { c["nbf"] = now + 600; c["exp"] = now + 1200; }),
                ["another issuer"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, c => c["iss"] = "https://evil.test/"),
                ["another audience"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, c => c["aud"] = Drive),
                ["an id token presented as access token"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, header: new() { ["typ"] = "JWT" }),
                ["another tenant"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, c => c["tid"] = Guid.NewGuid().ToString("D")),
                ["another session"] = Resign(real, active.Key, SecurityAlgorithms.RsaSha256, c => c["sid"] = Guid.NewGuid().ToString("D")),
            };
            foreach (var (name, token) in forgeries)
            {
                var r = await world.CallAsync(token, HttpMethod.Get, path);
                r.Status.Should().BeOneOf([HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden], $"{name} at {path}");
            }
        }
    }

    // ---- B-02: /admin/v1 with a bearer token -------------------------------------------------------------------------------------

    [Fact]
    public async Task Admin_api_takes_the_admin_centers_token_and_the_administrators_own_roles_decide()
    {
        var tenant = await world.TenantAsync();
        var ownerCookie = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var read = await AdminCenterTokenAsync(ownerCookie, "openid admin.read", DirectoryResource);
        read.Status.Should().Be(HttpStatusCode.OK, read.Body.ToString());
        Payload(read.AccessToken!).GetProperty("scp").GetString().Should().Be("admin.read");

        var list = await world.CallAsync(read.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=5");
        list.Status.Should().Be(HttpStatusCode.OK, list.Body.ToString());
        var upn = "bearer-" + Guid.NewGuid().ToString("N")[..8] + "@" + DirectoryWorld.Domain;
        var newUser = new { userPrincipalName = upn, displayName = "Made by the admin center", password = "Copper-Harbour-Lantern-55", mustChangePassword = true };
        var refused = await world.CallAsync(read.AccessToken!, HttpMethod.Post, "/admin/v1/users", newUser);
        refused.Status.Should().Be(HttpStatusCode.Forbidden);
        Code(refused.Body).Should().Be("insufficient_scope");
        refused.Response.Headers.WwwAuthenticate.ToString().Should().Contain("admin.readwrite");

        // admin.readwrite: the write goes through, recorded as done by the person through the admin center; no CSRF header needed.
        var write = await AdminCenterTokenAsync(ownerCookie, "openid admin.readwrite", DirectoryResource);
        var created = await world.CallAsync(write.AccessToken!, HttpMethod.Post, "/admin/v1/users", newUser);
        created.Status.Should().Be(HttpStatusCode.Created, created.Body.ToString());
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var entry = await db.AuditLogs.IgnoreQueryFilters().Where(a => a.TenantId == tenant && a.Action == "user.created").OrderByDescending(a => a.Id).FirstAsync();
            entry.ActorName.Should().Be("via: blueadmin");
        }

        // A person without an admin role gets nothing more through the admin center than through the portal.
        var plain = await world.UserAsync("bearer.plain." + Guid.NewGuid().ToString("N")[..6]);
        var plainToken = await AdminCenterTokenAsync(await stack.CookieOfAsync(plain.UserPrincipalName), "openid admin.readwrite", DirectoryResource);
        var forbidden = await world.CallAsync(plainToken.AccessToken!, HttpMethod.Get, "/admin/v1/users");
        forbidden.Status.Should().Be(HttpStatusCode.Forbidden);
        Code(forbidden.Body).Should().Be("forbidden");

        // The session behind the token ends → the token stops at once (lesson 2).
        (await world.CallAsync(write.AccessToken!, HttpMethod.Post, $"/admin/v1/users/{plain.Id}/revoke-sessions")).Status.Should().Be(HttpStatusCode.OK);
        (await world.CallAsync(plainToken.AccessToken!, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Unauthorized);

        // Other tokens: an application token, a product's delegated directory token, junk.
        var appToken = await AdminCenterAppTokenAsync(DirectoryResource, "directory.read.all", tenant);
        appToken.Status.Should().Be(HttpStatusCode.OK, appToken.Body.ToString());
        (await world.CallAsync(appToken.AccessToken!, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Unauthorized);
        var spa = await world.UserTokenAsync(ownerCookie, "openid directory.read", DirectoryResource);
        var spaCall = await world.CallAsync(spa.AccessToken!, HttpMethod.Get, "/admin/v1/users");
        spaCall.Status.Should().Be(HttpStatusCode.Forbidden);
        Code(spaCall.Body).Should().Be("insufficient_scope");
        (await world.CallAsync("not-a-token", HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Only_the_admin_center_holds_the_admin_scopes()
    {
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        var (_, challenge) = OAuthHelper.Pkce();
        // Another product's application asking for them: refused before any code.
        var drive = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive", "openid admin.readwrite", DirectoryResource, challenge,
            redirect: "https://drive.test/signin-oidc"));
        OAuthHelper.ErrorOf(drive).Should().BeOneOf("invalid_scope", "invalid_request");
        var driveAdmin = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("bluedrive", "openid drive.admin", Drive, challenge,
            redirect: "https://drive.test/signin-oidc"));
        OAuthHelper.ErrorOf(driveAdmin).Should().BeOneOf("invalid_scope", "invalid_request");

        // A tenant application, an exchange rule, an assignment of the admin center's role: refused.
        var adminCookie = await stack.CookieOfAsync(DirectoryWorld.Admin);
        await world.TenantAsync();
        var token = await AdminCenterTokenAsync(adminCookie, "openid admin.readwrite", DirectoryResource);
        var register = await world.CallAsync(token.AccessToken!, HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Wants admin", kind = "confidential", redirectUris = new[] { "https://wants.example/cb" }, scopes = new[] { "admin.read" },
        });
        register.Status.Should().Be(HttpStatusCode.BadRequest, register.Body.ToString());
        register.Body.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("code").GetString()).Should().Contain("scope_product_only");

        await using var scope = stack.WebScope();
        var rules = scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ExchangeRules>();
        var exchange = () => rules.SetAsync("https://api.mail.test", Drive, ["drive.admin"], BlueID.Application.Directory.Actor.System, default);
        (await exchange.Should().ThrowAsync<BlueID.Application.Common.ValidationFailedException>()).Which.Errors.Should().Contain(e => e.Code == "scope_product_only");
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var driveId = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == Drive && r.DeletedAt == null).Select(r => r.Id).FirstAsync();
        var plain = await world.UserAsync("role.reserved." + Guid.NewGuid().ToString("N")[..6]);
        var assign = await world.CallAsync(token.AccessToken!, HttpMethod.Post, "/admin/v1/app-role-assignments",
            new { resourceId = driveId, role = BlueID.Application.OAuth.AdminCenter.ReadRole, userId = plain.Id });
        assign.Body.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("code").GetString()).Should().Contain("app_role_reserved");
    }

    private Task<TokenResult> AdminCenterRefreshAsync(string refreshToken, string? resource, string? scope)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = refreshToken, ["client_id"] = AdminClient,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.AdminKey, AdminClient, "admin-test"),
        };
        if (resource is not null)
        {
            form["resource"] = resource;
        }

        if (scope is not null)
        {
            form["scope"] = scope;
        }

        return oauth.TokenAsync(form);
    }

    // ---- B-04 / B-18: one sign-in, tokens for the products by refresh ---------------------------------------------------------

    [Fact]
    public async Task The_admin_center_refreshes_its_sign_in_into_a_products_admin_token_and_keeps_the_grant()
    {
        await world.TenantAsync();
        var signIn = await AdminCenterTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid offline_access admin.readwrite", DirectoryResource);
        signIn.RefreshToken.Should().NotBeNull(signIn.Body.ToString());

        // With the product's admin scope, or without a scope: a token for that product only.
        var drive = await AdminCenterRefreshAsync(signIn.RefreshToken!, Drive, "drive.admin");
        drive.Status.Should().Be(HttpStatusCode.OK, drive.Body.ToString());
        var at = Payload(drive.AccessToken!);
        at.GetProperty("aud").GetString().Should().Be(Drive);
        at.GetProperty("scp").GetString().Should().Be("drive.admin");
        at.GetProperty("bid_admin_roles").EnumerateArray().Select(r => r.GetString()).Should().Equal(AdminRoles.GlobalAdmin);
        var bare = await AdminCenterRefreshAsync(drive.RefreshToken!, Drive, null);
        bare.Status.Should().Be(HttpStatusCode.OK, bare.Body.ToString());
        Payload(bare.AccessToken!).GetProperty("scp").GetString().Should().Be("drive.admin");

        // The new refresh token still holds the sign-in: back to /admin/v1.
        var back = await AdminCenterRefreshAsync(bare.RefreshToken!, null, null);
        back.Status.Should().Be(HttpStatusCode.OK, back.Body.ToString());
        var dt = Payload(back.AccessToken!);
        dt.GetProperty("aud").GetString().Should().Be(DirectoryResource);
        dt.GetProperty("scp").GetString().Should().Be("admin.readwrite");
        (await world.CallAsync(back.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK);

        // Never a token for the old resource in answer to another one; never another of the product's scopes.
        (await AdminCenterRefreshAsync(back.RefreshToken!, Drive, "drive.read")).Error.Should().BeOneOf("invalid_grant", "invalid_request");
        var next = await AdminCenterRefreshAsync(back.RefreshToken!, null, null);
        (await AdminCenterRefreshAsync(next.RefreshToken!, "https://api.admin.test", null)).Error.Should().Be("invalid_target");

        // A sign-in without admin.read / admin.readwrite (even the admin center's) stays with its resource (docs/05 3.2): refused, and the
        // refused request does not use the refresh token up (BUG-104).
        var plain = await AdminCenterTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid offline_access directory.read", DirectoryResource);
        var moved = await AdminCenterRefreshAsync(plain.RefreshToken!, Drive, null);
        moved.Error.Should().Be("invalid_target", moved.Body.ToString());
        var stayed = await AdminCenterRefreshAsync(plain.RefreshToken!, null, null);
        stayed.Status.Should().Be(HttpStatusCode.OK, stayed.Body.ToString());
        Payload(stayed.AccessToken!).GetProperty("aud").GetString().Should().Be(DirectoryResource);
    }

    // ---- B-07: platform operators ------------------------------------------------------------------------------------------------

    [Fact]
    public async Task A_platform_operator_reaches_the_platform_api_and_the_token_says_PLATFORM_ADMIN()
    {
        var (cookie, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var token = await AdminCenterTokenAsync(cookie, "openid admin.read", DirectoryResource);
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        Payload(token.IdToken!).GetProperty("bid_admin_roles").EnumerateArray().Select(r => r.GetString()).Should().Contain(AdminRoles.PlatformAdmin);
        Payload(token.AccessToken!).GetProperty("bid_admin_roles").EnumerateArray().Select(r => r.GetString()).Should().Contain(AdminRoles.PlatformAdmin);
        var tenants = await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/platform/tenants");
        tenants.Status.Should().Be(HttpStatusCode.OK, tenants.Body.ToString());
        tenants.Body.GetProperty("data").GetArrayLength().Should().BeGreaterThan(0);

        // A customer tenant's global administrator does not.
        var other = await AdminCenterTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid admin.read", DirectoryResource);
        (await world.CallAsync(other.AccessToken!, HttpMethod.Get, "/admin/v1/platform/tenants")).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    // ---- B-04, B-06: product scopes and the admin center's own tokens -------------------------------------------------------------

    [Fact]
    public async Task The_admin_center_gets_product_admin_tokens_and_tenant_tokens_of_its_own()
    {
        var tenant = await world.TenantAsync();
        var delegated = await AdminCenterTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid drive.admin", Drive);
        delegated.Status.Should().Be(HttpStatusCode.OK, delegated.Body.ToString());
        var at = Payload(delegated.AccessToken!);
        at.GetProperty("aud").GetString().Should().Be(Drive);
        at.GetProperty("scp").GetString().Should().Be("drive.admin");
        at.GetProperty("bid_admin_roles").EnumerateArray().Select(r => r.GetString()).Should().Equal(AdminRoles.GlobalAdmin);

        // (b) A product's resource for one tenant: no scope, the role AdminCenter.Read, tid = that tenant.
        var product = await AdminCenterAppTokenAsync(Drive, null, tenant);
        product.Status.Should().Be(HttpStatusCode.OK, product.Body.ToString());
        var pt = Payload(product.AccessToken!);
        pt.GetProperty("tid").GetString().Should().Be(tenant.ToString("D"));
        pt.GetProperty("roles").EnumerateArray().Select(r => r.GetString()).Should().Equal(BlueID.Application.OAuth.AdminCenter.ReadRole);
        (await AdminCenterAppTokenAsync(Drive, "drive.read", tenant)).Error.Should().Be("invalid_request");
        (await AdminCenterAppTokenAsync(Drive, null, Guid.NewGuid())).Error.Should().Be("unauthorized_client");

        // (a) The directory of any active tenant (no SKU needed), read through /directory/v1.
        var directory = await AdminCenterAppTokenAsync(DirectoryResource, "directory.read.all directory.delta", tenant);
        directory.Status.Should().Be(HttpStatusCode.OK, directory.Body.ToString());
        var users = await world.CallAsync(directory.AccessToken!, HttpMethod.Get, "/directory/v1/users?top=5");
        users.Status.Should().Be(HttpStatusCode.OK, users.Body.ToString());

        // (c) Every active tenant in /internal/v1/tenants.
        var internalToken = await AdminCenterAppTokenAsync(DirectoryResource, "internal.tenants.read", null);
        var all = new List<string>();
        string? cursor = null;
        do
        {
            var page = await world.CallAsync(internalToken.AccessToken!, HttpMethod.Get, "/internal/v1/tenants?top=1000" + (cursor is null ? "" : "&cursor=" + cursor));
            page.Status.Should().Be(HttpStatusCode.OK, page.Body.ToString());
            all.AddRange(page.Body.GetProperty("data").GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetString()!));
            cursor = page.Body.GetProperty("data").GetProperty("nextCursor").GetString();
        }
        while (cursor is not null);
        all.Should().Contain(tenant.ToString("D"));

        // Another product keeps its rule: tenant= only for the directory.
        var drive = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "bluedrive", ["resource"] = Drive, ["tenant"] = tenant.ToString("D"),
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = Assertion(stack.DriveKey, "bluedrive", "drive-test"),
        });
        drive.Error.Should().Be("invalid_request");
    }

    // ---- B-08: max_age ------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Max_age_zero_asks_for_a_new_sign_in_and_auth_time_is_that_sign_in()
    {
        await oauth.EnsureClientsAsync();
        var cookie = await stack.CookieOfAsync("admin@acme.test");
        await Task.Delay(TimeSpan.FromSeconds(1.2));
        var (_, challenge) = OAuthHelper.Pkce();
        var request = OAuthHelper.CodeRequest("t-spa", "openid", null, challenge);
        request["max_age"] = "0";
        var a = await oauth.AuthorizeAsync(cookie, request);
        a.Location.Should().StartWith("/login?ReturnUrl=", "a session older than max_age signs in again");
        var marker = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("http://x" + Uri.UnescapeDataString(a.Location!["/login?ReturnUrl=".Length..])).Query)["bid_reauth"].ToString();

        var before = DateTimeOffset.UtcNow.AddSeconds(-1).ToUnixTimeSeconds();
        var fresh = await stack.CookieOfAsync("admin@acme.test");
        var (verifier, challenge2) = OAuthHelper.Pkce();
        var again = OAuthHelper.CodeRequest("t-spa", "openid", null, challenge2);
        again["max_age"] = "0";
        again["bid_reauth"] = marker;
        var done = await oauth.AuthorizeAsync(fresh, again);
        OAuthHelper.ErrorOf(done).Should().Be("none", done.Location ?? done.Body);
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(done.Location!)["code"], ["redirect_uri"] = OAuthHelper.Redirect,
            ["client_id"] = "t-spa", ["code_verifier"] = verifier,
        });
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        Payload(tokens.IdToken!).GetProperty("auth_time").GetInt64().Should().BeGreaterThanOrEqualTo(before);
    }

    // ---- B-09: public status ------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task The_status_endpoint_is_public_and_keeps_its_shape()
    {
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        var res = await c.GetAsync("/health/status");
        res.StatusCode.Should().Be(HttpStatusCode.OK);
        res.Content.Headers.ContentType!.MediaType.Should().Be("application/json");
        var body = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
        body.GetProperty("status").GetString().Should().Be("healthy");
        body.GetProperty("components").EnumerateArray().Select(x => (x.GetProperty("name").GetString(), x.GetProperty("status").GetString()))
            .Should().Equal(("sign-in", "healthy"), ("database", "healthy"));
        body.EnumerateObject().Select(p => p.Name).Should().Equal("status", "components");
    }

    // ---- B-10, B-11, B-03 additions -----------------------------------------------------------------------------------------------

    [Fact]
    public async Task An_administrator_of_some_units_learns_their_reach_and_manages_only_those_people_through_the_admin_center()
    {
        // Contract 1.42 (BlueAdmin B-32, docs/00 D114).
        await world.TenantAsync();
        var tag = Guid.NewGuid().ToString("N")[..6];
        var unit = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, "B32 unit " + tag, null, Application.Directory.Actor.System, default));
        var child = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, "B32 child " + tag, unit.Id, Application.Directory.Actor.System, default));
        var other = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, "B32 other " + tag, null, Application.Directory.Actor.System, default));
        var unitAdmin = await world.UserAsync("b32.admin." + tag);
        var inUnit = await world.UserAsync("b32.in." + tag);
        var inChild = await world.UserAsync("b32.child." + tag);
        var outside = await world.UserAsync("b32.out." + tag);
        await world.WriterAsync(async (w, t) =>
        {
            await w.SetOrgUnitAsync(t, inUnit.Id, unit.Id, Application.Directory.Actor.System, default);
            await w.SetOrgUnitAsync(t, inChild.Id, child.Id, Application.Directory.Actor.System, default);
            await w.SetOrgUnitAsync(t, outside.Id, other.Id, Application.Directory.Actor.System, default);
            await w.AssignAdminRoleAsync(t, unitAdmin.Id, Application.Security.AdminRoles.UserAdmin, AdminScope.OrgUnit, unit.Id, Application.Directory.Actor.System, default);
        });

        var token = await AdminCenterTokenAsync(await stack.CookieOfAsync(unitAdmin.UserPrincipalName), "openid admin.readwrite", DirectoryResource);
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        Payload(token.AccessToken!).TryGetProperty("bid_admin_roles", out _).Should().BeFalse("unit roles stay out of the claim (5.3)");

        var access = await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/me/admin-access");
        access.Status.Should().Be(HttpStatusCode.OK, access.Body.ToString());
        var data = access.Body.GetProperty("data");
        data.GetProperty("tenantPermissions").GetArrayLength().Should().Be(0);
        data.GetProperty("orgUnitPermissions").EnumerateArray().Select(x => x.GetString()).Should().Contain("directory.users.read").And.Contain("directory.users.write");
        var role = data.GetProperty("roles").EnumerateArray().Should().ContainSingle().Subject;
        role.GetProperty("role").GetString().Should().Be(Application.Security.AdminRoles.UserAdmin);
        role.GetProperty("scope").GetString().Should().Be("ORG_UNIT");
        role.GetProperty("orgUnitId").GetGuid().Should().Be(unit.Id);
        role.GetProperty("orgUnitName").GetString().Should().Be("B32 unit " + tag);
        role.GetProperty("orgUnitIds").EnumerateArray().Select(x => x.GetGuid()).Should().BeEquivalentTo([unit.Id, child.Id]);
        role.GetProperty("permissions").EnumerateArray().Select(x => x.GetString()!).Should().OnlyContain(p => p.StartsWith("directory.users.") || p.StartsWith("directory.groups."));

        // Only the unit's people, the units below included; the rest of the tenant does not exist for them.
        var list = await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/users?top=100");
        list.Status.Should().Be(HttpStatusCode.OK, list.Body.ToString());
        list.Body.GetProperty("data").GetProperty("items").EnumerateArray().Select(u => u.GetProperty("id").GetGuid())
            .Should().BeEquivalentTo([inUnit.Id, inChild.Id]);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, $"/admin/v1/users/{outside.Id}")).Status.Should().Be(HttpStatusCode.NotFound);
        var patched = await world.CallAsync(token.AccessToken!, HttpMethod.Patch, $"/admin/v1/users/{inChild.Id}", new { jobTitle = "Changed by the unit admin" });
        patched.Status.Should().Be(HttpStatusCode.OK, patched.Body.ToString());
        (await world.CallAsync(token.AccessToken!, HttpMethod.Patch, $"/admin/v1/users/{outside.Id}", new { jobTitle = "No" })).Status.Should().Be(HttpStatusCode.NotFound);
        // Contract 1.48: groups placed in the units are theirs too (none here); organisation-wide work stays refused.
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/groups")).Body.GetProperty("data").GetProperty("items").GetArrayLength().Should().Be(0);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/admin/v1/subscriptions")).Status.Should().Be(HttpStatusCode.Forbidden);

        // A tenant-wide administrator sees their roles with every permission; a person without a role gets an empty answer, not a refusal.
        var global = await AdminCenterTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid admin.read", DirectoryResource);
        var globalAccess = (await world.CallAsync(global.AccessToken!, HttpMethod.Get, "/admin/v1/me/admin-access")).Body.GetProperty("data");
        globalAccess.GetProperty("tenantPermissions").EnumerateArray().Select(x => x.GetString()).Should().Contain("roles.write");
        globalAccess.GetProperty("roles").EnumerateArray().Should().Contain(r => r.GetProperty("scope").GetString() == "TENANT");
        var plain = await AdminCenterTokenAsync(await stack.CookieOfAsync(outside.UserPrincipalName), "openid admin.read", DirectoryResource);
        var none = await world.CallAsync(plain.AccessToken!, HttpMethod.Get, "/admin/v1/me/admin-access");
        none.Status.Should().Be(HttpStatusCode.OK);
        none.Body.GetProperty("data").GetProperty("roles").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Roles_subscriptions_users_domains_passwords_and_the_profile_answer_what_the_admin_center_needs()
    {
        var tenant = await world.TenantAsync();
        var token = (await AdminCenterTokenAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), "openid admin.readwrite", DirectoryResource)).AccessToken!;

        // B-10: BlueID roles (people, tenant or unit) and the products' roles for people (people or groups); nothing reserved.
        var roles = (await world.CallAsync(token, HttpMethod.Get, "/admin/v1/admin-roles")).Body.GetProperty("data").EnumerateArray().ToList();
        var global = roles.Single(r => r.GetProperty("code").GetString() == AdminRoles.GlobalAdmin);
        global.GetProperty("source").GetString().Should().Be("blueid");
        global.GetProperty("assignableTo").EnumerateArray().Select(x => x.GetString()).Should().Equal(["USER", "GROUP"], "groups made for it, since contract 1.86");
        roles.Single(r => r.GetProperty("code").GetString() == AdminRoles.HelpdeskAdmin).GetProperty("scopes").EnumerateArray().Select(x => x.GetString())
            .Should().Equal("TENANT", "ORG_UNIT");
        var driveAdmin = roles.Single(r => r.GetProperty("code").GetString() == "Drive.Admin");
        driveAdmin.GetProperty("source").GetString().Should().Be("product");
        driveAdmin.GetProperty("resource").GetString().Should().Be(Drive);
        driveAdmin.GetProperty("assignableTo").EnumerateArray().Select(x => x.GetString()).Should().Equal("USER", "GROUP");
        roles.Select(r => r.GetProperty("code").GetString()).Should().NotContain([AdminRoles.PlatformAdmin, BlueID.Application.OAuth.AdminCenter.ReadRole, "Site.Read.All"]);

        // B-11: validFrom with the seats.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>()
                .SetSubscriptionAsync(tenant, "drive.standard", 10, null, BlueID.Application.Directory.Actor.System, default);
        }

        var sub = (await world.CallAsync(token, HttpMethod.Get, "/admin/v1/subscriptions")).Body.GetProperty("data").EnumerateArray()
            .Single(s => s.GetProperty("sku").GetString() == "drive.standard");
        sub.GetProperty("validFrom").ValueKind.Should().Be(JsonValueKind.String);
        sub.GetProperty("used").GetInt32().Should().BeGreaterThanOrEqualTo(0);

        // B-03 users: administrators and licensed people.
        var licensed = await world.UserAsync("lic." + Guid.NewGuid().ToString("N")[..6]);
        (await world.CallAsync(token, HttpMethod.Post, $"/admin/v1/users/{licensed.Id}/licenses", new { sku = "drive.standard" })).Status.Should().Be(HttpStatusCode.OK);
        async Task<List<string>> Upns(string query) => (await world.CallAsync(token, HttpMethod.Get, "/admin/v1/users?top=1000&" + query)).Body.GetProperty("data")
            .GetProperty("items").EnumerateArray().Select(u => u.GetProperty("userPrincipalName").GetString()!).ToList();
        (await Upns("isAdmin=true")).Should().Contain(DirectoryWorld.Admin).And.NotContain(licensed.UserPrincipalName);
        (await Upns("licensed=true")).Should().Contain(licensed.UserPrincipalName).And.NotContain(DirectoryWorld.Admin);
        (await Upns("licensed=false&isAdmin=true")).Should().Contain(DirectoryWorld.Admin);

        // B-03 passwords: BlueID makes one and answers it once; it works.
        var reset = await world.CallAsync(token, HttpMethod.Post, $"/admin/v1/users/{licensed.Id}/reset-password", new { mustChange = false });
        reset.Status.Should().Be(HttpStatusCode.OK, reset.Body.ToString());
        var generated = reset.Body.GetProperty("data").GetProperty("password").GetString()!;
        generated.Length.Should().BeGreaterThanOrEqualTo(GeneratedPasswords.Length);
        (await stack.CookieOfAsync(licensed.UserPrincipalName, generated)).Should().NotBeNullOrEmpty();
        var chosen = await world.CallAsync(token, HttpMethod.Post, $"/admin/v1/users/{licensed.Id}/reset-password", new { password = "Copper-Harbour-Lantern-56" });
        chosen.Body.GetProperty("data").GetProperty("password").ValueKind.Should().Be(JsonValueKind.Null);

        // B-03 domains: who still holds one, before removing it.
        var domains = (await world.CallAsync(token, HttpMethod.Get, "/admin/v1/domains")).Body.GetProperty("data").EnumerateArray();
        var main = domains.Single(d => d.GetProperty("name").GetString() == DirectoryWorld.Domain).GetProperty("id").GetString();
        var usage = (await world.CallAsync(token, HttpMethod.Get, $"/admin/v1/domains/{main}/usage")).Body.GetProperty("data");
        usage.GetProperty("users").GetInt32().Should().BeGreaterThan(0);
        var remove = await world.CallAsync(token, HttpMethod.Delete, $"/admin/v1/domains/{main}");
        remove.Status.Should().Be(HttpStatusCode.Conflict);
        remove.Body.GetProperty("message").GetString().Should().Contain(usage.GetProperty("users").GetInt32().ToString(System.Globalization.CultureInfo.InvariantCulture));

        // B-03 organisation profile: given as a whole, checked, read back.
        var profile = new { street = "1 Lê Lợi", city = "Huế", country = "vn", phone = "+84 234 3822 000", technicalContactName = "Kỹ thuật", technicalContactEmail = "it@dir.test" };
        var patched = await world.CallAsync(token, HttpMethod.Patch, "/admin/v1/tenant", new { profile });
        patched.Status.Should().Be(HttpStatusCode.OK, patched.Body.ToString());
        var stored = (await world.CallAsync(token, HttpMethod.Get, "/admin/v1/tenant")).Body.GetProperty("data").GetProperty("profile");
        stored.GetProperty("country").GetString().Should().Be("VN");
        stored.GetProperty("city").GetString().Should().Be("Huế");
        var bad = await world.CallAsync(token, HttpMethod.Patch, "/admin/v1/tenant", new { profile = new { country = "Vietnam", technicalContactEmail = "nope" } });
        bad.Status.Should().Be(HttpStatusCode.BadRequest);
        bad.Body.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("code").GetString()).Should().Contain(["profile_field_too_long", "email_invalid"]);
    }
}
