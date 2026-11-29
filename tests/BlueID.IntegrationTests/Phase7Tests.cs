using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Phase 7 (docs/06 P7): "My account", administration (logs, reports, applications, settings, branding), platform operations.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase7Tests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    private async Task<(Guid Tenant, User User, string Cookie)> AcmePersonAsync(string local)
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var acme = db.IgnoreQueryFiltersBySlug("acme");
        var user = await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(acme,
            new NewUser($"{local}@acme.test", "Person " + local.ToUpperInvariant(), Password: StackFixture.UserPassword), Actor.System, default);
        return (acme, user, await stack.CookieOfAsync(user.UserPrincipalName));
    }

    private static JsonElement Data((HttpStatusCode Status, JsonElement Body) r)
    {
        r.Status.Should().BeOneOf([HttpStatusCode.OK, HttpStatusCode.Created], r.Body.ToString());
        return r.Body.GetProperty("data");
    }

    [Fact]
    public async Task My_account_shows_activity_groups_devices_and_exports_my_data_without_secrets()
    {
        var user = await world.UserAsync("acc.quynh");
        await stack.SignInAsync(user.UserPrincipalName, "wrong-password-1234");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var group = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup("Quynh team", GroupType.Security), Actor.System, default));
        await world.WriterAsync((w, t) => w.AddMemberAsync(t, group.Id, user.Id, null, Actor.System, default));

        var signIns = Data(await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/sign-ins"));
        signIns.EnumerateArray().Select(s => s.GetProperty("result").GetString()).Should().Contain(["SUCCESS", "FAILURE"]);
        Data(await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/groups")).EnumerateArray().Select(g => g.GetProperty("displayName").GetString())
            .Should().Contain("Quynh team");

        var devices = Data(await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/devices"));
        if (devices.GetArrayLength() > 0)
        {
            var id = devices[0].GetProperty("id").GetString();
            (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/me/v1/devices/{id}")).Status.Should().Be(HttpStatusCode.OK);
        }

        using var c = stack.Api.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, "/me/v1/export");
        req.Headers.Add("Cookie", cookie);
        var res = await c.SendAsync(req);
        res.StatusCode.Should().Be(HttpStatusCode.OK);
        res.Content.Headers.ContentDisposition!.FileName.Should().Contain("blueid-my-data.json");
        var text = await res.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(text);
        doc.RootElement.GetProperty("profile").GetProperty("userPrincipalName").GetString().Should().Be(user.UserPrincipalName);
        doc.RootElement.GetProperty("groups").GetArrayLength().Should().BeGreaterThan(0);
        text.Should().NotContainAny(["\"hash\"", "secretEncrypted", "securityStamp", "publicKey", "tokenHash"]);
    }

    [Fact]
    public async Task Withdrawing_a_consent_stops_the_application_and_tells_the_products()
    {
        var (acme, user, cookie) = await AcmePersonAsync("consent.lan");
        var thirdId = await world.DbAsync(db => db.ClientApplications.IgnoreQueryFilters().Where(a => a.ClientId == "t-third").Select(a => a.Id).SingleAsync());
        await world.DbAsync(async db =>
        {
            db.Consents.Add(new Consent { TenantId = acme, ApplicationId = thirdId, UserId = user.Id, Scopes = """["openid","offline_access","t.read"]""", GrantedAt = DateTimeOffset.UtcNow });
            return await db.SaveChangesAsync();
        });
        var oauth = new OAuthHelper(stack);
        var tokens = await oauth.SignInAndGetTokensAsync(cookie, "openid offline_access t.read", OAuthHelper.Api, "t-third");
        tokens.RefreshToken.Should().NotBeNull(tokens.Body.ToString());

        var apps = Data(await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/apps"));
        var consentId = apps.EnumerateArray().Single(a => a.GetProperty("name").GetString() == "Acme Expense Tracker").GetProperty("consentId").GetString();
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/me/v1/apps/{consentId}")).Status.Should().Be(HttpStatusCode.OK);
        (await oauth.RefreshAsync(tokens.RefreshToken!, "t-third")).Error.Should().Be("invalid_grant", "a withdrawn consent stops working at once");
        (await world.DbAsync(db => db.Outbox.AnyAsync(o => o.SubjectId == user.Id && o.EventType == "app.consent_revoked"))).Should().BeTrue();
        Data(await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/apps")).GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Administrators_read_sign_in_and_audit_logs_and_reports_of_their_tenant_only()
    {
        await world.TenantAsync();
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var person = await world.UserAsync("log.bao");
        for (var i = 0; i < 5; i++)
        {
            await stack.SignInAsync(person.UserPrincipalName, "not-the-password-" + i);
        }

        var logs = Data(await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/sign-in-logs?userId={person.Id}&result=failure"));
        logs.GetArrayLength().Should().Be(5);
        logs[0].GetProperty("failureCode").GetString().Should().NotBeNullOrEmpty();
        logs[0].GetProperty("userPrincipalName").GetString().Should().Be(person.UserPrincipalName);
        var page = Data(await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/sign-in-logs?userId={person.Id}&top=2"));
        var next = Data(await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/sign-in-logs?userId={person.Id}&top=2&before={page[1].GetProperty("id").GetInt64()}"));
        next[0].GetProperty("id").GetInt64().Should().BeLessThan(page[1].GetProperty("id").GetInt64());
        (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/sign-in-logs?result=nonsense")).Status.Should().Be(HttpStatusCode.BadRequest);

        var failed = Data(await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/reports/failed-sign-ins?minimum=5"));
        failed.EnumerateArray().Should().Contain(f => f.GetProperty("userPrincipalName").GetString() == person.UserPrincipalName);
        var coverage = Data(await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/reports/mfa-coverage"));
        coverage.GetProperty("members").GetInt32().Should().BeGreaterThan(0);
        coverage.GetProperty("without").EnumerateArray().Should().Contain(p => p.GetProperty("id").GetString() == person.Id.ToString("D"));
        Data(await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/reports/inactive-users?days=1")).ValueKind.Should().Be(JsonValueKind.Array);

        var audit = Data(await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/audit-logs?action=user.created&top=500"));
        audit.EnumerateArray().Should().Contain(a => a.GetProperty("entityId").GetString() == person.Id.ToString("D"));
        audit.EnumerateArray().Should().OnlyContain(a => a.GetProperty("action").GetString()!.StartsWith("user.created"));

        // Another tenant's administrator sees none of it.
        var acmeAdmin = await stack.CookieOfAsync("admin@acme.test");
        Data(await stack.ApiAsync(acmeAdmin, HttpMethod.Get, $"/admin/v1/sign-in-logs?userId={person.Id}")).GetArrayLength().Should().Be(0);
        var overview = Data(await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/overview"));
        overview.GetProperty("members").GetInt32().Should().BeGreaterThan(0);
        overview.GetProperty("failedSignInsLast7Days").GetInt32().Should().BeGreaterThanOrEqualTo(5);
    }

    [Fact]
    public async Task Tenant_applications_have_secrets_that_expire_and_consents_the_administrator_controls()
    {
        await world.TenantAsync();
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var registered = Data(await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Payroll", kind = "confidential", redirectUris = new[] { "https://payroll.dir.test/cb" }, scopes = new[] { "openid", "sample.read" }, secretDays = 30,
        }));
        var clientId = registered.GetProperty("app").GetProperty("clientId").GetString()!;
        var appId = registered.GetProperty("app").GetProperty("id").GetString()!;
        var secret = registered.GetProperty("clientSecret").GetString()!;
        registered.GetProperty("app").GetProperty("redirectUris")[0].GetString().Should().Be("https://payroll.dir.test/cb");

        // The secret authenticates (introspection is a client-authenticated endpoint); expiring soon → in the report.
        async Task<HttpStatusCode> IntrospectWith(string s)
        {
            using var c = stack.Web.CreateClient();
            using var req = new HttpRequestMessage(HttpMethod.Post, "/connect/introspect") { Content = new FormUrlEncodedContent([new("token", "x")]) };
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(clientId + ":" + s)));
            return (await c.SendAsync(req)).StatusCode;
        }

        (await IntrospectWith(secret)).Should().Be(HttpStatusCode.OK);
        Data(await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/reports/expiring-secrets?days=60")).EnumerateArray()
            .Should().Contain(a => a.GetProperty("clientId").GetString() == clientId);
        await world.DbAsync(db => db.ClientApplications.IgnoreQueryFilters().Where(a => a.ClientId == clientId)
            .ExecuteUpdateAsync(a => a.SetProperty(x => x.SecretExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));
        (await IntrospectWith(secret)).Should().Be(HttpStatusCode.Unauthorized, "an expired secret is refused like a wrong one (invalid_client)");
        var rotated = Data(await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/applications/{appId}/secret", new { secretDays = 90 }));
        (await IntrospectWith(rotated.GetProperty("clientSecret").GetString()!)).Should().Be(HttpStatusCode.OK);
        (await IntrospectWith(secret)).Should().Be(HttpStatusCode.Unauthorized);

        // Administrator consent for the whole tenant, then withdrawn; unknown scopes refused.
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/consents", new { applicationId = appId, scopes = new[] { "no.such.scope" } })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        var consent = Data(await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/consents", new { applicationId = appId, scopes = new[] { "openid", "sample.read" } }));
        consent.GetProperty("userId").ValueKind.Should().Be(JsonValueKind.Null);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/consents/{consent.GetProperty("id").GetString()}")).Status.Should().Be(HttpStatusCode.OK);
        var tenant = await world.TenantAsync();
        (await world.DbAsync(db => db.Outbox.AnyAsync(o => o.SubjectId == tenant && o.EventType == "app.consent_revoked"))).Should().BeTrue();

        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/applications/{appId}")).Status.Should().Be(HttpStatusCode.OK);
        (await IntrospectWith(rotated.GetProperty("clientSecret").GetString()!)).Should().NotBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Branding_dresses_the_sign_in_pages_of_the_organisation_only()
    {
        await world.TenantAsync();
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var tenant = await world.TenantAsync();
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Dir Corp", accentColor = "#ffee00" })).Body
            .GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("branding_color_contrast");
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Dir Corp", accentColor = "#0b4f2a", termsUrl = "http://dir.test/terms" })).Body
            .GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("branding_link_invalid", "https only");
        Data(await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding", new { displayName = "Dir Corp", accentColor = "#0b4f2a", signInMessage = "Use your work account.",
            termsUrl = "https://dir.test/terms", privacyUrl = "https://dir.test/privacy" }));
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding/background", new { image = Convert.ToBase64String(Png(100, 100)) })).Status
            .Should().Be(HttpStatusCode.BadRequest, "a background is at least 320 pixels a side");
        Data(await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding/background", new { image = Convert.ToBase64String(Png(1600, 900)) }))
            .GetProperty("hasBackground").GetBoolean().Should().BeTrue();
        Data(await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding/logo", new { png = Convert.ToBase64String(Png(64, 64)) })).GetProperty("hasLogo").GetBoolean()
            .Should().BeTrue();
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/branding/logo", new { png = Convert.ToBase64String(Png(4000, 10)) })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        Data(await stack.ApiAsync(admin, HttpMethod.Patch, "/admin/v1/tenant", new { name = "Directory Test Org" })).GetProperty("name").GetString().Should().Be("Directory Test Org");

        // The password step of someone of dir.test shows the branding; another organisation's page does not.
        using var browser = new Browser(stack);
        await browser.GetAsync("/login?ui_locales=en");
        browser.Html.Should().NotContain("Dir Corp");
        await browser.PostAsync("/login?handler=Name&ui_locales=en", ("UserName", DirectoryWorld.Admin));
        browser.Html.Should().Contain("Dir Corp").And.Contain("Use your work account.").And.Contain($"/branding/{tenant}/theme.css").And.Contain($"/branding/{tenant}/logo")
            .And.Contain("href=\"https://dir.test/terms\"").And.Contain("href=\"https://dir.test/privacy\"");
        await browser.GetAsync("/login?ui_locales=en&login_hint=" + Uri.EscapeDataString("someone@acme.test"));
        browser.Html.Should().NotContain("Dir Corp");

        using var web = stack.Web.CreateClient();
        var css = await web.GetStringAsync($"/branding/{tenant}/theme.css");
        css.Should().Contain("--bid-primary:#0b4f2a").And.Contain($"/branding/{tenant}/background");
        var background = await web.GetAsync($"/branding/{tenant}/background");
        background.Content.Headers.ContentType!.MediaType.Should().Be("image/png");
        // Logo and background are kept apart: the background is the 1600-pixel picture, the logo the 64-pixel one.
        System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian((await background.Content.ReadAsByteArrayAsync()).AsSpan(16, 4)).Should().Be(1600);
        System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian((await (await web.GetAsync($"/branding/{tenant}/logo")).Content.ReadAsByteArrayAsync()).AsSpan(16, 4))
            .Should().Be(64);
        var logo = await web.GetAsync($"/branding/{tenant}/logo");
        logo.Content.Headers.ContentType!.MediaType.Should().Be("image/png");
        (await web.GetAsync($"/branding/{Guid.NewGuid()}/logo")).StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Platform_operators_see_products_event_health_and_rotate_keys_only_when_published_long_enough()
    {
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var platform = db.IgnoreQueryFiltersFirst(TenantType.Platform);
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == "ops@platform.test"))
            {
                var operatorUser = await w.CreateUserAsync(platform, new NewUser("ops@platform.test", "Platform Operator", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(platform, operatorUser.Id, AdminRoles.PlatformAdmin, Actor.System, default);
            }
        }

        var ops = await stack.CookieOfAsync("ops@platform.test");
        Data(await stack.ApiAsync(ops, HttpMethod.Get, "/admin/v1/platform/resources")).EnumerateArray()
            .Should().Contain(r => r.GetProperty("identifier").GetString() == StackFixture.SampleApi);
        Data(await stack.ApiAsync(ops, HttpMethod.Get, "/admin/v1/platform/event-health")).EnumerateArray()
            .Should().Contain(r => r.GetProperty("identifier").GetString() == StackFixture.SampleApi);
        var keys = Data(await stack.ApiAsync(ops, HttpMethod.Get, "/admin/v1/platform/signing-keys"));
        keys.EnumerateArray().Select(k => k.GetProperty("algorithm").GetString()).Distinct().Should().BeEquivalentTo(["RS256", "ES256"]);

        // ES256 NEXT is young: refused. Pretend it was published three days ago: rotates, RS256 untouched.
        var ring = stack.Web.Services.GetRequiredService<KeyRing>();
        var rsBefore = ring.Active.Kid;
        var esNext = keys.EnumerateArray().Single(k => k.GetProperty("algorithm").GetString() == "ES256" && k.GetProperty("status").GetString() == "NEXT")
            .GetProperty("kid").GetString();
        await world.DbAsync(db => db.SigningKeys.Where(k => k.Kid == esNext).ExecuteUpdateAsync(k => k.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow)));
        (await stack.ApiAsync(ops, HttpMethod.Post, "/admin/v1/platform/signing-keys/ES256/rotate")).Body.GetProperty("errors")[0].GetProperty("code").GetString()
            .Should().Be("key_not_published_long_enough");
        await world.DbAsync(db => db.SigningKeys.Where(k => k.Kid == esNext).ExecuteUpdateAsync(k => k.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow.AddDays(-3))));
        var after = Data(await stack.ApiAsync(ops, HttpMethod.Post, "/admin/v1/platform/signing-keys/ES256/rotate"));
        after.EnumerateArray().Should().Contain(k => k.GetProperty("kid").GetString() == esNext && k.GetProperty("status").GetString() == "ACTIVE");
        await ring.ReloadAsync(default);
        ring.Active.Kid.Should().Be(rsBefore);

        // A tenant administrator is not a platform operator.
        await world.TenantAsync();
        (await stack.ApiAsync(await stack.CookieOfAsync(DirectoryWorld.Admin), HttpMethod.Get, "/admin/v1/platform/resources")).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    /// <summary>A PNG with a valid signature and IHDR (the server only reads the header).</summary>
    internal static byte[] Png(int width, int height)
    {
        var bytes = new List<byte> { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13 };
        bytes.AddRange("IHDR"u8.ToArray());
        bytes.AddRange(BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(width)));
        bytes.AddRange(BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(height)));
        bytes.AddRange([8, 6, 0, 0, 0, 0, 0, 0, 0]);
        bytes.AddRange(new byte[64]);
        return [.. bytes];
    }
}
