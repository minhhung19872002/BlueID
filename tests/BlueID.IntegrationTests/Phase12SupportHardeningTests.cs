using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// Security review of the tenant administration (2026-11-30, BUG-065..071): a support session stays read-only whatever rebuilt its
/// cookie, opens nothing in other tenants, changes no administration; the export carries no encrypted payloads; cancelling a deletion
/// does not lift an unrelated suspension.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Phase12SupportHardeningTests(StackFixture stack)
{
    private async Task<(Tenant Tenant, User Admin)> TenantAsync(string prefix)
    {
        var slug = prefix + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("Hardening Org", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
        var admin = await w.CreateUserAsync(tenant.Id, new NewUser("admin@" + slug + ".test", "Org Admin", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
        return (tenant, admin);
    }

    [Fact]
    public async Task A_support_session_picked_again_in_the_account_switcher_is_still_read_only_everywhere()
    {
        var (opCookie, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, admin) = await TenantAsync("hard");
        var (_, granted) = await stack.ApiAsync(opCookie, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenant.Id}/support-sessions",
            new { userId = admin.Id, reason = "Hardening check of the account switcher", minutes = 15 });
        var url = granted.GetProperty("data").GetProperty("url").GetString()!;

        // One browser: the operator signs in, opens the support session, switches back to themselves, then to the support session again.
        using var browser = new Browser(stack);
        await browser.PasswordAsync(opUpn, StackFixture.UserPassword);
        await browser.GetAsync(url);
        browser.Location.Should().Be("/portal/");
        Guid supportSession, operatorSession;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            supportSession = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == admin.Id && s.SupportGrantId != null).Select(s => s.Id).SingleAsync();
            var opId = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == opUpn).Select(u => u.Id).SingleAsync();
            operatorSession = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == opId && s.RevokedAt == null).OrderByDescending(s => s.CreatedAt)
                .Select(s => s.Id).FirstAsync();
        }

        await browser.GetAsync("/accounts?ui_locales=en");
        await browser.PostAsync("/accounts?ui_locales=en", ("Session", operatorSession.ToString("D")), ("ReturnUrl", "/portal/"));
        await browser.GetAsync("/accounts?ui_locales=en");
        await browser.PostAsync("/accounts?ui_locales=en", ("Session", supportSession.ToString("D")), ("ReturnUrl", "/portal/"));
        browser.Location.Should().Be("/portal/");

        // The rebuilt cookie has no support claim of its own: the session row still makes it a read-only support session.
        var cookie = browser.Session!;
        var (me, meBody) = await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1");
        me.Should().Be(HttpStatusCode.OK, meBody.ToString());
        meBody.GetProperty("data").GetProperty("user").GetProperty("id").GetString().Should().Be(admin.Id.ToString("D"));
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/security/totp", new { })).Should().Be("support_session_read_only");
        // Nor through the administration: no password set for anyone, the supported administrator included.
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{admin.Id}/reset-password", new { password = "Copper-Harbour-Lantern-55" }))
            .Should().Be("support_session_read_only");
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK, "looking is allowed");
        // A POST that only computes an answer is looking too (BUG-119).
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = admin.Id, clientId = "blueid", clientType = "browser" }))
            .Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public void Every_page_post_is_classified_for_support_sessions()
    {
        // BUG-068: a new page with a POST handler must say whether it starts a sign-in (allowed in support sessions) or acts for the person.
        var pages = typeof(BlueID.Web.Services.SupportPageFilter).Assembly.GetTypes()
            .Where(t => typeof(Microsoft.AspNetCore.Mvc.RazorPages.PageModel).IsAssignableFrom(t) && t.Name.EndsWith("Model", StringComparison.Ordinal) &&
                        t.GetMethods().Any(m => m.Name.StartsWith("OnPost", StringComparison.Ordinal)))
            .Select(t => "/" + t.Name[..^"Model".Length]).ToList();
        pages.Should().NotBeEmpty();
        foreach (var page in pages)
        {
            new[] { BlueID.Web.Services.SupportPageFilter.SignInPages, BlueID.Web.Services.SupportPageFilter.PersonPages,
                    BlueID.Web.Services.SupportPageFilter.SelfGuardedPages }
                .Count(list => list.Contains(page)).Should().Be(1, $"{page} must be in exactly one list of SupportPageFilter");
        }
    }

    [Fact]
    public async Task A_support_session_approves_no_device_and_accepts_no_invitation()
    {
        var (opCookie, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, admin) = await TenantAsync("dev");
        var (_, granted) = await stack.ApiAsync(opCookie, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenant.Id}/support-sessions",
            new { userId = admin.Id, reason = "Hardening check of person pages", minutes = 15 });
        using var browser = new Browser(stack);
        await browser.PasswordAsync(opUpn, StackFixture.UserPassword);
        await browser.GetAsync(granted.GetProperty("data").GetProperty("url").GetString()!);
        browser.Location.Should().Be("/portal/");

        await browser.GetAsync("/accounts?ui_locales=en"); // a page with an anti-forgery token (the browser's accounts)
        await browser.PostAsync("/device?ui_locales=en", ("UserCode", "BCDF-GHJK"), ("decision", "allow"));
        browser.Status.Should().Be(HttpStatusCode.Forbidden);
        await browser.GetAsync("/accounts?ui_locales=en");
        await browser.PostAsync("/invite?handler=Accept&ui_locales=en&code=x", ("Code", "x"));
        browser.Status.Should().Be(HttpStatusCode.Forbidden);
        // The consent page is not cut off with a 403: it turns any answer into a denial for the application itself.
        await browser.GetAsync("/accounts?ui_locales=en");
        await browser.PostAsync("/consent?ui_locales=en", ("decision", "deny"), ("ReturnUrl", "/connect/authorize?client_id=none"));
        browser.Status.Should().Be(HttpStatusCode.Redirect);
        // Switching organisations stops at once: no guest code is mailed in the person's name.
        await browser.GetAsync("/switch?ui_locales=en&tenant=" + tenant.Id);
        browser.Status.Should().Be(HttpStatusCode.OK);
        browser.Html.Should().Contain("cannot work in this organisation", "the refusal is shown");
        // Moving between the browser's accounts still works.
        await browser.GetAsync("/accounts?ui_locales=en");
        browser.Status.Should().Be(HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("role_removed")]
    public async Task A_support_session_ends_when_its_operator_is_disabled_or_loses_the_platform_role(string change)
    {
        var (opCookie, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, admin) = await TenantAsync("opx");
        var (_, granted) = await stack.ApiAsync(opCookie, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenant.Id}/support-sessions",
            new { userId = admin.Id, reason = "Hardening check of the operator's standing", minutes = 30 });
        using var browser = new Browser(stack);
        await browser.PasswordAsync(opUpn, StackFixture.UserPassword);
        await browser.GetAsync(granted.GetProperty("data").GetProperty("url").GetString()!);
        browser.Location.Should().Be("/portal/");
        var support = browser.Session!;
        (await stack.ApiAsync(support, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK);

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var op = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == opUpn);
            if (change == "disabled")
            {
                await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(op.TenantId, op.Id, false, "left the company", Actor.System, default);
            }
            else
            {
                await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == op.Id)
                    .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow));
            }
        }

        (await stack.ApiAsync(support, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized,
            "a support session holds only while its operator does (BUG-069)");
    }

    [Fact]
    public async Task A_guest_session_hanging_off_a_support_session_is_not_valid()
    {
        var (_, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, admin) = await TenantAsync("gst");
        Guid operatorId;
        await using (var s0 = stack.WebScope())
        {
            operatorId = await s0.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == opUpn).Select(u => u.Id).SingleAsync();
        }

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var grant = new SupportGrant
        {
            TenantId = tenant.Id, UserId = admin.Id, OperatorId = operatorId, OperatorName = opUpn, Reason = "direct test",
            EndsAt = DateTimeOffset.UtcNow.AddMinutes(10), TicketHash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
            TicketExpiresAt = DateTimeOffset.UtcNow,
        };
        var support = new Session { TenantId = tenant.Id, UserId = admin.Id, LastSeenAt = DateTimeOffset.UtcNow, ExpiresAt = grant.EndsAt, SupportGrantId = grant.Id, Amr = "[\"support\"]" };
        var guest = new Session { TenantId = tenant.Id, UserId = admin.Id, LastSeenAt = DateTimeOffset.UtcNow, ExpiresAt = grant.EndsAt, ParentSessionId = support.Id, Amr = "[\"support\"]" };
        db.SupportGrants.Add(grant);
        db.Sessions.AddRange(support, guest);
        await db.SaveChangesAsync();
        var stamp = await db.Users.IgnoreQueryFilters().Where(u => u.Id == admin.Id).Select(u => u.SecurityStamp).SingleAsync();
        var sessions = scope.ServiceProvider.GetRequiredService<BlueID.Application.Auth.SessionService>();
        (await sessions.ValidateAsync(admin.Id, support.Id, stamp, default)).SupportGrantId.Should().Be(grant.Id);
        (await sessions.ValidateAsync(admin.Id, guest.Id, stamp, default)).IsValid.Should().BeFalse("a support grant opens nothing in other organisations");
    }

    [Fact]
    public async Task Cancelling_a_deletion_keeps_a_suspension_that_was_there_before_it()
    {
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, _) = await TenantAsync("sus");
        (await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenant.Id}/suspend", new { reason = "abuse" })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(op, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenant.Id}/deletion", new { graceDays = 7, reason = "Abuse case", confirmSlug = tenant.Slug }))
            .Status.Should().Be(HttpStatusCode.OK);
        var (_, cancelled) = await stack.ApiAsync(op, HttpMethod.Delete, $"/admin/v1/platform/tenants/{tenant.Id}/deletion");
        cancelled.GetProperty("data").GetProperty("tenant").GetProperty("status").GetString().Should().Be("SUSPENDED",
            "the abuse suspension was not the deletion's to lift");
    }

    [Fact]
    public async Task The_export_carries_no_encrypted_payloads_and_no_mail_queue()
    {
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, _) = await TenantAsync("exp");
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, $"/admin/v1/platform/tenants/{tenant.Id}/export");
        req.Headers.Add("Cookie", op);
        req.Headers.Add("X-BlueID-CSRF", "1");
        using var doc = JsonDocument.Parse(await (await api.SendAsync(req)).Content.ReadAsStringAsync());
        var tables = doc.RootElement.GetProperty("tables");
        tables.TryGetProperty("auth.mail_messages", out _).Should().BeFalse();
        tables.TryGetProperty("apps.saml_certificates", out var saml).Should().BeTrue();
        var columns = tables.EnumerateObject().SelectMany(t => t.Value.EnumerateArray()).SelectMany(r => r.EnumerateObject()).Select(p => p.Name).Distinct().ToList();
        columns.Should().NotContain(["pfx", "security_stamp", "content"]);
        _ = saml;
    }

    [Fact]
    public async Task A_slug_cannot_take_a_name_the_service_uses_under_the_platform_domain()
    {
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        foreach (var slug in new[] { "www", "mail", "api" })
        {
            var r = await stack.ApiAsync(op, HttpMethod.Post, "/admin/v1/platform/tenants", new
            {
                name = "Reserved Org", slug, domain = slug + "-reserved.test", defaultLocale = "en", defaultTimeZone = "UTC",
                adminUserPrincipalName = "admin@" + slug + "-reserved.test", adminDisplayName = "Admin", adminContactEmail = "owner@contact.example",
                domainVerified = false,
            });
            Code(r).Should().Be("slug_reserved", slug);
        }
    }

    [Fact]
    public async Task Parallel_puts_of_one_exchange_rule_all_succeed()
    {
        await using (var scope = stack.WebScope())
        {
            var reg = scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>();
            var platform = await DirectoryWorld.PlatformTenantOf(stack, "platform");
            await reg.EnsureResourceAsync(platform, new BlueID.Application.OAuth.ResourceDefinition("https://api.px.test", "Parallel X", [new("px.read", "Read")], []), default);
            await reg.EnsureResourceAsync(platform, new BlueID.Application.OAuth.ResourceDefinition("https://api.py.test", "Parallel Y", [new("py.read", "Read")], []), default);
            var rules = scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ExchangeRules>();
            foreach (var r in (await rules.ListAsync(default)).Where(r => r.From == "https://api.px.test"))
            {
                await rules.RemoveAsync(r.Id, Actor.System, default);
            }
        }

        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            stack.ApiAsync(op, HttpMethod.Put, "/admin/v1/platform/exchange-rules", new { from = "https://api.px.test", to = "https://api.py.test", scopes = new[] { "py.read" } }))));
        results.Select(r => r.Status).Should().OnlyContain(s => s == HttpStatusCode.OK, "a PUT is idempotent (BUG-070)");
        await using var check = stack.WebScope();
        (await check.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ExchangeRules>().ListAsync(default))
            .Count(r => r.From == "https://api.px.test").Should().Be(1);
    }

    [Fact]
    public async Task Parallel_branding_changes_keep_each_other()
    {
        var (tenant, _) = await TenantAsync("brd");
        var image = Phase7Tests.Png(800, 600);
        var tasks = new List<Task>();
        for (var i = 0; i < 6; i++)
        {
            var n = i;
            tasks.Add(Task.Run(async () =>
            {
                await using var scope = stack.WebScope();
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                if (n % 2 == 0)
                {
                    await w.SetBackgroundAsync(tenant.Id, image, Actor.System, default);
                }
                else
                {
                    await w.SetBrandingAsync(tenant.Id, "Brand " + n, "#1f4e79", null, Actor.System, default, termsUrl: "https://terms.example/" + n);
                }
            }));
        }

        await Task.WhenAll(tasks);
        await using var check = stack.WebScope();
        var json = await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters().Where(t => t.Id == tenant.Id).Select(t => t.Branding).SingleAsync();
        var branding = BlueID.Application.Directory.TenantBranding.Parse(json);
        branding.HasBackground.Should().BeTrue("no text change undoes a background upload (BUG-070)");
        branding.BackgroundVersion.Should().Be(3, "three uploads, none lost");
        branding.TermsUrl.Should().NotBeNull();
    }

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) =>
        r.Body.TryGetProperty("errors", out var e) && e.GetArrayLength() > 0 ? e[0].GetProperty("code").GetString() : r.Status.ToString();
}
