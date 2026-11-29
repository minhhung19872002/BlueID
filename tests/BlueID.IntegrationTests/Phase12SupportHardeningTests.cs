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
/// Security review of the tenant administration (2026-11-30, BUG-065..067): a support session stays read-only whatever rebuilt its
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
    }

    [Fact]
    public async Task A_guest_session_hanging_off_a_support_session_is_not_valid()
    {
        var (tenant, admin) = await TenantAsync("gst");
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var grant = new SupportGrant
        {
            TenantId = tenant.Id, UserId = admin.Id, OperatorId = Guid.NewGuid(), OperatorName = "op@platform.test", Reason = "direct test",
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
        cancelled.GetProperty("data").GetProperty("tenant").GetProperty("status").GetString().Should().BeOneOf("Suspended", "SUSPENDED",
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
        using var doc = JsonDocument.Parse(await (await api.SendAsync(req)).Content.ReadAsStringAsync());
        var tables = doc.RootElement.GetProperty("tables");
        tables.TryGetProperty("auth.mail_messages", out _).Should().BeFalse();
        tables.TryGetProperty("apps.saml_certificates", out var saml).Should().BeTrue();
        var columns = tables.EnumerateObject().SelectMany(t => t.Value.EnumerateArray()).SelectMany(r => r.EnumerateObject()).Select(p => p.Name).Distinct().ToList();
        columns.Should().NotContain(["pfx", "security_stamp", "content"]);
        _ = saml;
    }

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) =>
        r.Body.TryGetProperty("errors", out var e) && e.GetArrayLength() > 0 ? e[0].GetProperty("code").GetString() : r.Status.ToString();
}
