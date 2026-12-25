using System.Diagnostics;
using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>The tenant page and product status (D39), support sign-in (D41), the end of a tenant (D40).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12TenantLifecycleTests(StackFixture stack)
{
    private SampleProduct.ReceivedEvents Received => stack.Sample.Services.GetRequiredService<SampleProduct.ReceivedEvents>();

    private async Task<(Tenant Tenant, User Admin, User Person)> TenantAsync(string prefix)
    {
        var slug = prefix + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("Lifecycle Org", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
        var admin = await w.CreateUserAsync(tenant.Id, new NewUser("admin@" + slug + ".test", "Org Admin", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
        var person = await w.CreateUserAsync(tenant.Id, new NewUser("person@" + slug + ".test", "Some Person", Password: StackFixture.UserPassword), Actor.System, default);
        return (tenant, admin, person);
    }

    private async Task<BlueID.AspNetCore.BlueIdEvent> WaitForAsync(Func<BlueID.AspNetCore.BlueIdEvent, bool> match, string what)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(15))
        {
            if (Received.All.FirstOrDefault(match) is { } found)
            {
                return found;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException(what + " did not reach the sample product");
    }

    private async Task<(HttpStatusCode Status, string? Location, string? Cookie)> OpenAsync(string cookie, string url)
    {
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Add("Cookie", cookie);
        var res = await c.SendAsync(req);
        var set = res.Headers.TryGetValues("Set-Cookie", out var sc)
            ? sc.Select(v => v.Split(';')[0]).FirstOrDefault(v => v.StartsWith("bid_session=", StringComparison.Ordinal))
            : null;
        return (res.StatusCode, res.Headers.Location?.ToString(), set);
    }

    [Fact]
    public async Task The_tenant_page_shows_domains_people_subscriptions_and_what_each_product_reports()
    {
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, _, person) = await TenantAsync("det");
        await WaitForAsync(e => e.SubjectId == person.Id.ToString("D") && e.Type == "user.created", "user.created");

        var (status, body) = await stack.ApiAsync(op, HttpMethod.Get, $"/admin/v1/platform/tenants/{tenant.Id}");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var d = body.GetProperty("data");
        d.GetProperty("domains")[0].GetProperty("verified").GetBoolean().Should().BeTrue();
        d.GetProperty("users").GetProperty("members").GetInt64().Should().Be(2);
        d.GetProperty("audit").GetArrayLength().Should().BeGreaterThan(0);

        // The sample implements GET {resource}/blueid/tenants/{tid}/status (docs/05 7.7) and checks BlueID's token; every other
        // registered resource has no such endpoint here and is "not_reported".
        var (ps, products) = await stack.ApiAsync(op, HttpMethod.Get, $"/admin/v1/platform/tenants/{tenant.Id}/products");
        ps.Should().Be(HttpStatusCode.OK, products.ToString());
        var list = products.GetProperty("data").EnumerateArray().ToList();
        var sample = list.Single(p => p.GetProperty("resource").GetString() == StackFixture.SampleApi);
        sample.GetProperty("state").GetString().Should().Be("reported");
        sample.GetProperty("provisioned").GetBoolean().Should().BeTrue();
        sample.GetProperty("activeUsers").GetInt64().Should().BeGreaterThanOrEqualTo(1);
        list.Where(p => p.GetProperty("resource").GetString() != StackFixture.SampleApi).Should()
            .OnlyContain(p => p.GetProperty("state").GetString() == "not_reported");

        // A tenant administrator is no platform operator.
        var tenantAdmin = await stack.CookieOfAsync("admin@acme.test");
        (await stack.ApiAsync(tenantAdmin, HttpMethod.Get, $"/admin/v1/platform/tenants/{tenant.Id}")).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task A_support_session_needs_a_reason_opens_once_in_the_operators_browser_is_recorded_and_changes_no_credentials()
    {
        var (op, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (other, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, admin, person) = await TenantAsync("sup");
        var path = $"/admin/v1/platform/tenants/{tenant.Id}/support-sessions";
        var (tooShort, shortBody) = await stack.ApiAsync(op, HttpMethod.Post, path, new { userId = person.Id, reason = "help", minutes = 30 });
        tooShort.Should().Be(HttpStatusCode.BadRequest);
        shortBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("reason_required");

        var (ok, granted) = await stack.ApiAsync(op, HttpMethod.Post, path, new { userId = person.Id, reason = "Ticket #4711: cannot see the licence", minutes = 15 });
        ok.Should().Be(HttpStatusCode.OK, granted.ToString());
        var url = granted.GetProperty("data").GetProperty("url").GetString()!;
        (granted.GetProperty("data").GetProperty("endsAt").GetDateTimeOffset() - DateTimeOffset.UtcNow).Should()
            .BeCloseTo(TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(1));

        // Another operator's browser cannot use the ticket (and does not spend it); the asking operator's opens it once.
        (await OpenAsync(other, url)).Status.Should().Be(HttpStatusCode.NotFound);
        var opened = await OpenAsync(op, url);
        opened.Status.Should().Be(HttpStatusCode.Redirect);
        opened.Location.Should().Be("/portal/");
        var support = opened.Cookie!;
        (await OpenAsync(op, url)).Status.Should().Be(HttpStatusCode.NotFound, "a ticket opens once");

        // The browser now acts as the person, read-only for the person's own account.
        var (me, meBody) = await stack.ApiAsync(support, HttpMethod.Get, "/me/v1");
        me.Should().Be(HttpStatusCode.OK, meBody.ToString());
        meBody.GetProperty("data").GetProperty("user").GetProperty("userPrincipalName").GetString().Should().Be(person.UserPrincipalName);
        var (write, writeBody) = await stack.ApiAsync(support, HttpMethod.Post, "/me/v1/security/totp", new { });
        write.Should().Be(HttpStatusCode.Forbidden);
        writeBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("support_session_read_only");

        // Tokens say who acts: amr "support", act with the operator.
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var (_, challenge) = OAuthHelper.Pkce();
        var probe = await oauth.AuthorizeAsync(support, OAuthHelper.CodeRequest("t-spa", "openid t.read", OAuthHelper.Api, challenge));
        probe.Location.Should().Contain("code=", "a support session signs in to applications like any session");
        var tokens = await oauth.SignInAndGetTokensAsync(support);
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        var at = OAuthHelper.Read(tokens.AccessToken!);
        at.GetPayloadValue<JsonElement>("act").GetProperty("bid_support").GetBoolean().Should().BeTrue();
        at.GetPayloadValue<JsonElement>("amr").EnumerateArray().Select(x => x.GetString()).Should().Contain("support");

        // The tenant's administrators were told why; the trail names the operator.
        (await stack.MailToAsync(admin.UserPrincipalName)).Should().Contain(m => m.Subject.Contains(person.UserPrincipalName, StringComparison.Ordinal) &&
                                                                                 m.Body.Contains("Ticket #4711", StringComparison.Ordinal));
        await using var scope = stack.WebScope();
        var audit = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().AuditLogs.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == tenant.Id).Select(a => new { a.Action, a.ActorName }).ToListAsync();
        audit.Should().Contain(a => a.Action == "support.granted").And.Contain(a => a.Action == "support.session_opened" && a.ActorName == opUpn);
    }

    [Fact]
    public async Task Ending_a_tenant_exports_its_data_suspends_it_and_after_the_grace_period_purges_it_and_tells_the_products()
    {
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (tenant, admin, person) = await TenantAsync("end");
        var path = $"/admin/v1/platform/tenants/{tenant.Id}/deletion";

        // Export: every table of the tenant, without secrets.
        using (var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false }))
        {
            // BUG-114: a navigation from elsewhere (no CSRF header) neither exports nor records an export.
            using (var bare = new HttpRequestMessage(HttpMethod.Get, $"/admin/v1/platform/tenants/{tenant.Id}/export"))
            {
                bare.Headers.Add("Cookie", op);
                (await api.SendAsync(bare)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
            }

            using var req = new HttpRequestMessage(HttpMethod.Get, $"/admin/v1/platform/tenants/{tenant.Id}/export");
            req.Headers.Add("Cookie", op);
            req.Headers.Add("X-BlueID-CSRF", "1");
            var res = await api.SendAsync(req);
            res.StatusCode.Should().Be(HttpStatusCode.OK);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            var tables = doc.RootElement.GetProperty("tables");
            tables.GetProperty("directory.users").EnumerateArray().Select(u => u.GetProperty("user_principal_name").GetString())
                .Should().Contain([admin.UserPrincipalName, person.UserPrincipalName]);
            tables.EnumerateObject().SelectMany(t => t.Value.EnumerateArray()).SelectMany(r => r.EnumerateObject()).Select(p => p.Name)
                .Should().NotContain(n => n.Contains("hash", StringComparison.Ordinal) || n.Contains("secret", StringComparison.Ordinal));
        }

        (await stack.ApiAsync(op, HttpMethod.Post, path, new { graceDays = 7, reason = "Contract ended", confirmSlug = "wrong" })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        var (scheduled, sBody) = await stack.ApiAsync(op, HttpMethod.Post, path, new { graceDays = 7, reason = "Contract ended", confirmSlug = tenant.Slug });
        scheduled.Should().Be(HttpStatusCode.OK, sBody.ToString());
        sBody.GetProperty("data").GetProperty("tenant").GetProperty("status").GetString().Should().BeOneOf("Suspended", "SUSPENDED");
        sBody.GetProperty("data").GetProperty("deletionScheduledFor").ValueKind.Should().Be(JsonValueKind.String);
        (await stack.SignInAsync(person.UserPrincipalName, StackFixture.UserPassword)).Cookie.Should().BeNull("a tenant waiting for deletion is suspended");

        // Cancelling gives it back; scheduling again and letting the time pass purges it.
        var (cancelled, cBody) = await stack.ApiAsync(op, HttpMethod.Delete, path);
        cancelled.Should().Be(HttpStatusCode.OK, cBody.ToString());
        cBody.GetProperty("data").GetProperty("tenant").GetProperty("status").GetString().Should().BeOneOf("Active", "ACTIVE");
        (await stack.ApiAsync(op, HttpMethod.Post, path, new { graceDays = 7, reason = "Contract ended", confirmSlug = tenant.Slug })).Status
            .Should().Be(HttpStatusCode.OK);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters().Where(t => t.Id == tenant.Id)
                .ExecuteUpdateAsync(t => t.SetProperty(x => x.DeletionScheduledFor, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        (await stack.Web.Services.GetRequiredService<TenantPurger>().RunOnceAsync(default)).Should().BeGreaterThanOrEqualTo(1);
        var deleted = await WaitForAsync(e => e.Type == "tenant.deleted" && e.TenantId == tenant.Id.ToString("D"), "tenant.deleted");
        deleted.SubjectType.Should().Be("tenant");
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.Users.IgnoreQueryFilters().CountAsync(u => u.TenantId == tenant.Id)).Should().Be(0);
            (await db.Domains.IgnoreQueryFilters().CountAsync(x => x.TenantId == tenant.Id)).Should().Be(0);
            (await db.Tenants.IgnoreQueryFilters().AsNoTracking().SingleAsync(t => t.Id == tenant.Id)).Status.Should().Be(TenantStatus.Deleted);
            (await db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(o => o.TenantId == tenant.Id && o.EventType == "user.created").Select(o => o.Payload).ToListAsync())
                .Should().OnlyContain(p => !p.Contains(person.UserPrincipalName, StringComparison.Ordinal), "old events lose personal fields");
            // Contract 1.80: links and addresses made of its short name must never reach another organisation.
            var again = () => scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateTenantAsync("Again", tenant.Slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            (await again.Should().ThrowAsync<BlueID.Application.Common.AppException>()).Which.Code.Should().Be("tenant_slug_taken");
        }
    }
}
