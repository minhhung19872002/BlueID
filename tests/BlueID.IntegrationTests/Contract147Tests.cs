using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.47 (docs/05 8.7, docs/00 D125, BlueAdmin B-39): the organisation approves support sessions of platform operators.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract147Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/support-access";
    private const string Requests = Policy + "/requests";
    private const string Why = "Ticket #4711: cannot see the licence";

    [Fact]
    public async Task The_operator_asks_a_global_administrator_approves_and_the_session_opens_once()
    {
        var t = await TenantAsync();
        var (op, opUpn) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var (other, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var admin = await stack.CookieOfAsync(t.Admin);
        var sessions = $"/admin/v1/platform/tenants/{t.Id}/support-sessions";
        var sent = $"/admin/v1/platform/tenants/{t.Id}/support-requests";

        // Off by default: as before 1.47.
        (await DataAsync(admin, HttpMethod.Get, Policy, null)).GetProperty("approvalRequired").GetBoolean().Should().BeFalse();
        (await DataAsync(op, HttpMethod.Post, sessions, new { userId = t.Person, reason = Why })).GetProperty("url").GetString().Should().StartWith("/support/start?ticket=");

        // Only a global administrator turns it on or decides.
        var security = await stack.CookieOfAsync(t.Security);
        (await stack.ApiAsync(security, HttpMethod.Put, Policy, new { approvalRequired = true })).Status.Should().Be(HttpStatusCode.Forbidden);
        (await DataAsync(admin, HttpMethod.Put, Policy, new { approvalRequired = true })).GetProperty("approvalRequired").GetBoolean().Should().BeTrue();

        (await CodeAsync(op, HttpMethod.Post, sessions, new { userId = t.Person, reason = "help" })).Should().Be((HttpStatusCode.BadRequest, "reason_required"));
        var (status, asked) = await stack.ApiAsync(op, HttpMethod.Post, sessions, new { userId = t.Person, reason = Why, minutes = 15 });
        status.Should().Be(HttpStatusCode.Accepted, asked.ToString());
        asked.GetProperty("data").GetProperty("url").ValueKind.Should().Be(JsonValueKind.Null, "nothing opens before the answer");
        var request = asked.GetProperty("data").GetProperty("request");
        request.GetProperty("status").GetString().Should().Be("PENDING");
        (request.GetProperty("expiresAt").GetDateTimeOffset() - DateTimeOffset.UtcNow).Should().BeCloseTo(TimeSpan.FromHours(12), TimeSpan.FromMinutes(1));
        var id = request.GetProperty("id").GetGuid();
        (await stack.MailToAsync(t.Admin)).Should().Contain(m => m.Subject.Contains("asks to sign in as", StringComparison.Ordinal));

        (await CodeAsync(op, HttpMethod.Post, $"{sent}/{id}/start", null)).Should().Be((HttpStatusCode.Conflict, "support_request_not_approved"));
        (await stack.ApiAsync(security, HttpMethod.Post, $"{Requests}/{id}/approve")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await DataAsync(security, HttpMethod.Get, Requests, null)).GetArrayLength().Should().Be(1);
        var decided = await DataAsync(admin, HttpMethod.Post, $"{Requests}/{id}/approve", null);
        decided.GetProperty("status").GetString().Should().Be("APPROVED");
        decided.GetProperty("operatorName").GetString().Should().Be(opUpn);
        (await CodeAsync(admin, HttpMethod.Post, $"{Requests}/{id}/deny", null)).Should().Be((HttpStatusCode.Conflict, "support_request_decided"));

        // The organisation approved this operator, not another one.
        (await CodeAsync(other, HttpMethod.Post, $"{sent}/{id}/start", null)).Should().Be((HttpStatusCode.NotFound, "support_request_not_found"));
        var starts = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => stack.ApiAsync(op, HttpMethod.Post, $"{sent}/{id}/start")));
        starts.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1, "an approval opens one session");
        var url = starts.Single(r => r.Status == HttpStatusCode.OK).Body.GetProperty("data").GetProperty("url").GetString()!;
        using var browser = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var open = new HttpRequestMessage(HttpMethod.Get, url);
        open.Headers.Add("Cookie", op);
        (await browser.SendAsync(open)).Headers.Location?.ToString().Should().Be("/portal/");
        (await CodeAsync(op, HttpMethod.Post, $"{sent}/{id}/start", null)).Should().Be((HttpStatusCode.Conflict, "support_request_used"));
        (await DataAsync(op, HttpMethod.Get, sent, null))[0].GetProperty("startedAt").ValueKind.Should().Be(JsonValueKind.String);

        // Both trails tell the whole story.
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        foreach (var action in new[] { "support.requested", "support.request_approved" })
        {
            var tenants = await db.AuditLogs.IgnoreQueryFilters().Where(a => a.Action == action && a.EntityId == id.ToString()).Select(a => a.TenantId).ToListAsync();
            tenants.Should().HaveCount(2, action).And.Contain(t.Id).And.OnlyHaveUniqueItems();
        }
    }

    [Fact]
    public async Task A_denied_or_expired_request_opens_nothing_and_other_tenants_see_none()
    {
        var t = await TenantAsync();
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        var admin = await stack.CookieOfAsync(t.Admin);
        await DataAsync(admin, HttpMethod.Put, Policy, new { approvalRequired = true });
        var sent = $"/admin/v1/platform/tenants/{t.Id}/support-requests";
        var denied = await AskAsync(op, t);
        var stranger = await stack.CookieOfAsync((await TenantAsync()).Admin);
        (await DataAsync(stranger, HttpMethod.Get, Requests, null)).GetArrayLength().Should().Be(0);
        (await CodeAsync(stranger, HttpMethod.Post, $"{Requests}/{denied}/approve", null)).Should().Be((HttpStatusCode.NotFound, "support_request_not_found"));
        (await stack.ApiAsync(admin, HttpMethod.Get, sent)).Status.Should().Be(HttpStatusCode.Forbidden);
        (await DataAsync(admin, HttpMethod.Post, $"{Requests}/{denied}/deny", null)).GetProperty("status").GetString().Should().Be("DENIED");
        (await CodeAsync(op, HttpMethod.Post, $"{sent}/{denied}/start", null)).Should().Be((HttpStatusCode.Conflict, "support_request_not_approved"));

        var (late, approved) = (await AskAsync(op, t), await AskAsync(op, t));
        await DataAsync(admin, HttpMethod.Post, $"{Requests}/{approved}/approve", null);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().SupportRequests.IgnoreQueryFilters().Where(r => r.Id == late || r.Id == approved)
                .ExecuteUpdateAsync(r => r.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        (await CodeAsync(admin, HttpMethod.Post, $"{Requests}/{late}/approve", null)).Should().Be((HttpStatusCode.Conflict, "support_request_expired"));
        (await CodeAsync(op, HttpMethod.Post, $"{sent}/{approved}/start", null)).Should().Be((HttpStatusCode.Conflict, "support_request_expired"));
        (await DataAsync(admin, HttpMethod.Get, Requests, null)).EnumerateArray().Select(r => r.GetProperty("status").GetString())
            .Should().BeEquivalentTo("DENIED", "EXPIRED", "EXPIRED");

        // The writer itself refuses a grant without an approval, whoever calls it.
        await using var direct = stack.WebScope();
        var act = () => direct.ServiceProvider.GetRequiredService<IDirectoryWriter>().GrantSupportAsync(t.Id, t.Person, Guid.NewGuid(), "op", Why, 15, Actor.System, default);
        (await act.Should().ThrowAsync<BlueID.Application.Common.AppException>()).Which.Code.Should().Be("support_approval_required");
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private async Task<Guid> AskAsync(string op, TestTenant t) =>
        (await DataAsync(op, HttpMethod.Post, $"/admin/v1/platform/tenants/{t.Id}/support-sessions", new { userId = t.Person, reason = Why }))
        .GetProperty("request").GetProperty("id").GetGuid();

    private async Task<JsonElement> DataAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        ((int)status).Should().BeInRange(200, 299, response.ToString());
        return response.GetProperty("data");
    }

    private async Task<(HttpStatusCode Status, string? Code)> CodeAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        return (status, response.GetProperty("errors")[0].GetProperty("code").GetString());
    }

    private sealed record TestTenant(Guid Id, string Admin, string Security, Guid Person);

    private async Task<TestTenant> TenantAsync()
    {
        var domain = "c147-" + Guid.NewGuid().ToString("N")[..8] + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("Lockbox Org", domain[..^5], TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, verified: true, isDefault: true, Actor.System, default);
        async Task<User> Add(string name, string? role)
        {
            var user = await w.CreateUserAsync(tenant.Id, new NewUser($"{name}@{domain}", name + " Lockbox", Password: StackFixture.UserPassword),
                Actor.System, default);
            if (role is not null)
            {
                await w.AssignAdminRoleAsync(tenant.Id, user.Id, role, Actor.System, default);
            }

            return user;
        }

        return new TestTenant(tenant.Id, (await Add("chief", AdminRoles.GlobalAdmin)).UserPrincipalName, (await Add("warden", AdminRoles.SecurityAdmin)).UserPrincipalName,
            (await Add("person", null)).Id);
    }
}
