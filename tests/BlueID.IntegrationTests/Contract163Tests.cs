using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.63 (docs/05 13.37, docs/00 D141, docs/13 row 18d): another administrator approves before an eligible role becomes active.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract163Tests(StackFixture stack)
{
    private const string Eligibilities = "/admin/v1/admin-role-eligibilities";
    private const string Requests = "/admin/v1/role-activation-requests";

    [Fact]
    public async Task The_role_is_held_only_after_another_administrator_approves()
    {
        var t = await TenantAsync();
        var (standby, second) = (await PersonAsync(t, "standby"), await PersonAsync(t, "deputy"));
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().AssignAdminRoleAsync(t.Id, second.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        }

        var (admin, deputy, p) = (await stack.CookieOfAsync(t.Admin), await stack.CookieOfAsync(second.UserPrincipalName), await stack.CookieOfAsync(standby.UserPrincipalName));
        var id = Data(await stack.ApiAsync(admin, HttpMethod.Post, Eligibilities, new { userId = standby.Id, role = "GLOBAL_ADMIN", scope = "TENANT", approvalRequired = true }))
            .GetProperty("id").GetGuid();
        var activate = $"/me/v1/roles/{id}/activate";

        // Everything an activation needs is proven when asking.
        Code(await stack.ApiAsync(p, HttpMethod.Post, activate, new { hours = 2, justification = "Ticket 1" })).Should().Be("role_activation_mfa_required");
        await SecondFactorAsync(standby.Id);
        Data(await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/role-activation-settings", new { maxHours = 8, requireMfa = true, requireJustification = false }));
        Code(await stack.ApiAsync(p, HttpMethod.Post, activate, new { hours = 2 })).Should().Be("role_activation_justification_required", "the approver needs a reason");
        var clicks = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => stack.ApiAsync(p, HttpMethod.Post, activate, new { hours = 2, justification = "Ticket 1" })));
        var asked = Data(clicks.Single(r => r.Status == HttpStatusCode.OK));
        clicks.Where(r => r.Status != HttpStatusCode.OK).Should().OnlyContain(r => Code(r) == "role_activation_already_requested");
        asked.GetProperty("activationId").ValueKind.Should().Be(JsonValueKind.Null);
        var request = asked.GetProperty("requestId").GetGuid();
        (await stack.ApiAsync(p, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden, "asking gives nothing");
        (await stack.ApiAsync(p, HttpMethod.Post, $"{Requests}/{request}/approve", new { })).Status.Should().Be(HttpStatusCode.Forbidden);
        foreach (var approver in new[] { t.Admin, second.UserPrincipalName })
        {
            (await stack.MailToAsync(approver)).Should().ContainSingle(m => m.Subject.Contains("GLOBAL_ADMIN") && m.Body.Contains("Ticket 1"));
        }

        // Two administrators at once: one decision, one activation.
        var both = await Task.WhenAll(stack.ApiAsync(admin, HttpMethod.Post, $"{Requests}/{request}/approve", new { note = "go" }),
            stack.ApiAsync(deputy, HttpMethod.Post, $"{Requests}/{request}/approve", new { }));
        both.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1, both[0].Body + " " + both[1].Body);
        var mine = Data(await stack.ApiAsync(p, HttpMethod.Get, "/me/v1/roles")).GetProperty("eligible")[0];
        mine.GetProperty("activeUntil").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddHours(2), TimeSpan.FromMinutes(2));
        mine.GetProperty("requestId").ValueKind.Should().Be(JsonValueKind.Null);
        (await stack.ApiAsync(p, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.MailToAsync(standby.UserPrincipalName)).Should().ContainSingle(m => m.Subject.Contains("GLOBAL_ADMIN"));
        Code(await stack.ApiAsync(p, HttpMethod.Post, activate, new { hours = 1, justification = "more" })).Should().Be("role_already_active");
    }

    [Fact]
    public async Task Nobody_approves_themselves_and_old_withdrawn_or_orphaned_requests_give_nothing()
    {
        var t = await TenantAsync();
        var standby = await PersonAsync(t, "standby");
        var (admin, p) = (await stack.CookieOfAsync(t.Admin), await stack.CookieOfAsync(standby.UserPrincipalName));
        await SecondFactorAsync(standby.Id);
        var id = Data(await stack.ApiAsync(admin, HttpMethod.Post, Eligibilities, new { userId = standby.Id, role = "USER_ADMIN", scope = "TENANT" })).GetProperty("id").GetGuid();
        Data(await stack.ApiAsync(admin, HttpMethod.Put, $"{Eligibilities}/{id}/approval", new { approvalRequired = true })).GetProperty("approvalRequired").GetBoolean().Should().BeTrue();

        // Holding the right to assign roles does not help with one's own request.
        var first = await AskAsync(p, id);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().AssignAdminRoleAsync(t.Id, standby.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        }

        Data(await stack.ApiAsync(p, HttpMethod.Get, Requests))[0].GetProperty("mine").GetBoolean().Should().BeTrue();
        Code(await stack.ApiAsync(p, HttpMethod.Post, $"{Requests}/{first}/approve", new { })).Should().Be("role_activation_own_request");
        Data(await stack.ApiAsync(admin, HttpMethod.Post, $"{Requests}/{first}/deny", new { note = "not today" }));
        Code(await stack.ApiAsync(admin, HttpMethod.Post, $"{Requests}/{first}/approve", new { })).Should().Be("role_activation_request_not_found");

        var withdrawn = await AskAsync(p, id);
        Data(await stack.ApiAsync(p, HttpMethod.Post, $"/me/v1/roles/activation-requests/{withdrawn}/withdraw", new { }));
        Code(await stack.ApiAsync(admin, HttpMethod.Post, $"{Requests}/{withdrawn}/approve", new { })).Should().Be("role_activation_request_not_found");

        var old = await AskAsync(p, id);
        await new DirectoryWorld(stack).DbAsync(db => db.RoleActivationRequests.IgnoreQueryFilters().Where(r => r.Id == old)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.RequestedAt, r => r.RequestedAt.AddHours(-25))));
        Data(await stack.ApiAsync(admin, HttpMethod.Get, Requests)).GetArrayLength().Should().Be(0);
        Code(await stack.ApiAsync(admin, HttpMethod.Post, $"{Requests}/{old}/approve", new { })).Should().Be("role_activation_request_not_found");

        var orphan = await AskAsync(p, id);
        Data(await stack.ApiAsync(admin, HttpMethod.Delete, $"{Eligibilities}/{id}"));
        Code(await stack.ApiAsync(admin, HttpMethod.Post, $"{Requests}/{orphan}/approve", new { })).Should().Be("role_activation_request_not_found");
        (await new DirectoryWorld(stack).DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.EligibilityId == id))).Should().Be(0);
    }

    [Fact]
    public async Task Without_another_administrator_the_person_is_told_at_once()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var owner = await new DirectoryWorld(stack).DbAsync(db => db.Users.IgnoreQueryFilters().FirstAsync(u => u.UserPrincipalName == t.Admin));
        await SecondFactorAsync(owner.Id);
        var id = Data(await stack.ApiAsync(admin, HttpMethod.Post, Eligibilities, new { userId = owner.Id, role = "USER_ADMIN", scope = "TENANT", approvalRequired = true })).GetProperty("id").GetGuid();
        Code(await stack.ApiAsync(admin, HttpMethod.Post, $"/me/v1/roles/{id}/activate", new { hours = 1, justification = "work" })).Should().Be("role_activation_no_approver");
    }

    private static string Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    private static JsonElement Data((HttpStatusCode Status, JsonElement Body) r)
    {
        r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
        return r.Body.GetProperty("data");
    }

    private async Task<Guid> AskAsync(string cookie, Guid eligibility) =>
        Data(await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/roles/{eligibility}/activate", new { hours = 1, justification = "work" })).GetProperty("requestId").GetGuid();

    private Task<int> SecondFactorAsync(Guid user) => new DirectoryWorld(stack).DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == user && s.RevokedAt == null)
        .ExecuteUpdateAsync(s => s.SetProperty(x => x.Amr, "[\"pwd\",\"otp\",\"mfa\"]")));

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c163-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return new TestTenant(tenant.Id, domain, admin);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}-{Guid.NewGuid().ToString("N")[..6]}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
    }
}
