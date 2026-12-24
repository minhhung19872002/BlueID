using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.62 (docs/05 13.36, docs/00 D140, docs/13 row 18f): access packages that take two approvals.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract162Tests(StackFixture stack)
{
    private const string Packages = "/admin/v1/access-packages";
    private const string Approvals = "/me/v1/access-package-approvals";

    [Fact]
    public async Task Two_different_people_approve_before_anything_is_given()
    {
        var t = await TenantAsync();
        var (asker, chief, second) = (await PersonAsync(t, "asker"), await PersonAsync(t, "chief"), await PersonAsync(t, "second"));
        var group = await PrepareAsync(t, asker, chief);
        var admin = await stack.CookieOfAsync(t.Admin);
        var (a, c, s) = (await stack.CookieOfAsync(asker.UserPrincipalName), await stack.CookieOfAsync(chief.UserPrincipalName), await stack.CookieOfAsync(second.UserPrincipalName));

        // The manager is on the second list too: that never makes one person enough.
        var package = Data(await stack.ApiAsync(admin, HttpMethod.Post, Packages, Body(group, [chief.Id, second.Id])));
        package.GetProperty("secondApprovalRequired").GetBoolean().Should().BeTrue();
        var id = package.GetProperty("id").GetGuid();
        var request = await AskAsync(a, id);
        (await WaitingAsync(s)).Should().BeEmpty("the first step comes first");
        Code(await DecideAsync(s, request, true)).Should().Be("access_package_request_not_found");

        // The manager presses twice at once: one first approval, never both.
        var twice = await Task.WhenAll(DecideAsync(c, request, true, "fine by me"), DecideAsync(c, request, true));
        twice.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1);
        Code(await DecideAsync(c, request, true)).Should().Be("access_package_request_not_found");
        (await WaitingAsync(c)).Should().BeEmpty();
        (await HoldsAsync(group, asker.Id)).Should().BeFalse();
        var mine = Data(await stack.ApiAsync(a, HttpMethod.Get, "/me/v1/access-packages")).EnumerateArray().Single();
        (mine.GetProperty("status").GetString(), mine.GetProperty("approvalSteps").GetInt32(), mine.GetProperty("waitingStep").GetInt32()).Should().Be(("PENDING", 2, 2));
        (await stack.MailToAsync(asker.UserPrincipalName)).Should().NotContain(m => m.Subject.Contains("Two steps"), "nothing is settled yet");
        (await stack.MailToAsync(second.UserPrincipalName)).Should().ContainSingle(m => m.Subject.Contains("Two steps"));

        var waiting = (await WaitingAsync(s)).Should().ContainSingle().Which;
        waiting.GetProperty("step").GetInt32().Should().Be(2);
        waiting.GetProperty("firstApprovedBy").GetString().Should().Be(chief.DisplayName);
        Data(await DecideAsync(s, request, true));
        (await HoldsAsync(group, asker.Id)).Should().BeTrue();
        (await stack.MailToAsync(asker.UserPrincipalName)).Should().ContainSingle(m => m.Subject.Contains("Two steps"));
        var history = Data(await stack.ApiAsync(admin, HttpMethod.Get, $"{Packages}/{id}/assignments"))[0];
        (history.GetProperty("firstDecidedBy").GetString(), history.GetProperty("decidedBy").GetString()).Should().Be((chief.UserPrincipalName, second.UserPrincipalName));
    }

    [Fact]
    public async Task The_second_step_can_refuse_and_is_never_lost_by_accident()
    {
        var t = await TenantAsync();
        var (asker, chief, second) = (await PersonAsync(t, "asker"), await PersonAsync(t, "chief"), await PersonAsync(t, "second"));
        var group = await PrepareAsync(t, asker, chief);
        var admin = await stack.CookieOfAsync(t.Admin);
        var (a, c, s) = (await stack.CookieOfAsync(asker.UserPrincipalName), await stack.CookieOfAsync(chief.UserPrincipalName), await stack.CookieOfAsync(second.UserPrincipalName));

        // Only the manager could give the second approval: told at once, and refusing still works.
        var id = Data(await stack.ApiAsync(admin, HttpMethod.Post, Packages, Body(group, [chief.Id]))).GetProperty("id").GetGuid();
        var request = await AskAsync(a, id);
        Code(await DecideAsync(c, request, true)).Should().Be("access_package_second_approver_missing");
        Data(await DecideAsync(c, request, false));

        Data(await stack.ApiAsync(admin, HttpMethod.Put, $"{Packages}/{id}", Body(group, [second.Id])));
        // A client of the older contract saves the package without knowing the field.
        Data(await stack.ApiAsync(admin, HttpMethod.Put, $"{Packages}/{id}", Body(group, null))).GetProperty("secondApprovalRequired").GetBoolean().Should().BeTrue();
        request = await AskAsync(a, id);
        Data(await DecideAsync(c, request, true));
        Data(await DecideAsync(s, request, false));
        (await HoldsAsync(group, asker.Id)).Should().BeFalse();

        // Each step has its own 14 days.
        request = await AskAsync(a, id);
        Data(await DecideAsync(c, request, true));
        await new DirectoryWorld(stack).DbAsync(db => db.AccessPackageAssignments.IgnoreQueryFilters().Where(x => x.Id == request)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.CreatedAt, x => x.CreatedAt.AddDays(-20))));
        await ExpireAsync();
        (await WaitingAsync(s)).Should().ContainSingle();

        // The only second approver is erased: the request stops, one approval does not become enough.
        await new DirectoryWorld(stack).DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == second.Id)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow.AddDays(-60))));
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().PurgeUserAsync(t.Id, second.Id, Actor.System, default);
        }

        var left = Data(await stack.ApiAsync(admin, HttpMethod.Get, Packages)).EnumerateArray().Single();
        left.GetProperty("secondApproverIds").GetArrayLength().Should().Be(0);
        left.GetProperty("secondApprovalRequired").GetBoolean().Should().BeTrue();
        Code(await DecideAsync(c, request, true)).Should().Be("access_package_request_not_found");

        // The administrator takes the second step away: the first approvers settle what waits.
        Data(await stack.ApiAsync(admin, HttpMethod.Put, $"{Packages}/{id}", Body(group, [])));
        Data(await DecideAsync(c, request, true));
        (await HoldsAsync(group, asker.Id)).Should().BeTrue();
    }

    private static object Body(Guid group, Guid[]? second) => second is null
        ? new { name = "Two steps", groupIds = new[] { group }, requestable = true, approvalRequired = true, approvers = "MANAGER", requireJustification = false, durationDays = 30 }
        : new { name = "Two steps", groupIds = new[] { group }, requestable = true, approvalRequired = true, approvers = "MANAGER", requireJustification = false, durationDays = 30, secondApproverIds = second };

    private static string Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    private static JsonElement Data((HttpStatusCode Status, JsonElement Body) r)
    {
        r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
        return r.Body.GetProperty("data");
    }

    private async Task<Guid> AskAsync(string cookie, Guid package) =>
        Data(await stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/access-packages/{package}/request", new { justification = "work" })).GetProperty("assignmentId").GetGuid();

    private Task<(HttpStatusCode Status, JsonElement Body)> DecideAsync(string cookie, Guid request, bool approve, string? note = null) =>
        stack.ApiAsync(cookie, HttpMethod.Post, $"{Approvals}/{request}", new { approve, note });

    private async Task<List<JsonElement>> WaitingAsync(string cookie) => Data(await stack.ApiAsync(cookie, HttpMethod.Get, Approvals)).EnumerateArray().Select(e => e.Clone()).ToList();

    private Task<bool> HoldsAsync(Guid group, Guid user) => new DirectoryWorld(stack).DbAsync(db =>
        db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == group && m.MemberUserId == user && m.DeletedAt == null));

    private async Task ExpireAsync()
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().ExpireAccessPackagesAsync(default);
    }

    private async Task<Guid> PrepareAsync(TestTenant t, User asker, User chief)
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        await w.SetManagerAsync(t.Id, asker.Id, chief.Id, Actor.System, default);
        return (await w.CreateGroupAsync(t.Id, new NewGroup("Vault"), Actor.System, default)).Id;
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c162-" + Guid.NewGuid().ToString("N")[..8];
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
