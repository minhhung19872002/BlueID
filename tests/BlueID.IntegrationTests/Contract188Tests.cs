using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.88 (docs/05 13.61): an administrator reads a person's manager and direct reports, an org-unit administrator only those within reach.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract188Tests(StackFixture stack)
{
    [Fact]
    public async Task Manager_and_direct_reports_are_read_within_reach()
    {
        const string domain = "lines188.test";
        Guid boss, lead, near, far, gone;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Lines 188", "lines188", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            async Task<Guid> Add(string name) =>
                (await w.CreateUserAsync(tenant.Id, new NewUser($"{name}@{domain}", name + " Person", Password: StackFixture.UserPassword), Actor.System, default)).Id;
            var (chief, warden) = (await Add("chief"), await Add("warden"));
            (boss, lead, near, far, gone) = (await Add("boss"), await Add("lead"), await Add("near"), await Add("far"), await Add("gone"));
            var unit = (await w.CreateOrgUnitAsync(tenant.Id, "North", null, Actor.System, default)).Id;
            await w.AssignAdminRoleAsync(tenant.Id, chief, AdminRoles.GlobalAdmin, Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, warden, AdminRoles.UserAdmin, AdminScope.OrgUnit, unit, Actor.System, default);
            await w.SetManagerAsync(tenant.Id, lead, boss, Actor.System, default);
            foreach (var report in new[] { near, far, gone })
            {
                await w.SetManagerAsync(tenant.Id, report, lead, Actor.System, default);
            }

            await w.SetOrgUnitAsync(tenant.Id, lead, unit, Actor.System, default);
            await w.SetOrgUnitAsync(tenant.Id, near, unit, Actor.System, default);
            await w.DeleteUserAsync(tenant.Id, gone, Actor.System, default);
        }

        var admin = await stack.CookieOfAsync("chief@" + domain);
        (await ManagerAsync(admin, lead)).Should().Be((HttpStatusCode.OK, boss.ToString()));
        (await ReportsAsync(admin, lead)).Should().BeEquivalentTo([near, far], "a deleted person reports to nobody");
        (await ManagerAsync(admin, boss)).Should().Be((HttpStatusCode.NotFound, "manager_not_found"));
        (await ReportsAsync(admin, near)).Should().BeEmpty();

        // The unit's administrator: names outside the unit stay hidden, as everywhere else.
        var unitAdmin = await stack.CookieOfAsync("warden@" + domain);
        (await ManagerAsync(unitAdmin, near)).Should().Be((HttpStatusCode.OK, lead.ToString()));
        (await ManagerAsync(unitAdmin, lead)).Should().Be((HttpStatusCode.NotFound, "manager_not_found"));
        (await ReportsAsync(unitAdmin, lead)).Should().Equal(near);
        (await ManagerAsync(unitAdmin, far)).Should().Be((HttpStatusCode.NotFound, "user_not_found"));
        (await stack.ApiAsync(unitAdmin, HttpMethod.Get, $"/admin/v1/users/{boss}/direct-reports")).Status.Should().Be(HttpStatusCode.NotFound);

        // Not an administrator: nothing.
        (await stack.ApiAsync(await stack.CookieOfAsync("boss@" + domain), HttpMethod.Get, $"/admin/v1/users/{lead}/direct-reports")).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    private async Task<(HttpStatusCode, string?)> ManagerAsync(string cookie, Guid person)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{person}/manager");
        return (status, status == HttpStatusCode.OK ? body.GetProperty("data").GetProperty("id").GetString() : body.GetProperty("errors")[0].GetProperty("code").GetString());
    }

    private async Task<List<Guid>> ReportsAsync(string cookie, Guid person)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{person}/direct-reports");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return [.. body.GetProperty("data").EnumerateArray().Select(u => u.GetProperty("id").GetGuid())];
    }
}
