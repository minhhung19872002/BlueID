using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.48 (docs/05 8.7, docs/00 D126, BlueAdmin B-40): groups in org units, managed by the unit's administrators.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract148Tests(StackFixture stack)
{
    private const string Groups = "/admin/v1/groups";

    [Fact]
    public async Task A_unit_groups_administrator_manages_the_groups_of_the_unit_and_the_units_below()
    {
        var t = await TenantAsync();
        var (admin, unitAdmin) = (await stack.CookieOfAsync(t.Admin), await stack.CookieOfAsync(t.UnitAdmin));
        var outside = await CreateAsync(admin, "Whole company", null);
        var placed = await CreateAsync(admin, "Sales team", null);
        (await DataAsync(unitAdmin, HttpMethod.Get, Groups, null)).GetProperty("items").GetArrayLength().Should().Be(0);
        (await CodeAsync(unitAdmin, HttpMethod.Get, $"{Groups}/{placed}", null)).Should().Be((HttpStatusCode.NotFound, "group_not_found"));

        (await DataAsync(admin, HttpMethod.Put, $"{Groups}/{placed}/org-unit", new { orgUnitId = t.Child })).GetProperty("orgUnitId").GetGuid().Should().Be(t.Child);
        (await NamesAsync(unitAdmin, "")).Should().Equal("Sales team");
        (await NamesAsync(admin, $"?filter={Uri.EscapeDataString($"orgUnitId eq \"{t.Child}\"")}")).Should().Equal("Sales team");

        // What the forms need (docs/05 8.7): every domain and the whole tree of units, by name.
        (await DataAsync(unitAdmin, HttpMethod.Get, "/admin/v1/domains", null)).EnumerateArray().Select(d => d.GetProperty("name").GetString()).Should().Equal(t.Domain);
        (await DataAsync(unitAdmin, HttpMethod.Get, "/admin/v1/org-units", null)).EnumerateArray().Select(u => u.GetProperty("id").GetGuid()).Should().BeEquivalentTo([t.Unit, t.Child, t.Other]);

        // Members and owners: people and groups within reach only; anyone may be taken out.
        await DataAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{placed}/members", new { userId = t.Inside });
        await DataAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{placed}/owners", new { userId = t.Inside });
        (await CodeAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{placed}/members", new { userId = t.Outside })).Should().Be((HttpStatusCode.NotFound, "user_not_found"));
        (await CodeAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{placed}/owners", new { userId = t.Outside })).Should().Be((HttpStatusCode.NotFound, "user_not_found"));
        (await CodeAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{placed}/members", new { groupId = outside })).Should().Be((HttpStatusCode.NotFound, "group_not_found"));
        await DataAsync(admin, HttpMethod.Post, $"{Groups}/{placed}/members", new { userId = t.Outside });
        await DataAsync(unitAdmin, HttpMethod.Delete, $"{Groups}/{placed}/members/{t.Outside}", null);

        // Creating and moving: only into units within reach, and no rule that picks people of every unit.
        (await CodeAsync(unitAdmin, HttpMethod.Post, Groups, Body("No unit", null))).Should().Be((HttpStatusCode.Forbidden, "org_unit_outside_scope"));
        (await CodeAsync(unitAdmin, HttpMethod.Post, Groups, Body("Other unit", t.Other))).Should().Be((HttpStatusCode.Forbidden, "org_unit_outside_scope"));
        (await CodeAsync(unitAdmin, HttpMethod.Post, Groups, new { displayName = "Everyone", type = "SECURITY", membership = "DYNAMIC", dynamicRule = "accountEnabled eq true",
            visibility = "PRIVATE", orgUnitId = t.Unit })).Should().Be((HttpStatusCode.Forbidden, "group_rule_tenant_wide"));
        var own = await CreateAsync(unitAdmin, "Own group", t.Unit);
        (await CodeAsync(unitAdmin, HttpMethod.Put, $"{Groups}/{own}/org-unit", new { orgUnitId = (Guid?)null })).Should().Be((HttpStatusCode.Forbidden, "org_unit_outside_scope"));
        (await CodeAsync(unitAdmin, HttpMethod.Put, $"{Groups}/{own}/org-unit", new { orgUnitId = t.Other })).Should().Be((HttpStatusCode.Forbidden, "org_unit_outside_scope"));
        await DataAsync(unitAdmin, HttpMethod.Put, $"{Groups}/{own}/org-unit", new { orgUnitId = t.Child });
        (await CodeAsync(admin, HttpMethod.Put, $"{Groups}/{own}/org-unit", new { orgUnitId = Guid.NewGuid() })).Should().Be((HttpStatusCode.NotFound, "org_unit_not_found"));

        // Deleted groups follow the same reach.
        await DataAsync(admin, HttpMethod.Delete, $"{Groups}/{outside}", null);
        await DataAsync(unitAdmin, HttpMethod.Delete, $"{Groups}/{own}", null);
        (await DataAsync(unitAdmin, HttpMethod.Get, $"{Groups}/deleted", null)).EnumerateArray().Select(g => g.GetProperty("id").GetGuid()).Should().Equal(own);
        (await CodeAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{outside}/restore", null)).Should().Be((HttpStatusCode.NotFound, "group_not_found"));
        (await CodeAsync(unitAdmin, HttpMethod.Delete, $"{Groups}/{outside}/permanent", null)).Should().Be((HttpStatusCode.NotFound, "group_not_found"));
        await DataAsync(unitAdmin, HttpMethod.Post, $"{Groups}/{own}/restore", null);
    }

    [Fact]
    public async Task Every_group_endpoint_refuses_a_group_outside_the_units_and_the_rest_stays_tenant_wide()
    {
        var t = await TenantAsync();
        var (admin, unitAdmin) = (await stack.CookieOfAsync(t.Admin), await stack.CookieOfAsync(t.UnitAdmin));
        var g = $"{Groups}/{await CreateAsync(admin, "Elsewhere", t.Other)}";
        foreach (var (method, path, body) in new (HttpMethod, string, object?)[]
                 {
                     (HttpMethod.Get, "", null), (HttpMethod.Get, "/members", null), (HttpMethod.Get, "/owners", null), (HttpMethod.Get, "/licenses", null), (HttpMethod.Get, "/license-plans", null),
                     (HttpMethod.Get, "/expiration", null), (HttpMethod.Post, "/renew", null), (HttpMethod.Patch, "", new { displayName = "Taken" }),
                     (HttpMethod.Post, "/aliases", new { address = "x@" + t.Domain }), (HttpMethod.Delete, "/aliases/x@" + t.Domain, null),
                     (HttpMethod.Post, "/members", new { userId = t.Inside }), (HttpMethod.Delete, $"/members/{t.Inside}", null),
                     (HttpMethod.Post, "/owners", new { userId = t.Inside }), (HttpMethod.Delete, $"/owners/{t.Inside}", null),
                     (HttpMethod.Post, "/owner-claims", new { userIds = new[] { t.Inside } }),
                     (HttpMethod.Put, "/org-unit", new { orgUnitId = t.Unit }), (HttpMethod.Delete, "", null),
                 })
        {
            (await CodeAsync(unitAdmin, method, g + path, body)).Should().Be((HttpStatusCode.NotFound, "group_not_found"), $"{method} {path}");
        }

        foreach (var path in new[] { "/admin/v1/resources", "/admin/v1/app-role-assignments", "/admin/v1/subscriptions" })
        {
            (await CodeAsync(unitAdmin, HttpMethod.Get, path, null)).Should().Be((HttpStatusCode.Forbidden, "forbidden"), path);
        }

        (await DataAsync(unitAdmin, HttpMethod.Get, "/admin/v1/me/admin-access", null)).GetProperty("orgUnitPermissions").EnumerateArray().Select(p => p.GetString())
            .Should().Equal("directory.groups.read", "directory.groups.write", "directory.users.read");

        // A new group endpoint opened to units must be added to this list (and its handler must check the group).
        typeof(BlueID.Api.Controllers.AdminGroupsController).Assembly.GetTypes().SelectMany(c => c.GetMethods())
            .Count(m => m.GetCustomAttributes(typeof(BlueID.Application.Web.RequirePermissionAttribute), false).OfType<BlueID.Application.Web.RequirePermissionAttribute>().Any(a => a.Units))
            .Should().Be(22);
    }

    [Fact]
    public async Task A_unit_with_a_group_is_not_deleted_and_a_group_restored_after_its_unit_has_none()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var g = await CreateAsync(admin, "In other", t.Other);
        (await CodeAsync(admin, HttpMethod.Delete, $"/admin/v1/org-units/{t.Other}", null)).Should().Be((HttpStatusCode.Conflict, "org_unit_not_empty"));
        await DataAsync(admin, HttpMethod.Delete, $"{Groups}/{g}", null);
        await DataAsync(admin, HttpMethod.Delete, $"/admin/v1/org-units/{t.Other}", null);
        await DataAsync(admin, HttpMethod.Post, $"{Groups}/{g}/restore", null);
        (await DataAsync(admin, HttpMethod.Get, $"{Groups}/{g}", null)).GetProperty("orgUnitId").ValueKind.Should().Be(JsonValueKind.Null);
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private static object Body(string name, Guid? unit) => new { displayName = name, type = "SECURITY", membership = "ASSIGNED", visibility = "PRIVATE", orgUnitId = unit };

    private async Task<Guid> CreateAsync(string cookie, string name, Guid? unit) => (await DataAsync(cookie, HttpMethod.Post, Groups, Body(name, unit))).GetProperty("id").GetGuid();

    private async Task<List<string?>> NamesAsync(string cookie, string query) =>
        (await DataAsync(cookie, HttpMethod.Get, Groups + query, null)).GetProperty("items").EnumerateArray().Select(g => g.GetProperty("displayName").GetString()).ToList();

    private async Task<JsonElement> DataAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        ((int)status).Should().BeInRange(200, 299, $"{method} {path}: {response}");
        return response.GetProperty("data");
    }

    private async Task<(HttpStatusCode Status, string? Code)> CodeAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        ((int)status).Should().BeGreaterThanOrEqualTo(400, $"{method} {path}: {response}");
        return (status, response.GetProperty("errors")[0].GetProperty("code").GetString());
    }

    private sealed record TestTenant(string Domain, string Admin, string UnitAdmin, Guid Unit, Guid Child, Guid Other, Guid Inside, Guid Outside);

    private async Task<TestTenant> TenantAsync()
    {
        var domain = "c148-" + Guid.NewGuid().ToString("N")[..8] + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("Unit Org", domain[..^5], TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, verified: true, isDefault: true, Actor.System, default);
        var unit = (await w.CreateOrgUnitAsync(tenant.Id, "North", null, Actor.System, default)).Id;
        var child = (await w.CreateOrgUnitAsync(tenant.Id, "North shop", unit, Actor.System, default)).Id;
        var other = (await w.CreateOrgUnitAsync(tenant.Id, "South", null, Actor.System, default)).Id;
        async Task<User> Add(string name) => await w.CreateUserAsync(tenant.Id, new NewUser($"{name}@{domain}", name + " Person", Password: StackFixture.UserPassword), Actor.System, default);
        var (chief, warden, inside, outside) = (await Add("chief"), await Add("warden"), await Add("inside"), await Add("outside"));
        await w.AssignAdminRoleAsync(tenant.Id, chief.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, warden.Id, AdminRoles.GroupsAdmin, AdminScope.OrgUnit, unit, Actor.System, default);
        await w.SetOrgUnitAsync(tenant.Id, inside.Id, child, Actor.System, default);
        return new TestTenant(domain, chief.UserPrincipalName, warden.UserPrincipalName, unit, child, other, inside.Id, outside.Id);
    }
}
