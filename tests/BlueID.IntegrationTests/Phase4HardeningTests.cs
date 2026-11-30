using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Security review of administration authorization and the directory API (2026-11-30, BUG-094..097).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase4HardeningTests(StackFixture stack)
{
    private sealed record Org(Guid Tenant, string Domain, User Global, User Other);

    private async Task<Org> OrgAsync(string prefix)
    {
        var slug = prefix + Guid.NewGuid().ToString("N")[..6];
        var domain = slug + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = await w.CreateTenantAsync("Admin review " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(t.Id, domain, true, true, Actor.System, default);
        var global = await w.CreateUserAsync(t.Id, new NewUser("global@" + domain, "Global One", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(t.Id, global.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        var other = await w.CreateUserAsync(t.Id, new NewUser("global2@" + domain, "Global Two", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(t.Id, other.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return new Org(t.Id, domain, global, other);
    }

    private async Task<User> PersonAsync(Org org, string local, string? role = null, Guid? unit = null)
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var u = await w.CreateUserAsync(org.Tenant, new NewUser(local + "@" + org.Domain, "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
        if (unit is { } ou)
        {
            await w.SetOrgUnitAsync(org.Tenant, u.Id, ou, Actor.System, default);
        }

        if (role is not null)
        {
            await w.AssignAdminRoleAsync(org.Tenant, u.Id, role, unit is null ? AdminScope.Tenant : AdminScope.OrgUnit, unit, Actor.System, default);
        }

        return u;
    }

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) =>
        r.Body.ValueKind == JsonValueKind.Object && r.Body.TryGetProperty("errors", out var e) && e.GetArrayLength() > 0 ? e[0].GetProperty("code").GetString() : r.Status.ToString();

    [Fact]
    public async Task A_helpdesk_administrator_cannot_take_over_a_global_administrator()
    {
        var org = await OrgAsync("hd");
        var helpdesk = await PersonAsync(org, "helpdesk", AdminRoles.HelpdeskAdmin);
        var userAdmin = await PersonAsync(org, "useradmin", AdminRoles.UserAdmin);
        var plain = await PersonAsync(org, "plain");
        var hd = await stack.CookieOfAsync(helpdesk.UserPrincipalName);
        var ua = await stack.CookieOfAsync(userAdmin.UserPrincipalName);

        // BUG-094: the password, MFA, account and sign-in name of an administrator are a global administrator's to change.
        Code(await stack.ApiAsync(hd, HttpMethod.Post, $"/admin/v1/users/{org.Other.Id}/reset-password", new { password = "Copper-Harbour-Lantern-55", mustChange = false }))
            .Should().Be("target_is_administrator");
        Code(await stack.ApiAsync(hd, HttpMethod.Post, $"/admin/v1/users/{org.Other.Id}/reset-mfa", new { })).Should().Be("target_is_administrator");
        Code(await stack.ApiAsync(ua, HttpMethod.Post, $"/admin/v1/users/{org.Other.Id}/disable", new { reason = "x" })).Should().Be("target_is_administrator");
        Code(await stack.ApiAsync(ua, HttpMethod.Delete, $"/admin/v1/users/{org.Other.Id}")).Should().Be("target_is_administrator");
        // People without administrator roles are still theirs to help.
        (await stack.ApiAsync(hd, HttpMethod.Post, $"/admin/v1/users/{plain.Id}/reset-password", new { password = "Copper-Harbour-Lantern-55", mustChange = true }))
            .Status.Should().Be(HttpStatusCode.OK);
        // A global administrator may.
        var ga = await stack.CookieOfAsync(org.Global.UserPrincipalName);
        (await stack.ApiAsync(ga, HttpMethod.Post, $"/admin/v1/users/{org.Other.Id}/reset-password", new { password = "Copper-Harbour-Lantern-56", mustChange = true }))
            .Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task A_groups_administrator_cannot_join_a_group_that_grants_rights()
    {
        var org = await OrgAsync("grp");
        var groupsAdmin = await PersonAsync(org, "groupsadmin", AdminRoles.GroupsAdmin);
        Guid privileged, inner, plainGroup;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            privileged = (await w.CreateGroupAsync(org.Tenant, new NewGroup("Mail admins"), Actor.System, default)).Id;
            inner = (await w.CreateGroupAsync(org.Tenant, new NewGroup("Inner team"), Actor.System, default)).Id;
            plainGroup = (await w.CreateGroupAsync(org.Tenant, new NewGroup("Book club"), Actor.System, default)).Id;
            await w.AddMemberAsync(org.Tenant, privileged, null, inner, Actor.System, default);
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var resource = await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => r.Id).FirstAsync();
            db.AppRoleAssignments.Add(new AppRoleAssignment { TenantId = org.Tenant, ResourceId = resource, Role = "Mail.Admin", GroupId = privileged });
            await db.SaveChangesAsync();
        }

        var cookie = await stack.CookieOfAsync(groupsAdmin.UserPrincipalName);
        // BUG-095: membership of a group holding a product role (directly or through a parent group) is a global administrator's to change.
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/groups/{privileged}/members", new { userId = groupsAdmin.Id })).Should().Be("group_is_privileged");
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/groups/{inner}/members", new { userId = groupsAdmin.Id })).Should().Be("group_is_privileged");
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/groups/{plainGroup}/members", new { userId = groupsAdmin.Id })).Status.Should().Be(HttpStatusCode.OK);
        var ga = await stack.CookieOfAsync(org.Global.UserPrincipalName);
        (await stack.ApiAsync(ga, HttpMethod.Post, $"/admin/v1/groups/{privileged}/members", new { userId = groupsAdmin.Id })).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task An_org_unit_administrator_does_not_manage_the_tenants_guests()
    {
        var org = await OrgAsync("gst");
        Guid unit;
        await using (var scope = stack.WebScope())
        {
            unit = (await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateOrgUnitAsync(org.Tenant, "Sales", null, Actor.System, default)).Id;
        }

        var unitAdmin = await PersonAsync(org, "unitadmin", AdminRoles.UserAdmin, unit);
        var cookie = await stack.CookieOfAsync(unitAdmin.UserPrincipalName);
        // BUG-096: guests belong to no unit; their list and expiry are for tenant-wide administrators.
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/guests")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(await stack.CookieOfAsync(org.Global.UserPrincipalName), HttpMethod.Get, "/admin/v1/guests")).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task A_persons_token_sees_only_what_the_person_may_see_whatever_its_scope_names()
    {
        var world = new DirectoryWorld(stack);
        var tenant = await world.TenantAsync();
        var person = await world.UserAsync("scope.reader." + Guid.NewGuid().ToString("N")[..6]);
        Guid hidden;
        await using (var scope = stack.WebScope())
        {
            hidden = (await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateGroupAsync(tenant,
                new NewGroup("Secret board " + Guid.NewGuid().ToString("N")[..6], Visibility: GroupVisibility.Private), Actor.System, default)).Id;
        }

        // An application allowed the ".all" and delta scopes, used on behalf of an ordinary person.
        const string client = "t-dir-all-spa";
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>().EnsureClientAsync(tenant,
                new BlueID.Application.OAuth.ClientDefinition(client, "Directory explorer", ApplicationKind.Public, [OAuthHelper.Redirect], [],
                    [OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.AuthorizationCode], [DirectoryWorld.DirectoryResource],
                    [.. BlueID.Application.OAuth.ApplicationRegistry.OidcScopes, "directory.read.all", "directory.delta"], FirstParty: true), default);
        }

        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var oauth = new OAuthHelper(stack);
        var (verifier, challenge) = OAuthHelper.Pkce();
        var authorize = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(client, "openid directory.read.all directory.delta",
            DirectoryWorld.DirectoryResource, challenge));
        var location = authorize.Location ?? "";
        location.Should().Contain("code=", authorize.Body);

        var token = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(location)["code"], ["redirect_uri"] = OAuthHelper.Redirect,
            ["client_id"] = client, ["code_verifier"] = verifier, ["resource"] = DirectoryWorld.DirectoryResource,
        });
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());

        // BUG-097: "read.all" on a person's token does not open private groups; delta (every member of every group) is not for them.
        var (_, groups, _) = await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/directory/v1/groups?top=500");
        groups.ToString().Should().NotContain(hidden.ToString("D"));
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, $"/directory/v1/groups/{hidden}")).Status.Should().Be(HttpStatusCode.NotFound);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, "/directory/v1/groups/delta")).Status.Should().Be(HttpStatusCode.Forbidden);
    }
}

