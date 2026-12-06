using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>
/// docs/05 5.3 (contract 1.22, BlueAdmin B-05): <c>bid_admin_roles</c> lists the person's tenant-wide BlueID admin roles in the ID token
/// and in the access token of every resource; unit-scoped roles and people without a role carry no claim.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract122AdminRolesTests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    private static JsonElement PayloadOf(string jwt) => JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement;

    private static string[] AdminRolesOf(string jwt) =>
        PayloadOf(jwt).TryGetProperty("bid_admin_roles", out var r) ? [.. r.EnumerateArray().Select(x => x.GetString()!)] : [];

    [Fact]
    public async Task Tenant_admin_roles_travel_in_every_token_unit_roles_and_plain_users_do_not()
    {
        await world.TenantAsync();
        var helper = await world.UserAsync("roles.helper");
        var unit = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, "Roles unit", null, Actor.System, default));
        await world.WriterAsync(async (w, t) =>
        {
            await w.AssignAdminRoleAsync(t, helper.Id, Application.Security.AdminRoles.UserAdmin, AdminScope.Tenant, null, Actor.System, default);
            await w.AssignAdminRoleAsync(t, helper.Id, Application.Security.AdminRoles.HelpdeskAdmin, AdminScope.OrgUnit, unit.Id, Actor.System, default);
        });
        var cookie = await stack.CookieOfAsync(helper.UserPrincipalName);

        var directory = await world.UserTokenAsync(cookie, "openid profile directory.read", DirectoryWorld.DirectoryResource);
        directory.Status.Should().Be(HttpStatusCode.OK, directory.Body.ToString());
        AdminRolesOf(directory.AccessToken!).Should().Equal(Application.Security.AdminRoles.UserAdmin);
        AdminRolesOf(directory.IdToken!).Should().Equal(Application.Security.AdminRoles.UserAdmin);
        var sample = await world.UserTokenAsync(cookie, "openid sample.read", StackFixture.SampleApi);
        AdminRolesOf(sample.AccessToken!).Should().Equal([Application.Security.AdminRoles.UserAdmin], "every resource, not only the directory");

        var plain = await world.UserAsync("roles.nobody");
        var none = await world.UserTokenAsync(await stack.CookieOfAsync(plain.UserPrincipalName), "openid directory.read", DirectoryWorld.DirectoryResource);
        PayloadOf(none.AccessToken!).TryGetProperty("bid_admin_roles", out _).Should().BeFalse();
    }
}
