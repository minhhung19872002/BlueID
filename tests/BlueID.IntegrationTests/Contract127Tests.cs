using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Domain;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.27 (docs/05 3.1 adminRoles, 5.3; docs/00 D66; BlueOffice R-OFFICE-03): product admin roles MAIL_ADMIN, CHAT_ADMIN,
/// DRIVE_ADMIN, OFFICE_ADMIN are assignable tenant-wide to people, listed by GET /admin/v1/admin-roles, carried in bid_admin_roles and
/// give no BlueID permission.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract127Tests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    private static string[] AdminRolesOf(string jwt)
    {
        var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(jwt.Split('.')[1])).RootElement;
        return payload.TryGetProperty("bid_admin_roles", out var r) ? [.. r.EnumerateArray().Select(x => x.GetString()!)] : [];
    }

    [Fact]
    public async Task Product_admin_roles_are_assignable_tenant_wide_travel_in_tokens_and_open_nothing_in_BlueID()
    {
        await world.TenantAsync();
        var person = await world.UserAsync("office.admin127");
        await world.WriterAsync((w, t) => w.AssignAdminRoleAsync(t, person.Id, AdminRoles.OfficeAdmin, AdminScope.Tenant, null, Actor.System, default));

        var unit = await world.WriterAsync((w, t) => w.CreateOrgUnitAsync(t, "Unit 127", null, Actor.System, default));
        var narrowed = async () => await world.WriterAsync((w, t) => w.AssignAdminRoleAsync(t, person.Id, AdminRoles.MailAdmin, AdminScope.OrgUnit, unit.Id,
            Actor.System, default));
        (await narrowed.Should().ThrowAsync<ValidationFailedException>()).Which.Errors.Should().Contain(e => e.Code == "admin_role_tenant_only");

        var token = await world.UserTokenAsync(await stack.CookieOfAsync(person.UserPrincipalName), "openid directory.read", DirectoryWorld.DirectoryResource);
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        AdminRolesOf(token.AccessToken!).Should().Equal(AdminRoles.OfficeAdmin);
        AdminRolesOf(token.IdToken!).Should().Equal(AdminRoles.OfficeAdmin);

        // No BlueID permission comes with it.
        foreach (var code in new[] { AdminRoles.MailAdmin, AdminRoles.ChatAdmin, AdminRoles.DriveAdmin, AdminRoles.OfficeAdmin })
        {
            AdminRoles.BuiltIn[code].Should().BeEmpty();
        }

        var catalogue = await world.DbAsync(db => new AdminRoleCatalogHandler(db, new NoTenantUser()).Handle(new ListAdminRoleDefinitions(), default));
        catalogue.Where(r => r.Product is not null && r.Source == "blueid").Select(r => (r.Code, r.Product))
            .Should().Equal(("MAIL_ADMIN", "BlueMail"), ("CHAT_ADMIN", "BlueChat"), ("DRIVE_ADMIN", "BlueDrive"), ("OFFICE_ADMIN", "BlueOffice"));
        catalogue.Single(r => r.Code == "OFFICE_ADMIN").Should().Match<AdminRoleDefinitionDto>(r =>
            r.Permissions.Count == 0 && r.Scopes.SequenceEqual(new[] { "TENANT" }) && r.AssignableTo.SequenceEqual(new[] { "USER", "GROUP" }));
    }
}

/// <summary>A caller of no tenant: the catalogue then has no custom roles (docs/00 D100).</summary>
internal sealed class NoTenantUser : BlueID.Application.Web.ICurrentUser
{
    public Guid UserId => Guid.Empty;
    public Guid TenantId => Guid.Empty;
    public Guid SessionId => Guid.Empty;
    public BlueID.Application.Directory.Actor Actor => BlueID.Application.Directory.Actor.System;
}
