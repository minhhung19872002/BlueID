using System.Text.Json;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>
/// One role an administrator can hand out (contract 1.23, BlueAdmin B-10). <c>source</c> = <c>blueid</c>: a BlueID admin role, given
/// to people only (docs/00 D56) through <c>/admin/v1/admin-role-assignments</c>, tenant-wide or (when <c>scopes</c> has ORG_UNIT) for one
/// organizational unit. <c>source</c> = <c>product</c>: an app role of a Blue product (its <c>roles</c> claim), given to people or groups
/// through <c>/admin/v1/app-role-assignments</c> with <c>resourceId</c>.
/// </summary>
public sealed record AdminRoleDefinitionDto(string Code, string Source, string DisplayName, string Description, IReadOnlyList<string> Permissions,
    IReadOnlyList<string> Scopes, IReadOnlyList<string> AssignableTo, Guid? ResourceId, string? Resource, string? Product);

public sealed record ListAdminRoleDefinitions : IRequest<IReadOnlyList<AdminRoleDefinitionDto>>;

public sealed class AdminRoleCatalogHandler(BlueIdDbContext db) : IRequestHandler<ListAdminRoleDefinitions, IReadOnlyList<AdminRoleDefinitionDto>>
{
    /// <summary>Names and descriptions of the BlueID roles (English; the admin center translates by code).</summary>
    public static readonly IReadOnlyDictionary<string, (string Name, string Description)> Texts = new Dictionary<string, (string, string)>(StringComparer.Ordinal)
    {
        [AdminRoles.GlobalAdmin] = ("Global administrator", "Everything in the organisation, including roles, domains, policies and applications."),
        [AdminRoles.UserAdmin] = ("User administrator", "People, groups, licences and guest invitations."),
        [AdminRoles.GroupsAdmin] = ("Groups administrator", "Groups and their members."),
        [AdminRoles.HelpdeskAdmin] = ("Helpdesk administrator", "Passwords, sign-in methods and sessions of people."),
        [AdminRoles.SecurityAdmin] = ("Security administrator", "Security policies, sign-in methods, sign-in and audit logs."),
        [AdminRoles.SecurityReader] = ("Security reader", "Reads security settings, sign-in and audit logs."),
        [AdminRoles.AppAdmin] = ("Application administrator", "Applications of the organisation, consents and app roles."),
        [AdminRoles.BillingAdmin] = ("Billing administrator", "Reads subscriptions and licences."),
        [AdminRoles.AuditReader] = ("Audit reader", "Reads the audit log."),
        [AdminRoles.GuestInviter] = ("Guest inviter", "Invites guests."),
    };

    private static readonly string[] TenantOnly = ["TENANT"];
    private static readonly string[] TenantOrUnit = ["TENANT", "ORG_UNIT"];

    public async Task<IReadOnlyList<AdminRoleDefinitionDto>> Handle(ListAdminRoleDefinitions r, CancellationToken ct)
    {
        // PLATFORM_ADMIN is not handed out through the API (the writer refuses it): not in the catalogue.
        var result = Texts.Select(t => new AdminRoleDefinitionDto(t.Key, "blueid", t.Value.Name, t.Value.Description, AdminRoles.BuiltIn[t.Key],
            AdminRoles.BuiltIn[t.Key].Any(Permissions.OrgUnitScoped.Contains) ? TenantOrUnit : TenantOnly, ["USER"], null, null, null)).ToList();
        // Contract 1.27: product admin roles, BlueID roles (bid_admin_roles) that open one product's administration; product = its name.
        result.AddRange(AdminRoles.ProductAdmins.Select(p => new AdminRoleDefinitionDto(p.Key, "blueid", p.Value.Name,
            $"Administers {p.Value.Product}; no BlueID permission.", [], TenantOnly, ["USER"], null, null, p.Value.Product)));

        // Blue products' roles for people (first-party resources): not the roles for applications nor the admin center's own.
        var products = await (from res in db.ApiResources.IgnoreQueryFilters().AsNoTracking()
                              where res.DeletedAt == null && db.ClientApplications.IgnoreQueryFilters().Any(a =>
                                  a.ResourceId == res.Id && a.FirstParty && a.DeletedAt == null)
                              orderby res.Name
                              select new { res.Id, res.Identifier, res.Name, res.AppRoles }).ToListAsync(ct);
        foreach (var p in products)
        {
            foreach (var role in JsonSerializer.Deserialize<JsonElement[]>(p.AppRoles) ?? [])
            {
                var value = role.GetProperty("value").GetString()!;
                if (value == AdminCenter.ReadRole || Seeding.OAuthSeeder.ApplicationOnlyRoles.Contains(value))
                {
                    continue;
                }

                var name = role.GetProperty("displayName").GetString()!;
                result.Add(new AdminRoleDefinitionDto(value, "product", name, name, [], TenantOnly, ["USER", "GROUP"], p.Id, p.Identifier, p.Name));
            }
        }

        return result;
    }
}
