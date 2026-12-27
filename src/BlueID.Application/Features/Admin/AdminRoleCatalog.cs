using System.Text.Json;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>
/// One role an administrator can hand out (contract 1.23, BlueAdmin B-10). <c>source</c> = <c>blueid</c>: a BlueID admin role, given
/// to people or (contract 1.86) groups made for it, through <c>/admin/v1/admin-role-assignments</c>, tenant-wide or (when <c>scopes</c> has ORG_UNIT) for one
/// organizational unit. <c>source</c> = <c>product</c>: an app role of a Blue product (its <c>roles</c> claim), given to people or groups
/// through <c>/admin/v1/app-role-assignments</c> with <c>resourceId</c>.
/// </summary>
/// <para><c>custom</c> (1.40, docs/00 D100): a role the organisation defined itself (code <c>CUSTOM_…</c>, source <c>blueid</c>). It gives BlueID
/// permissions only and is never in <c>bid_admin_roles</c>.</para>
public sealed record AdminRoleDefinitionDto(string Code, string Source, string DisplayName, string Description, IReadOnlyList<string> Permissions,
    IReadOnlyList<string> Scopes, IReadOnlyList<string> AssignableTo, Guid? ResourceId, string? Resource, string? Product, bool Custom = false);

public sealed record ListAdminRoleDefinitions : IRequest<IReadOnlyList<AdminRoleDefinitionDto>>;

public sealed class AdminRoleCatalogHandler(BlueIdDbContext db, Web.ICurrentUser me) : IRequestHandler<ListAdminRoleDefinitions, IReadOnlyList<AdminRoleDefinitionDto>>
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
        [AdminRoles.LifecycleWorkflowsAdmin] = ("Lifecycle workflows administrator", "Joiner and leaver workflows and their runs."),
    };

    private static readonly string[] TenantOnly = ["TENANT"];
    private static readonly string[] TenantOrUnit = ["TENANT", "ORG_UNIT"];

    public async Task<IReadOnlyList<AdminRoleDefinitionDto>> Handle(ListAdminRoleDefinitions r, CancellationToken ct)
    {
        // PLATFORM_ADMIN is not handed out through the API (the writer refuses it): not in the catalogue.
        var result = Texts.Select(t => new AdminRoleDefinitionDto(t.Key, "blueid", t.Value.Name, t.Value.Description, AdminRoles.BuiltIn[t.Key],
            AdminRoles.BuiltIn[t.Key].Any(Permissions.OrgUnitScoped.Contains) ? TenantOrUnit : TenantOnly, ["USER", "GROUP"], null, null, null)).ToList();
        // Contract 1.27: product admin roles, BlueID roles (bid_admin_roles) that open one product's administration; product = its name.
        result.AddRange(AdminRoles.ProductAdmins.Select(p => new AdminRoleDefinitionDto(p.Key, "blueid", p.Value.Name,
            $"Administers {p.Value.Product}; no BlueID permission.", [], TenantOnly, ["USER", "GROUP"], null, null, p.Value.Product)));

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

        // docs/00 D100: the organisation's own roles.
        var custom = await db.AdminRoles.AsNoTracking().Where(x => x.TenantId == me.TenantId).OrderBy(x => x.Name).ThenBy(x => x.Code).ToListAsync(ct);
        foreach (var c in custom)
        {
            var perms = JsonSerializer.Deserialize<string[]>(c.Permissions) ?? [];
            result.Add(new AdminRoleDefinitionDto(c.Code, "blueid", c.Name ?? c.Code, c.Description ?? "", perms,
                perms.All(Permissions.OrgUnitScoped.Contains) ? TenantOrUnit : TenantOnly, ["USER", "GROUP"], null, null, null, true));
        }

        return result;
    }
}

/// <summary>docs/00 D100 (docs/13 row 18b): an organisation's custom admin roles.</summary>
public sealed record CustomAdminRoleBody(string? Name, string? Description, IReadOnlyList<string>? Permissions);

public sealed record SaveCustomAdminRole(string? Code, CustomAdminRoleBody Body) : IRequest<AdminRoleDefinitionDto>;

public sealed record DeleteCustomAdminRole(string Code) : IRequest<Unit>;

public sealed record ListCustomAdminRolePermissions : IRequest<IReadOnlyList<string>>;

public sealed class CustomAdminRoleHandlers(Application.Directory.IDirectoryWriter writer, Web.ICurrentUser me)
    : IRequestHandler<SaveCustomAdminRole, AdminRoleDefinitionDto>, IRequestHandler<DeleteCustomAdminRole, Unit>,
      IRequestHandler<ListCustomAdminRolePermissions, IReadOnlyList<string>>
{
    public async Task<AdminRoleDefinitionDto> Handle(SaveCustomAdminRole r, CancellationToken ct)
    {
        var row = await writer.SaveCustomAdminRoleAsync(me.TenantId, r.Code, r.Body.Name, r.Body.Description, r.Body.Permissions, me.Actor, ct);
        var perms = JsonSerializer.Deserialize<string[]>(row.Permissions) ?? [];
        return new AdminRoleDefinitionDto(row.Code, "blueid", row.Name!, row.Description ?? "", perms,
            perms.All(Permissions.OrgUnitScoped.Contains) ? ["TENANT", "ORG_UNIT"] : ["TENANT"], ["USER", "GROUP"], null, null, null, true);
    }

    public async Task<Unit> Handle(DeleteCustomAdminRole r, CancellationToken ct)
    {
        await writer.DeleteCustomAdminRoleAsync(me.TenantId, r.Code, me.Actor, ct);
        return Unit.Value;
    }

    public Task<IReadOnlyList<string>> Handle(ListCustomAdminRolePermissions r, CancellationToken ct) => Task.FromResult(Permissions.CustomRoleAssignable);
}
