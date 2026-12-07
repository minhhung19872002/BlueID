using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Security;

/// <summary>Permission codes checked by endpoints. Built-in admin roles (PROMPT 4 policy.admin_roles) grant sets of them.</summary>
public static class Permissions
{
    public const string UsersRead = "directory.users.read";
    public const string UsersWrite = "directory.users.write";
    public const string UsersSecurity = "directory.users.security";
    public const string AuditRead = "audit.read";
    public const string SignInLogsRead = "signins.read";
    public const string RolesRead = "roles.read";
    public const string PlatformTenantsRead = "platform.tenants.read";
    public const string PlatformTenantsWrite = "platform.tenants.write";
    public const string PoliciesRead = "policies.read";
    public const string PoliciesWrite = "policies.write";
    public const string GroupsRead = "directory.groups.read";
    public const string GroupsWrite = "directory.groups.write";
    public const string DomainsWrite = "tenant.domains.write";
    public const string LicensesRead = "licenses.read";
    public const string LicensesWrite = "licenses.write";
    public const string RolesWrite = "roles.write";
    public const string AppRolesWrite = "apps.roles.write";
    public const string OrgUnitsWrite = "directory.org_units.write";
    public const string PlatformSubscriptionsWrite = "platform.subscriptions.write";
    public const string PlatformAppsWrite = "platform.apps.write";
    public const string GuestsInvite = "directory.guests.invite";
    public const string AppsRead = "apps.read";
    public const string AppsWrite = "apps.write";
    public const string TenantSettingsWrite = "tenant.settings.write";
    public const string PlatformKeysWrite = "platform.keys.write";

    /// <summary>Permissions an org-unit-scoped role can use (user administration of the unit's people).</summary>
    public static readonly IReadOnlySet<string> OrgUnitScoped = new HashSet<string>(StringComparer.Ordinal) { UsersRead, UsersWrite, UsersSecurity };

    public static readonly IReadOnlyList<string> All =
        [UsersRead, UsersWrite, UsersSecurity, AuditRead, SignInLogsRead, RolesRead, PlatformTenantsRead, PlatformTenantsWrite, PoliciesRead, PoliciesWrite,
         GroupsRead, GroupsWrite, DomainsWrite, LicensesRead, LicensesWrite, RolesWrite, AppRolesWrite, OrgUnitsWrite, PlatformSubscriptionsWrite,
         PlatformAppsWrite, GuestsInvite, AppsRead, AppsWrite, TenantSettingsWrite, PlatformKeysWrite];
}

public static class AdminRoles
{
    public const string GlobalAdmin = "GLOBAL_ADMIN";
    public const string UserAdmin = "USER_ADMIN";
    public const string GroupsAdmin = "GROUPS_ADMIN";
    public const string HelpdeskAdmin = "HELPDESK_ADMIN";
    public const string SecurityAdmin = "SECURITY_ADMIN";
    public const string SecurityReader = "SECURITY_READER";
    public const string AppAdmin = "APP_ADMIN";
    public const string BillingAdmin = "BILLING_ADMIN";
    public const string AuditReader = "AUDIT_READER";
    public const string GuestInviter = "GUEST_INVITER";
    /// <summary>Platform tenant only: operators of the service.</summary>
    public const string PlatformAdmin = "PLATFORM_ADMIN";

    // Contract 1.27 (docs/05 3.1 adminRoles, BlueOffice R-OFFICE-03, docs/00 D66): administrator of one Blue product. No BlueID permission:
    // the code travels in bid_admin_roles and the product (and the admin center) decide what it opens. Tenant-wide, people only.
    public const string MailAdmin = "MAIL_ADMIN";
    public const string ChatAdmin = "CHAT_ADMIN";
    public const string DriveAdmin = "DRIVE_ADMIN";
    public const string OfficeAdmin = "OFFICE_ADMIN";

    /// <summary>Product admin role → (product name, English display name).</summary>
    public static readonly IReadOnlyDictionary<string, (string Product, string Name)> ProductAdmins = new Dictionary<string, (string, string)>(StringComparer.Ordinal)
    {
        [MailAdmin] = ("BlueMail", "BlueMail administrator"),
        [ChatAdmin] = ("BlueChat", "BlueChat administrator"),
        [DriveAdmin] = ("BlueDrive", "BlueDrive administrator"),
        [OfficeAdmin] = ("BlueOffice", "BlueOffice administrator"),
    };

    /// <summary>Built-in role → permissions (product admin roles: none).</summary>
    public static readonly IReadOnlyDictionary<string, string[]> BuiltIn = new Dictionary<string, string[]>
    {
        [MailAdmin] = [],
        [ChatAdmin] = [],
        [DriveAdmin] = [],
        [OfficeAdmin] = [],
        [GlobalAdmin] = [Permissions.UsersRead, Permissions.UsersWrite, Permissions.UsersSecurity, Permissions.AuditRead, Permissions.SignInLogsRead, Permissions.RolesRead,
            Permissions.PoliciesRead, Permissions.PoliciesWrite, Permissions.GroupsRead, Permissions.GroupsWrite, Permissions.DomainsWrite, Permissions.LicensesRead,
            Permissions.LicensesWrite, Permissions.RolesWrite, Permissions.AppRolesWrite, Permissions.OrgUnitsWrite, Permissions.GuestsInvite, Permissions.AppsRead,
            Permissions.AppsWrite, Permissions.TenantSettingsWrite],
        [UserAdmin] = [Permissions.UsersRead, Permissions.UsersWrite, Permissions.GroupsRead, Permissions.GroupsWrite, Permissions.LicensesRead, Permissions.LicensesWrite,
            Permissions.GuestsInvite],
        [GroupsAdmin] = [Permissions.UsersRead, Permissions.GroupsRead, Permissions.GroupsWrite],
        [HelpdeskAdmin] = [Permissions.UsersRead, Permissions.UsersSecurity],
        [SecurityAdmin] = [Permissions.UsersRead, Permissions.UsersSecurity, Permissions.SignInLogsRead, Permissions.AuditRead, Permissions.RolesRead,
            Permissions.PoliciesRead, Permissions.PoliciesWrite, Permissions.GroupsRead, Permissions.AppsRead],
        [SecurityReader] = [Permissions.UsersRead, Permissions.SignInLogsRead, Permissions.AuditRead, Permissions.RolesRead, Permissions.PoliciesRead, Permissions.GroupsRead,
            Permissions.AppsRead],
        [AppAdmin] = [Permissions.UsersRead, Permissions.GroupsRead, Permissions.AppRolesWrite, Permissions.AppsRead, Permissions.AppsWrite],
        [BillingAdmin] = [Permissions.UsersRead, Permissions.LicensesRead],
        [AuditReader] = [Permissions.AuditRead],
        [GuestInviter] = [Permissions.UsersRead, Permissions.GuestsInvite],
        [PlatformAdmin] = [Permissions.PlatformTenantsRead, Permissions.PlatformTenantsWrite, Permissions.PlatformSubscriptionsWrite, Permissions.UsersRead,
            Permissions.UsersWrite, Permissions.UsersSecurity, Permissions.AuditRead, Permissions.SignInLogsRead, Permissions.RolesRead, Permissions.PoliciesRead,
            Permissions.PoliciesWrite, Permissions.GroupsRead, Permissions.GroupsWrite, Permissions.DomainsWrite, Permissions.LicensesRead, Permissions.LicensesWrite,
            Permissions.RolesWrite, Permissions.AppRolesWrite, Permissions.OrgUnitsWrite, Permissions.PlatformAppsWrite, Permissions.GuestsInvite, Permissions.AppsRead,
            Permissions.AppsWrite, Permissions.TenantSettingsWrite, Permissions.PlatformKeysWrite],
    };

    /// <summary>Makes policy.admin_roles match the built-in table (idempotent, run at start).</summary>
    public static async Task EnsureAsync(BlueIdDbContext db, CancellationToken ct)
    {
        var existing = await db.AdminRoles.ToDictionaryAsync(r => r.Code, ct);
        foreach (var (code, perms) in BuiltIn)
        {
            var json = JsonSerializer.Serialize(perms);
            if (existing.TryGetValue(code, out var row))
            {
                row.Permissions = json;
                row.BuiltIn = true;
            }
            else
            {
                db.AdminRoles.Add(new AdminRole { Code = code, Permissions = json, BuiltIn = true });
            }
        }

        await db.SaveChangesAsync(ct);
    }
}

/// <summary>
/// Permissions of a user in their tenant. A role assigned at tenant scope reaches everyone; at org-unit scope only the
/// people of that unit and the units below it (PROMPT 6.5), and only for user administration.
/// </summary>
public sealed class PermissionService(BlueIdDbContext db)
{
    /// <summary>Every permission the user holds at any scope (what the portal may show).</summary>
    public async Task<IReadOnlySet<string>> GetAsync(Guid userId, CancellationToken ct)
    {
        var codes = await db.AdminRoleAssignments.Where(a => a.UserId == userId).Select(a => a.RoleCode).Distinct().ToListAsync(ct);
        return Expand(codes);
    }

    /// <summary>Permissions held tenant-wide.</summary>
    public async Task<IReadOnlySet<string>> TenantWideAsync(Guid userId, CancellationToken ct)
    {
        var codes = await db.AdminRoleAssignments.Where(a => a.UserId == userId && a.Scope == AdminScope.Tenant).Select(a => a.RoleCode).Distinct().ToListAsync(ct);
        return Expand(codes);
    }

    /// <summary>Org units (roots of subtrees) where the user holds the permission through an org-unit-scoped role.</summary>
    public async Task<IReadOnlyList<Guid>> OrgUnitRootsAsync(Guid userId, string permission, CancellationToken ct)
    {
        var rows = await db.AdminRoleAssignments.Where(a => a.UserId == userId && a.Scope == AdminScope.OrgUnit && a.ScopeId != null)
            .Select(a => new { a.RoleCode, a.ScopeId }).ToListAsync(ct);
        return rows.Where(r => AdminRoles.BuiltIn.TryGetValue(r.RoleCode, out var p) && p.Contains(permission)).Select(r => r.ScopeId!.Value).Distinct().ToList();
    }

    private static HashSet<string> Expand(IEnumerable<string> codes)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in codes)
        {
            if (AdminRoles.BuiltIn.TryGetValue(c, out var perms))
            {
                set.UnionWith(perms);
            }
        }

        return set;
    }
}
