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
    /// <summary>Contract 1.41 (docs/00 D110): custom security attributes — only the attribute roles, not even the global administrator.</summary>
    public const string SecurityAttributesRead = "directory.security_attributes.read";
    public const string SecurityAttributesWrite = "directory.security_attributes.write";
    /// <summary>Contract 1.42 (docs/00 D115): lifecycle workflows (joiner/leaver tasks run on people's dates).</summary>
    public const string LifecycleRead = "lifecycle.read";
    public const string LifecycleWrite = "lifecycle.write";

    /// <summary>
    /// Permissions an org-unit-scoped role can use: the unit's people, and since contract 1.48 (docs/00 D126) its groups. The group ones open only
    /// endpoints marked <c>[RequirePermission(…, Units = true)]</c>, whose handlers check the group (<see cref="AdminReach.GroupAsync"/>).
    /// </summary>
    public static readonly IReadOnlySet<string> OrgUnitScoped =
        new HashSet<string>(StringComparer.Ordinal) { UsersRead, UsersWrite, UsersSecurity, GroupsRead, GroupsWrite };

    /// <summary>
    /// docs/00 D100: what a tenant's custom role may grant — the tenant permissions of the global administrator except roles.write (a custom
    /// role never hands out roles, so it cannot raise anyone, itself included). Platform permissions never.
    /// </summary>
    public static readonly IReadOnlyList<string> CustomRoleAssignable =
        [UsersRead, UsersWrite, UsersSecurity, AuditRead, SignInLogsRead, RolesRead, PoliciesRead, PoliciesWrite, GroupsRead, GroupsWrite, DomainsWrite,
         LicensesRead, LicensesWrite, AppRolesWrite, OrgUnitsWrite, GuestsInvite, AppsRead, AppsWrite, TenantSettingsWrite, LifecycleRead, LifecycleWrite];

    public static readonly IReadOnlyList<string> All =
        [UsersRead, UsersWrite, UsersSecurity, AuditRead, SignInLogsRead, RolesRead, PlatformTenantsRead, PlatformTenantsWrite, PoliciesRead, PoliciesWrite,
         GroupsRead, GroupsWrite, DomainsWrite, LicensesRead, LicensesWrite, RolesWrite, AppRolesWrite, OrgUnitsWrite, PlatformSubscriptionsWrite,
         PlatformAppsWrite, GuestsInvite, AppsRead, AppsWrite, TenantSettingsWrite, PlatformKeysWrite, SecurityAttributesRead, SecurityAttributesWrite,
         LifecycleRead, LifecycleWrite];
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
    /// <summary>Contract 1.41 (docs/00 D110): define custom security attributes and give them to people / only read them. Tenant-wide.</summary>
    public const string AttributeAssignmentAdmin = "ATTRIBUTE_ASSIGNMENT_ADMIN";
    public const string AttributeAssignmentReader = "ATTRIBUTE_ASSIGNMENT_READER";
    /// <summary>Contract 1.42 (docs/00 D115): lifecycle workflows. Tenant-wide.</summary>
    public const string LifecycleWorkflowsAdmin = "LIFECYCLE_WORKFLOWS_ADMIN";
    /// <summary>Platform tenant only: operators of the service.</summary>
    public const string PlatformAdmin = "PLATFORM_ADMIN";

    // Contract 1.27 (docs/05 3.1 adminRoles, BlueOffice R-OFFICE-03, docs/00 D66): administrator of one Blue product. No BlueID permission:
    // the code travels in bid_admin_roles and the product (and the admin center) decide what it opens. Tenant-wide only.
    public const string MailAdmin = "MAIL_ADMIN";
    public const string ChatAdmin = "CHAT_ADMIN";
    public const string DriveAdmin = "DRIVE_ADMIN";
    public const string OfficeAdmin = "OFFICE_ADMIN";

    /// <summary>docs/00 D100: code prefix of a tenant's custom roles.</summary>
    public const string CustomPrefix = "CUSTOM_";

    public static bool IsCustom(string code) => code.StartsWith(CustomPrefix, StringComparison.Ordinal);

    /// <summary>What <c>bid_admin_roles</c> and <c>user.admin_roles_changed</c> say (docs/05 5.3, 7.2): built-in roles for the whole tenant that work now.</summary>
    public static IQueryable<string> InTokens(IQueryable<AdminRoleAssignment> rows, Guid tenantId, Guid userId, DateTimeOffset now) =>
        rows.Where(a => a.TenantId == tenantId && a.UserId == userId && a.DeletedAt == null && a.Scope == AdminScope.Tenant && !a.RoleCode.StartsWith(CustomPrefix) &&
                        (a.ExpiresAt == null || a.ExpiresAt > now))
            .Select(a => a.RoleCode).Distinct().OrderBy(r => r);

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
            Permissions.AppsWrite, Permissions.TenantSettingsWrite, Permissions.LifecycleRead, Permissions.LifecycleWrite],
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
        [AttributeAssignmentAdmin] = [Permissions.UsersRead, Permissions.SecurityAttributesRead, Permissions.SecurityAttributesWrite],
        [AttributeAssignmentReader] = [Permissions.UsersRead, Permissions.SecurityAttributesRead],
        [LifecycleWorkflowsAdmin] = [Permissions.UsersRead, Permissions.GroupsRead, Permissions.LicensesRead, Permissions.LifecycleRead, Permissions.LifecycleWrite],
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
public sealed class PermissionService(BlueIdDbContext db, TimeProvider clock)
{
    /// <summary>Every permission the user holds at any scope (what the portal may show).</summary>
    public async Task<IReadOnlySet<string>> GetAsync(Guid userId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var codes = await db.AdminRoleAssignments.Where(a => a.UserId == userId && (a.ExpiresAt == null || a.ExpiresAt > now)).Select(a => a.RoleCode).Distinct().ToListAsync(ct);
        return await ExpandAsync(codes, ct);
    }

    /// <summary>Permissions held tenant-wide.</summary>
    public async Task<IReadOnlySet<string>> TenantWideAsync(Guid userId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var codes = await db.AdminRoleAssignments.Where(a => a.UserId == userId && a.Scope == AdminScope.Tenant && (a.ExpiresAt == null || a.ExpiresAt > now))
            .Select(a => a.RoleCode).Distinct().ToListAsync(ct);
        return await ExpandAsync(codes, ct);
    }

    /// <summary>Org units (roots of subtrees) where the user holds the permission through an org-unit-scoped role.</summary>
    public async Task<IReadOnlyList<Guid>> OrgUnitRootsAsync(Guid userId, string permission, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await db.AdminRoleAssignments.Where(a => a.UserId == userId && a.Scope == AdminScope.OrgUnit && a.ScopeId != null && (a.ExpiresAt == null || a.ExpiresAt > now))
            .Select(a => new { a.RoleCode, a.ScopeId }).ToListAsync(ct);
        var custom = await CustomAsync(rows.Select(r => r.RoleCode), ct);
        return rows.Where(r => (AdminRoles.BuiltIn.TryGetValue(r.RoleCode, out var p) || custom.TryGetValue(r.RoleCode, out p)) && p.Contains(permission))
            .Select(r => r.ScopeId!.Value).Distinct().ToList();
    }

    /// <summary>
    /// Contract 1.42 (BlueAdmin B-32, docs/00 D114): the user's live role assignments with what each one opens at its scope — an org-unit-scoped
    /// role opens only the permissions <see cref="Permissions.OrgUnitScoped"/> lets a unit role use (the same rule as RequirePermission).
    /// </summary>
    public async Task<IReadOnlyList<(string Role, AdminScope Scope, Guid? ScopeId, DateTimeOffset? ExpiresAt, Guid? GroupId, IReadOnlyList<string> Permissions)>> AssignmentsAsync(
        Guid userId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await db.AdminRoleAssignments.Where(a => a.UserId == userId && (a.ExpiresAt == null || a.ExpiresAt > now))
            .Select(a => new { a.RoleCode, a.Scope, a.ScopeId, a.ExpiresAt, a.GroupId }).ToListAsync(ct);
        var custom = await CustomAsync(rows.Select(r => r.RoleCode), ct);
        return [.. rows.Select(r =>
        {
            var perms = AdminRoles.BuiltIn.TryGetValue(r.RoleCode, out var p) || custom.TryGetValue(r.RoleCode, out p) ? p : [];
            IReadOnlyList<string> open = [.. perms.Where(x => r.Scope == AdminScope.Tenant || Permissions.OrgUnitScoped.Contains(x)).Order(StringComparer.Ordinal)];
            return (r.RoleCode, r.Scope, r.ScopeId, r.ExpiresAt, r.GroupId, open);
        }).OrderBy(r => r.RoleCode, StringComparer.Ordinal).ThenBy(r => r.ScopeId)];
    }

    private async Task<HashSet<string>> ExpandAsync(IReadOnlyCollection<string> codes, CancellationToken ct)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        var custom = await CustomAsync(codes, ct);
        foreach (var c in codes)
        {
            if (AdminRoles.BuiltIn.TryGetValue(c, out var perms) || custom.TryGetValue(c, out perms))
            {
                set.UnionWith(perms);
            }
        }

        return set;
    }

    /// <summary>docs/00 D100: permissions of the custom roles among the codes, re-filtered to what a custom role may grant.</summary>
    private async Task<Dictionary<string, string[]>> CustomAsync(IEnumerable<string> codes, CancellationToken ct)
    {
        var wanted = codes.Where(AdminRoles.IsCustom).Distinct().ToList();
        if (wanted.Count == 0)
        {
            return [];
        }

        var rows = await db.AdminRoles.AsNoTracking().Where(r => wanted.Contains(r.Code) && r.TenantId != null).Select(r => new { r.Code, r.Permissions }).ToListAsync(ct);
        return rows.ToDictionary(r => r.Code, r => (JsonSerializer.Deserialize<string[]>(r.Permissions) ?? [])
            .Where(Permissions.CustomRoleAssignable.Contains).ToArray(), StringComparer.Ordinal);
    }
}
