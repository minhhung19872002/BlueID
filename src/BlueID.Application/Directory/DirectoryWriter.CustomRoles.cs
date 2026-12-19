using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Security;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>docs/00 D100: creates (code null) or replaces a tenant's custom admin role.</summary>
    Task<AdminRole> SaveCustomAdminRoleAsync(Guid tenantId, string? code, string? name, string? description, IReadOnlyList<string>? permissions, Actor actor,
        CancellationToken ct);

    /// <summary>docs/00 D100: refused while the role is assigned (<c>admin_role_in_use</c>).</summary>
    Task DeleteCustomAdminRoleAsync(Guid tenantId, string code, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<AdminRole> SaveCustomAdminRoleAsync(Guid tenantId, string? code, string? name, string? description, IReadOnlyList<string>? permissions,
        Actor actor, CancellationToken ct)
    {
        var cleanName = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        var cleanDescription = Infrastructure.Text.Identifiers.CleanText(description ?? "");
        var perms = (permissions ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var errors = new List<FieldError>();
        if (cleanName.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "admin_role_name_invalid"));
        }

        if (cleanDescription.Length > 1000)
        {
            errors.Add(new FieldError("description", "admin_role_description_invalid"));
        }

        if (perms.Count == 0 || perms.Any(p => !Permissions.CustomRoleAssignable.Contains(p)))
        {
            errors.Add(new FieldError("permissions", "admin_role_permissions_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            AdminRole? row = null;
            if (code is not null)
            {
                row = await db.AdminRoles.FirstOrDefaultAsync(r => r.Code == code && r.TenantId == tenantId, ct) ?? throw AppException.NotFound("admin_role_not_found");
                if (row.Permissions != JsonSerializer.Serialize(perms) && perms.Any(p => !Permissions.OrgUnitScoped.Contains(p)) &&
                    await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.RoleCode == code && a.DeletedAt == null && a.Scope == AdminScope.OrgUnit, ct))
                {
                    // A unit-scoped assignment only makes sense for user administration (PROMPT 6.5).
                    throw new ValidationFailedException([new FieldError("permissions", "admin_role_tenant_only")]);
                }
            }

            var before = row is null ? null : new { row.Name, row.Description, row.Permissions };
            if (row is null)
            {
                row = new AdminRole { Code = AdminRoles.CustomPrefix + Guid.NewGuid().ToString("N").ToUpperInvariant(), TenantId = tenantId, BuiltIn = false };
                db.AdminRoles.Add(row);
            }

            row.Name = cleanName;
            row.Description = cleanDescription.Length == 0 ? null : cleanDescription;
            row.Permissions = JsonSerializer.Serialize(perms);
            await SaveUniqueAsync(ct, ("ux_admin_roles_custom_name", "admin_role_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "admin_role.created" : "admin_role.changed", "admin_role", Guid.Empty, before,
                new { row.Code, row.Name, row.Description, permissions = perms }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteCustomAdminRoleAsync(Guid tenantId, string code, Actor actor, CancellationToken ct)
    {
        var row = await db.AdminRoles.FirstOrDefaultAsync(r => r.Code == code && r.TenantId == tenantId, ct) ?? throw AppException.NotFound("admin_role_not_found");
        if (await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.RoleCode == code && a.DeletedAt == null, ct) ||
            await db.AdminRoleEligibilities.IgnoreQueryFilters().AnyAsync(e => e.RoleCode == code && e.DeletedAt == null, ct))
        {
            throw AppException.Conflict("admin_role_in_use");
        }

        await InTransactionAsync(async () =>
        {
            // Removed assignments (soft-deleted rows) still point at the code: they go with it.
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.RoleCode == code).ExecuteDeleteAsync(ct);
            await db.AdminRoleEligibilities.IgnoreQueryFilters().Where(e => e.RoleCode == code).ExecuteDeleteAsync(ct);
            db.AdminRoles.Remove(row);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.deleted", "admin_role", Guid.Empty, new { row.Code, row.Name }, null), ct);
            return true;
        }, ct);
    }
}
