using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>
/// Contract 1.42 (BlueAdmin B-32, docs/00 D114): one live admin role of the caller. <paramref name="Scope"/> TENANT or ORG_UNIT; for ORG_UNIT,
/// <paramref name="OrgUnitIds"/> is the unit and every unit below it (what the role reaches) and <paramref name="Permissions"/> only what a
/// unit role may use. Product admin roles open nothing in /admin/v1 (empty permissions).
/// </summary>
public sealed record MyAdminRoleDto(string Role, string Scope, Guid? OrgUnitId, string? OrgUnitName, IReadOnlyList<Guid> OrgUnitIds,
    IReadOnlyList<string> Permissions, DateTimeOffset? ExpiresAt);

/// <summary><paramref name="TenantPermissions"/>: what the caller may do everywhere in the tenant; <paramref name="OrgUnitPermissions"/>: what
/// they may do only for people of some units (see each role).</summary>
public sealed record MyAdminAccessDto(IReadOnlyList<string> TenantPermissions, IReadOnlyList<string> OrgUnitPermissions, IReadOnlyList<MyAdminRoleDto> Roles);

public sealed record GetMyAdminAccess : IRequest<MyAdminAccessDto>;

public sealed class MyAdminAccessHandler(PermissionService permissions, DirectoryQueries queries, BlueIdDbContext db, ICurrentUser me)
    : IRequestHandler<GetMyAdminAccess, MyAdminAccessDto>
{
    public async Task<MyAdminAccessDto> Handle(GetMyAdminAccess r, CancellationToken ct)
    {
        var rows = await permissions.AssignmentsAsync(me.UserId, ct);
        var unitIds = rows.Where(x => x.ScopeId is not null).Select(x => x.ScopeId!.Value).Distinct().ToList();
        var names = await db.OrgUnits.IgnoreQueryFilters().AsNoTracking()
            .Where(o => o.TenantId == me.TenantId && unitIds.Contains(o.Id) && o.DeletedAt == null).ToDictionaryAsync(o => o.Id, o => o.Name, ct);
        var roles = new List<MyAdminRoleDto>();
        foreach (var (role, scope, scopeId, expiresAt, perms) in rows)
        {
            if (scope == AdminScope.Tenant)
            {
                roles.Add(new MyAdminRoleDto(role, "TENANT", null, null, [], perms, expiresAt));
            }
            else if (scopeId is { } unit && names.TryGetValue(unit, out var name))
            {
                // A role on a deleted unit reaches nobody: left out, as AdminReach finds no one there.
                var subtree = await queries.OrgUnitSubtreeAsync(me.TenantId, [unit], ct);
                roles.Add(new MyAdminRoleDto(role, "ORG_UNIT", unit, name, [.. subtree.Order()], perms, expiresAt));
            }
        }

        var tenant = roles.Where(x => x.Scope == "TENANT").SelectMany(x => x.Permissions).ToHashSet(StringComparer.Ordinal);
        var units = roles.Where(x => x.Scope == "ORG_UNIT").SelectMany(x => x.Permissions).Where(p => !tenant.Contains(p)).ToHashSet(StringComparer.Ordinal);
        return new MyAdminAccessDto([.. tenant.Order(StringComparer.Ordinal)], [.. units.Order(StringComparer.Ordinal)], roles);
    }
}
