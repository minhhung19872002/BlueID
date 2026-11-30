using System.Linq.Expressions;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Security;

/// <summary>
/// Which people the signed-in administrator may act on for a permission: everyone (tenant-wide role) or the people of
/// their org units and the units below (org-unit-scoped role). Outside the reach a person answers 404, as if absent.
/// </summary>
public sealed class AdminReach(ICurrentUser me, PermissionService permissions, DirectoryQueries queries, BlueIdDbContext db)
{
    /// <summary>Null = tenant-wide; otherwise the filter of the reachable people.</summary>
    public async Task<Expression<Func<User, bool>>?> UsersAsync(string permission, CancellationToken ct)
    {
        if ((await permissions.TenantWideAsync(me.UserId, ct)).Contains(permission))
        {
            return null;
        }

        var units = await UnitsAsync(permission, ct);
        return u => u.OrgUnitId != null && units.Contains(u.OrgUnitId.Value);
    }

    public async Task<HashSet<Guid>> UnitsAsync(string permission, CancellationToken ct) =>
        await queries.OrgUnitSubtreeAsync(me.TenantId, await permissions.OrgUnitRootsAsync(me.UserId, permission, ct), ct);

    public async Task<bool> TenantWideAsync(string permission, CancellationToken ct) => (await permissions.TenantWideAsync(me.UserId, ct)).Contains(permission);

    /// <summary>The user, if in the tenant and within reach; else 404.</summary>
    public async Task<User> UserAsync(string permission, Guid userId, CancellationToken ct)
    {
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == me.TenantId && u.DeletedAt == null, ct)
                   ?? throw AppException.NotFound("user_not_found");
        if (await UsersAsync(permission, ct) is { } filter && !filter.Compile()(user))
        {
            throw AppException.NotFound("user_not_found");
        }

        if (permission is Permissions.UsersWrite or Permissions.UsersSecurity)
        {
            await EnsureMayManageAsync(user.Id, ct);
        }

        return user;
    }

    /// <summary>
    /// BUG-094: an administrator is managed (password, MFA, sign-in name, profile, disable, delete, purge) only by a global
    /// administrator — a helpdesk, security or user administrator, tenant-wide or for a unit, cannot take over a stronger account.
    /// </summary>
    public async Task EnsureMayManageAsync(Guid targetId, CancellationToken ct)
    {
        var targetIsAdmin = await db.AdminRoleAssignments.IgnoreQueryFilters()
            .AnyAsync(a => a.TenantId == me.TenantId && a.UserId == targetId && a.DeletedAt == null, ct);
        if (targetIsAdmin && !(await permissions.TenantWideAsync(me.UserId, ct)).Contains(Permissions.RolesWrite))
        {
            throw AppException.Forbidden("target_is_administrator");
        }
    }
}
