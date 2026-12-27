using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Security;

/// <summary>
/// A group is privileged when it — or a group it belongs to, at any depth — holds a product role, or is named by a conditional
/// access policy (included or excluded). Changing who is in it (members, owners, dynamic rule, deleting it) changes who has those rights
/// or who a policy applies to: only a global administrator may (BUG-095). A group made to hold admin roles is privileged from its creation (contract 1.86).
/// </summary>
public sealed class PrivilegedGroups(BlueIdDbContext db, GroupGraph graph, PermissionService permissions)
{
    public async Task<bool> IsPrivilegedAsync(Guid tenantId, Guid groupId, CancellationToken ct)
    {
        var ids = (await graph.AncestorsAsync(groupId, ct)).Append(groupId).Distinct().ToList();
        if (await db.Groups.IgnoreQueryFilters().AnyAsync(g => g.TenantId == tenantId && g.AssignableToRoles && ids.Contains(g.Id), ct))
        {
            return true;
        }

        if (await db.AppRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.TenantId == tenantId && a.GroupId != null && ids.Contains(a.GroupId.Value) &&
                                                                          a.DeletedAt == null, ct))
        {
            return true;
        }

        var patterns = ids.Select(i => "%" + i.ToString("D") + "%").ToArray();
        return (await db.Database.SqlQuery<bool>($"""
            SELECT EXISTS (SELECT 1 FROM policy.access_policies
                           WHERE tenant_id = {tenantId} AND deleted_at IS NULL AND conditions::text LIKE ANY ({patterns})) AS value
            """).ToListAsync(ct))[0];
    }

    /// <summary>
    /// Contract 1.25: restoring a deleted group gives back what it had at deletion — its product roles, its place in other groups, its mention
    /// in policies. Privileged if any of that is privileged (the group's own state is read as it was, the parents as they are now).
    /// </summary>
    public async Task EnsureMayRestoreAsync(Guid tenantId, Guid groupId, Guid? actingUserId, CancellationToken ct)
    {
        if (actingUserId is { } uid && (await permissions.TenantWideAsync(uid, ct)).Contains(Permissions.RolesWrite))
        {
            return;
        }

        var deletedAt = await db.Groups.IgnoreQueryFilters().Where(g => g.Id == groupId && g.TenantId == tenantId && g.DeletedAt != null)
            .Select(g => g.DeletedAt).FirstOrDefaultAsync(ct);
        if (deletedAt is null)
        {
            return; // the writer answers group_not_found
        }

        var parents = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberGroupId == groupId && m.DeletedAt == deletedAt).Select(m => m.GroupId).ToListAsync(ct);
        if (await db.AppRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.GroupId == groupId && a.DeletedAt == deletedAt, ct) ||
            await IsPrivilegedAsync(tenantId, groupId, ct))
        {
            throw AppException.Forbidden("group_is_privileged");
        }

        foreach (var parent in parents)
        {
            if (await IsPrivilegedAsync(tenantId, parent, ct))
            {
                throw AppException.Forbidden("group_is_privileged");
            }
        }
    }

    /// <summary>Contract 1.86: only who may give admin roles creates a group that can hold them.</summary>
    public async Task EnsureMayCreateAssignableAsync(Guid actingUserId, CancellationToken ct)
    {
        if (!(await permissions.TenantWideAsync(actingUserId, ct)).Contains(Permissions.RolesWrite))
        {
            throw AppException.Forbidden("group_is_privileged");
        }
    }

    /// <summary>Refuses a change of a privileged group by someone who is not a global administrator.</summary>
    public async Task EnsureMayChangeAsync(Guid tenantId, Guid groupId, Guid? actingUserId, CancellationToken ct)
    {
        if (actingUserId is { } uid && (await permissions.TenantWideAsync(uid, ct)).Contains(Permissions.RolesWrite))
        {
            return;
        }

        if (await IsPrivilegedAsync(tenantId, groupId, ct))
        {
            throw AppException.Forbidden("group_is_privileged");
        }
    }
}
