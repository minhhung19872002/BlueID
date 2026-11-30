using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Security;

/// <summary>
/// A group is privileged when it — or a group it belongs to, at any depth — holds a product role, or is named by a conditional
/// access policy (included or excluded). Changing who is in it (members, owners, dynamic rule, deleting it) changes who has those rights
/// or who a policy applies to: only a global administrator may (BUG-095). Admin roles themselves are never held by groups.
/// </summary>
public sealed class PrivilegedGroups(BlueIdDbContext db, GroupGraph graph, PermissionService permissions)
{
    public async Task<bool> IsPrivilegedAsync(Guid tenantId, Guid groupId, CancellationToken ct)
    {
        var ids = (await graph.AncestorsAsync(groupId, ct)).Append(groupId).Distinct().ToList();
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
