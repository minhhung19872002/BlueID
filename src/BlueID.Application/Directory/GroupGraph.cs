using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Nested group membership (PROMPT 6.3) with recursive SQL over live rows of directory.group_members. Nesting is at
/// most <see cref="MaxDepth"/> group-in-group levels and never cyclic (checked under a per-tenant lock by the writer).
/// </summary>
public sealed class GroupGraph(BlueIdDbContext db)
{
    public const int MaxDepth = 5;

    /// <summary>Every group a user belongs to, directly or through nested groups.</summary>
    public async Task<List<Guid>> GroupsOfUserAsync(Guid userId, CancellationToken ct) =>
        await db.Database.SqlQuery<Guid>($"""
            WITH RECURSIVE up(id, depth) AS (
                SELECT group_id, 1 FROM directory.group_members WHERE member_user_id = {userId} AND deleted_at IS NULL
                UNION
                SELECT m.group_id, up.depth + 1 FROM directory.group_members m JOIN up ON m.member_group_id = up.id
                WHERE m.deleted_at IS NULL AND up.depth < {MaxDepth + 1})
            SELECT DISTINCT up.id AS value FROM up JOIN directory.groups g ON g.id = up.id WHERE g.deleted_at IS NULL
            """).ToListAsync(ct);

    /// <summary>
    /// One row of <see cref="GroupsAndRolesOfUserAsync"/>: kind "g" (a group id), "r" (an app role on the resource) or "a" (a tenant-wide
    /// admin role of the person, contract 1.22).
    /// </summary>
    public sealed record GroupOrRole(string Kind, string Value);

    // The admin roles below follow the same rule as AdminRoles.InTokens (BUG-216).
    private static readonly string TenantScope = Infrastructure.Persistence.EnumConversions.ToUpperName(Domain.AdminScope.Tenant);

    /// <summary>
    /// The user's groups (as <see cref="GroupsOfUserAsync"/>) and their app roles on one resource — directly or through any of those
    /// groups — and their tenant-wide admin roles (also those through a group: one row per member, docs/00 D169) in a single round trip (it runs at every token issue, P12-08).
    /// </summary>
    public async Task<(List<Guid> Groups, List<string> Roles, List<string> AdminRoles)> GroupsAndRolesOfUserAsync(Guid userId, Guid tenantId, Guid resourceId, CancellationToken ct)
    {
        var rows = await db.Database.SqlQuery<GroupOrRole>($"""
            WITH RECURSIVE up(id, depth) AS (
                SELECT group_id, 1 FROM directory.group_members WHERE member_user_id = {userId} AND deleted_at IS NULL
                UNION
                SELECT m.group_id, up.depth + 1 FROM directory.group_members m JOIN up ON m.member_group_id = up.id
                WHERE m.deleted_at IS NULL AND up.depth < {MaxDepth + 1}),
            grp AS (SELECT DISTINCT up.id FROM up JOIN directory.groups g ON g.id = up.id WHERE g.deleted_at IS NULL)
            SELECT 'g' AS kind, grp.id::text AS value FROM grp
            UNION ALL
            SELECT DISTINCT 'r' AS kind, a.role AS value FROM apps.app_role_assignments a
            WHERE a.resource_id = {resourceId} AND a.tenant_id = {tenantId} AND a.deleted_at IS NULL
              AND (a.user_id = {userId} OR a.group_id IN (SELECT id FROM grp))
            UNION ALL
            SELECT DISTINCT 'a' AS kind, x.role_code AS value FROM policy.admin_role_assignments x
            WHERE x.user_id = {userId} AND x.tenant_id = {tenantId} AND x.scope = {TenantScope} AND x.deleted_at IS NULL
              AND (x.expires_at IS NULL OR x.expires_at > {DateTimeOffset.UtcNow}) AND NOT starts_with(x.role_code, {Security.AdminRoles.CustomPrefix})
            """).ToListAsync(ct);
        return (rows.Where(r => r.Kind == "g").Select(r => Guid.Parse(r.Value)).ToList(),
                rows.Where(r => r.Kind == "r").Select(r => r.Value).Order(StringComparer.Ordinal).ToList(),
                rows.Where(r => r.Kind == "a").Select(r => r.Value).Order(StringComparer.Ordinal).ToList());
    }

    /// <summary>Groups containing a group (not itself), transitively.</summary>
    public async Task<List<Guid>> AncestorsAsync(Guid groupId, CancellationToken ct) =>
        await db.Database.SqlQuery<Guid>($"""
            WITH RECURSIVE up(id, depth) AS (
                SELECT group_id, 1 FROM directory.group_members WHERE member_group_id = {groupId} AND deleted_at IS NULL
                UNION
                SELECT m.group_id, up.depth + 1 FROM directory.group_members m JOIN up ON m.member_group_id = up.id
                WHERE m.deleted_at IS NULL AND up.depth < {MaxDepth + 1})
            SELECT DISTINCT id AS value FROM up
            """).ToListAsync(ct);

    /// <summary>Groups nested in a group (not itself), transitively.</summary>
    public async Task<List<Guid>> DescendantGroupsAsync(Guid groupId, CancellationToken ct) =>
        await db.Database.SqlQuery<Guid>($"""
            WITH RECURSIVE down(id, depth) AS (
                SELECT member_group_id, 1 FROM directory.group_members WHERE group_id = {groupId} AND member_group_id IS NOT NULL AND deleted_at IS NULL
                UNION
                SELECT m.member_group_id, down.depth + 1 FROM directory.group_members m JOIN down ON m.group_id = down.id
                WHERE m.member_group_id IS NOT NULL AND m.deleted_at IS NULL AND down.depth < {MaxDepth + 1})
            SELECT DISTINCT id AS value FROM down
            """).ToListAsync(ct);

    /// <summary>Users in a group directly or through nested groups.</summary>
    public async Task<List<Guid>> TransitiveUsersAsync(Guid groupId, CancellationToken ct)
    {
        var groups = await DescendantGroupsAsync(groupId, ct);
        groups.Add(groupId);
        return await db.GroupMembers.IgnoreQueryFilters()
            .Where(m => groups.Contains(m.GroupId) && m.MemberUserId != null && m.DeletedAt == null)
            .Select(m => m.MemberUserId!.Value).Distinct().ToListAsync(ct);
    }

    /// <summary>Levels of group nesting below a group (0 = no nested groups).</summary>
    public async Task<int> DepthBelowAsync(Guid groupId, CancellationToken ct) =>
        (await db.Database.SqlQuery<int>($"""
            WITH RECURSIVE down(id, depth) AS (
                SELECT member_group_id, 1 FROM directory.group_members WHERE group_id = {groupId} AND member_group_id IS NOT NULL AND deleted_at IS NULL
                UNION
                SELECT m.member_group_id, down.depth + 1 FROM directory.group_members m JOIN down ON m.group_id = down.id
                WHERE m.member_group_id IS NOT NULL AND m.deleted_at IS NULL AND down.depth < {MaxDepth + 1})
            SELECT COALESCE(MAX(depth), 0) AS value FROM down
            """).ToListAsync(ct))[0];

    /// <summary>Levels of group nesting above a group (0 = no group contains it).</summary>
    public async Task<int> DepthAboveAsync(Guid groupId, CancellationToken ct) =>
        (await db.Database.SqlQuery<int>($"""
            WITH RECURSIVE up(id, depth) AS (
                SELECT group_id, 1 FROM directory.group_members WHERE member_group_id = {groupId} AND deleted_at IS NULL
                UNION
                SELECT m.group_id, up.depth + 1 FROM directory.group_members m JOIN up ON m.member_group_id = up.id
                WHERE m.deleted_at IS NULL AND up.depth < {MaxDepth + 1})
            SELECT COALESCE(MAX(depth), 0) AS value FROM up
            """).ToListAsync(ct))[0];
}
