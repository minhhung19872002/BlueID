using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>Contract 1.86 (BlueAdmin B-57, docs/00 D169): admin roles held by groups made for it.</summary>
public partial interface IDirectoryWriter
{
    /// <summary>Gives an admin role to a group created with <see cref="Group.AssignableToRoles"/>; its members hold it from now on.</summary>
    Task AssignAdminRoleToGroupAsync(Guid tenantId, Guid groupId, string roleCode, AdminScope scope, Guid? orgUnitId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task AssignAdminRoleToGroupAsync(Guid tenantId, Guid groupId, string roleCode, AdminScope scope, Guid? orgUnitId, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (!group.AssignableToRoles)
        {
            throw AppException.Unprocessable("group_not_role_assignable");
        }

        await ValidateRoleAsync(tenantId, roleCode, scope, orgUnitId, ct);
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            db.AdminRoleAssignments.Add(new AdminRoleAssignment
            {
                TenantId = tenantId, GroupId = groupId, RoleCode = roleCode, Scope = scope, ScopeId = scope == AdminScope.OrgUnit ? orgUnitId : null,
            });
            await SaveUniqueAsync(ct, ("ux_admin_role_assignments", "role_already_assigned"));
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.assigned", "group", groupId, null, new { role = roleCode, scope = scope.ToString(), orgUnitId }), ct);
            await SyncGroupRolesAsync(group, actor, ct);
            return true;
        }, ct);
    }

    private static void EnsureRoleAssignable(NewGroup input)
    {
        // Like Entra's isAssignableToRole: people chosen by hand only, never by a rule or another system.
        if (input.AssignableToRoles && (input.Type != GroupType.Security || input.Membership != GroupMembership.Assigned || input.Source != UserSource.Local))
        {
            throw new ValidationFailedException([new FieldError("isAssignableToRole", "group_role_assignable_invalid")]);
        }
    }

    /// <summary>
    /// Makes the members' rows match the group's roles. Everything that changes who is in such a group, which roles it holds, or whether it
    /// exists ends here, under the tenant lock; the last direct administrator is protected elsewhere (rows through a group do not count there).
    /// </summary>
    private async Task SyncGroupRolesAsync(Group group, Actor actor, CancellationToken ct)
    {
        if (!group.AssignableToRoles)
        {
            return;
        }

        var (tenantId, groupId) = (group.TenantId, group.Id);
        var rows = await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.TenantId == tenantId && a.GroupId == groupId && a.DeletedAt == null).ToListAsync(ct);
        var grants = group.DeletedAt is null ? rows.Where(a => a.UserId is null).Select(a => (a.RoleCode, a.Scope, a.ScopeId)).ToList() : [];
        var members = grants.Count == 0
            ? []
            : await (from m in db.GroupMembers.IgnoreQueryFilters()
                     join u in db.Users.IgnoreQueryFilters() on m.MemberUserId equals u.Id
                     where m.GroupId == groupId && m.DeletedAt == null && u.AccountType == AccountType.Member
                     select u.Id).ToListAsync(ct);
        var wanted = members.SelectMany(u => grants.Select(g => (User: u, g.RoleCode, g.Scope, g.ScopeId))).ToHashSet();
        var held = rows.Where(a => a.UserId is not null).ToDictionary(a => (User: a.UserId!.Value, a.RoleCode, a.Scope, a.ScopeId));
        var added = wanted.Where(w => !held.ContainsKey(w)).ToList();
        var removed = held.Where(h => !wanted.Contains(h.Key)).ToList();
        if (added.Count + removed.Count == 0)
        {
            return;
        }

        var now = clock.GetUtcNow();
        foreach (var r in removed)
        {
            r.Value.DeletedAt = now;
        }

        db.AdminRoleAssignments.AddRange(added.Select(w => new AdminRoleAssignment
        {
            TenantId = tenantId, UserId = w.User, GroupId = groupId, RoleCode = w.RoleCode, Scope = w.Scope, ScopeId = w.ScopeId,
        }));
        await db.SaveChangesAsync(ct);
        foreach (var w in added)
        {
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.assigned", "user", w.User, null,
                new { role = w.RoleCode, scope = w.Scope.ToString(), orgUnitId = w.ScopeId, throughGroup = groupId }), ct);
        }

        foreach (var (k, _) in removed)
        {
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.removed", "user", k.User, null,
                new { role = k.RoleCode, scope = k.Scope.ToString(), orgUnitId = k.ScopeId, throughGroup = groupId }), ct);
        }

        foreach (var user in added.Select(w => w.User).Concat(removed.Select(r => r.Key.User)).Distinct().Order())
        {
            await AdminRolesChangedAsync(tenantId, user, ct);
        }
    }
}
