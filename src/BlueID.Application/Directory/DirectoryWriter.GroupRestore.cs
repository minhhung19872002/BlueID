using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.25 (B-19, docs/00 D59): a deleted group comes back within its restore window with what it lost at deletion — addresses,
    /// members, owners, nesting, licences, product roles. Returns the nestings left out because they would now close a cycle or go too deep.
    /// </summary>
    Task<(Group Group, IReadOnlyList<Guid> SkippedNestings)> RestoreGroupAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct);

    /// <summary>Contract 1.25: a deleted group is deleted for good (no longer restorable); products hear group.deleted with permanent = true.</summary>
    Task PurgeGroupAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<(Group Group, IReadOnlyList<Guid> SkippedNestings)> RestoreGroupAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct)
    {
        var group = await db.Groups.IgnoreQueryFilters().FirstOrDefaultAsync(g => g.Id == groupId && g.TenantId == tenantId && g.DeletedAt != null, ct)
                    ?? throw AppException.NotFound("group_not_found");
        if (group.RestoreUntil is not { } until || until <= clock.GetUtcNow())
        {
            throw AppException.Conflict("group_restore_window_passed");
        }

        if (group.Source is UserSource.Scim or UserSource.LdapSync)
        {
            // The source system deleted it; it would delete it again (or keep a second copy).
            throw AppException.Unprocessable("group_source_managed");
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            // What went with the group carries its deletion time to the tick; links removed earlier stay removed.
            var deletedAt = group.DeletedAt!.Value;
            var rows = await db.GroupMembers.IgnoreQueryFilters()
                .Where(m => (m.GroupId == groupId || m.MemberGroupId == groupId) && m.DeletedAt == deletedAt).ToListAsync(ct);
            var others = rows.Where(r => r.MemberGroupId != null).Select(r => r.GroupId == groupId ? r.MemberGroupId!.Value : r.GroupId).Distinct().ToList();
            var liveGroups = (await db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null && others.Contains(g.Id))
                .Select(g => g.Id).ToListAsync(ct)).ToHashSet();
            var userRows = rows.Where(r => r.GroupId == groupId && r.MemberUserId != null).ToList();
            var nestRows = rows.Where(r => r.MemberGroupId != null && liveGroups.Contains(r.GroupId == groupId ? r.MemberGroupId!.Value : r.GroupId)).ToList();

            // Licence holders before: direct people and everyone under the child groups that come back.
            var affected = userRows.Select(r => r.MemberUserId!.Value).ToHashSet();
            foreach (var child in nestRows.Where(r => r.GroupId == groupId))
            {
                affected.UnionWith(await graph.TransitiveUsersAsync(child.MemberGroupId!.Value, ct));
            }

            var before = await licensing.EffectiveAsync(affected, ct);
            group.DeletedAt = null;
            // Contract 1.48: its unit went away meanwhile: the group comes back without one, as people do (BUG-153).
            if (group.OrgUnitId is { } unit && !await db.OrgUnits.IgnoreQueryFilters().AnyAsync(o => o.Id == unit && o.DeletedAt == null, ct))
            {
                group.OrgUnitId = null;
            }

            group.RestoreUntil = null;
            // Contract 1.28: restoring is renewing (an expired group would otherwise be deleted again at the next run).
            group.RenewedAt = clock.GetUtcNow();
            group.ExpiryNoticeFor = null;
            group.ExpiryNotices = 0;
            foreach (var a in await db.UserAddresses.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == deletedAt).ToListAsync(ct))
            {
                a.DeletedAt = null;
            }

            // Its address may have gone to someone else meanwhile: then nothing is restored.
            await SaveUniqueAsync(ct, ("ux_user_addresses_address", "group_mail_taken"), ("ux_groups_external_id", "external_id_taken"));
            foreach (var r in userRows)
            {
                r.DeletedAt = null;
            }

            await db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == groupId && o.DeletedAt == deletedAt)
                .ExecuteUpdateAsync(o => o.SetProperty(x => x.DeletedAt, (DateTimeOffset?)null), ct);
            await db.SaveChangesAsync(ct);

            // Nesting, one link at a time, under the same rules as adding one (docs/00 D18): the tree may have changed meanwhile.
            var skipped = new List<Guid>();
            var parents = new List<Guid>();
            var children = new List<Guid>();
            foreach (var r in nestRows)
            {
                var child = r.MemberGroupId!.Value;
                if (child == r.GroupId || (await graph.DescendantGroupsAsync(child, ct)).Contains(r.GroupId) ||
                    await graph.DepthAboveAsync(r.GroupId, ct) + 1 + await graph.DepthBelowAsync(child, ct) > GroupGraph.MaxDepth)
                {
                    skipped.Add(r.GroupId == groupId ? child : r.GroupId);
                    continue;
                }

                r.DeletedAt = null;
                await db.SaveChangesAsync(ct);
                (r.GroupId == groupId ? children : parents).Add(r.GroupId == groupId ? child : r.GroupId);
            }

            var licences = await db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == deletedAt).ToListAsync(ct);
            var roles = await db.AppRoleAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == deletedAt).ToListAsync(ct);
            foreach (var a in licences)
            {
                a.DeletedAt = null;
            }

            foreach (var a in roles)
            {
                a.DeletedAt = null;
            }

            // Contract 1.42 (D112): roles of the organisation's own APIs come back with the group like product app roles.
            await db.ApiRoleAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == deletedAt)
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, (DateTimeOffset?)null), ct);

            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "group", groupId, "restored", new { }, ct, "group.restored");
            if (group.Membership == GroupMembership.Dynamic)
            {
                await RecomputeDynamicGroupAsync(group, actor, ct);
            }
            else
            {
                await MembershipChangedAsync(tenantId, groupId,
                    userRows.Select(r => ("user", r.MemberUserId!.Value)).Concat(children.Select(c => ("group", c))).ToList(), [], ct);
            }

            foreach (var parent in parents)
            {
                await MembershipChangedAsync(tenantId, parent, [("group", groupId)], [], ct);
            }

            foreach (var g in roles.GroupBy(r => r.ResourceId))
            {
                await ChangeAsync(tenantId, "group", groupId, "roles", new { added = g.Select(r => r.Role).Order(StringComparer.Ordinal), removed = Array.Empty<string>() }, ct,
                    "role.assignment_changed", g.Key);
            }

            affected.UnionWith(await graph.TransitiveUsersAsync(groupId, ct));
            var after = await licensing.EffectiveAsync(affected, ct);
            await EnsureSeatsAsync(tenantId, after.Values.SelectMany(x => x).ToHashSet(StringComparer.Ordinal), ct);
            await LicenseEventsAsync(tenantId, before, after, ct);
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.UserId == null && a.DeletedAt == deletedAt)
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, (DateTimeOffset?)null), ct);
            await SyncGroupRolesAsync(group, actor, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "group.restored", "group", groupId, null,
                new { group.DisplayName, members = userRows.Count, children, parents, skippedNestings = skipped, licences = licences.Select(l => l.ProductSku),
                      roles = roles.Select(r => new { r.ResourceId, r.Role }) }), ct);
            return (group, (IReadOnlyList<Guid>)skipped);
        }, ct);
    }

    public async Task PurgeGroupAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct)
    {
        var group = await db.Groups.IgnoreQueryFilters().FirstOrDefaultAsync(g => g.Id == groupId && g.TenantId == tenantId && g.DeletedAt != null &&
                                                                                g.RestoreUntil != null, ct)
                    ?? throw AppException.NotFound("group_not_found");
        await InTransactionAsync(async () =>
        {
            group.RestoreUntil = null;
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "group", groupId, "deleted", new { restoreUntil = (DateTimeOffset?)null, permanent = true }, ct, "group.deleted");
            await audit.WriteAsync(Audit(actor, tenantId, "group.purged", "group", groupId, null, new { group.DisplayName }), ct);
            return true;
        }, ct);
    }
}
