using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>Contract 1.89 (B-61, docs/00 D171): the organisation's one switch over guests in its collaboration groups.</summary>
public static class CollaborationGuests
{
    /// <summary>Those of the given organisations that keep guests out of every collaboration group (no row = guests may).</summary>
    public static async Task<HashSet<Guid>> BlockedAsync(BlueIdDbContext db, IReadOnlyCollection<Guid> tenants, CancellationToken ct) =>
        (await db.GroupPolicies.IgnoreQueryFilters().Where(p => tenants.Contains(p.TenantId) && p.DeletedAt == null && p.GuestsBlocked).Select(p => p.TenantId).ToListAsync(ct)).ToHashSet();

    public static async Task<bool> BlockedAsync(BlueIdDbContext db, Guid tenant, CancellationToken ct) => (await BlockedAsync(db, [tenant], ct)).Count > 0;
}

public partial interface IDirectoryWriter
{
    /// <summary>Turns the switch; guests who are in a group stay members, products stop or resume showing them the group's content.</summary>
    Task SetCollaborationGuestsAsync(Guid tenantId, bool guestsMayAccess, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public Task SetCollaborationGuestsAsync(Guid tenantId, bool guestsMayAccess, Actor actor, CancellationToken ct) => InTransactionAsync(async () =>
    {
        await LockTenantAsync(tenantId, ct);
        var row = await db.GroupPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
        if (row?.GuestsBlocked is true == !guestsMayAccess)
        {
            return true;
        }

        if (row is null)
        {
            row = new GroupPolicy { TenantId = tenantId };
            db.GroupPolicies.Add(row);
        }

        row.GuestsBlocked = !guestsMayAccess;
        await SaveUniqueAsync(ct, ("ux_group_policies_tenant", "conflict"));
        await ChangeAsync(tenantId, "tenant", tenantId, "collaboration_groups_changed", new { guestsMayAccess }, ct, "tenant.collaboration_groups_changed");
        await audit.WriteAsync(Audit(actor, tenantId, "policy.collaboration_groups_changed", "group_policy", row.Id, new { guestsMayAccess = !guestsMayAccess }, new { guestsMayAccess }), ct);
        if (guestsMayAccess)
        {
            // Guests whom a rule picked meanwhile come in now.
            foreach (var group in await db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null && g.Type == GroupType.Collaboration && g.AllowGuests &&
                         g.Membership == GroupMembership.Dynamic && g.DynamicRule != null).ToListAsync(ct))
            {
                await RecomputeDynamicGroupAsync(group, actor, ct);
            }
        }

        return true;
    }, ct);
}
