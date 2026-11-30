using System.Text.Json;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Licences (PROMPT 6.3): a user's effective SKUs are their direct assignments plus those of groups they are a
/// <b>direct</b> member of (docs/00 D18). A seat is used by each live user holding the SKU, however many ways.
/// </summary>
public sealed class Licensing(BlueIdDbContext db, TimeProvider clock)
{
    public async Task<Dictionary<Guid, HashSet<string>>> EffectiveAsync(IReadOnlyCollection<Guid> userIds, CancellationToken ct)
    {
        var result = userIds.Distinct().ToDictionary(id => id, _ => new HashSet<string>(StringComparer.Ordinal));
        if (result.Count == 0)
        {
            return result;
        }

        var ids = result.Keys.ToList();
        // Direct and group licences in one round trip (UNION ALL; this runs at every token issue, P12-08).
        var direct = db.LicenseAssignments.IgnoreQueryFilters()
            .Where(a => a.UserId != null && ids.Contains(a.UserId.Value) && a.DeletedAt == null)
            .Select(a => new { User = a.UserId!.Value, a.ProductSku });
        var viaGroups = from m in db.GroupMembers.IgnoreQueryFilters()
                        join a in db.LicenseAssignments.IgnoreQueryFilters() on m.GroupId equals a.GroupId
                        join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                        where m.MemberUserId != null && ids.Contains(m.MemberUserId.Value) && m.DeletedAt == null && a.DeletedAt == null && g.DeletedAt == null
                        select new { User = m.MemberUserId!.Value, a.ProductSku };
        foreach (var x in await direct.Concat(viaGroups).ToListAsync(ct))
        {
            result[x.User].Add(x.ProductSku);
        }

        // A licence counts only while its tenant has a live subscription of the SKU (active, within its dates): an expired or
        // suspended subscription takes the product away without touching the assignments (renewing gives it back).
        if (result.Values.Any(s => s.Count > 0))
        {
            var now = clock.GetUtcNow();
            var holders = await db.Users.IgnoreQueryFilters().Where(u => ids.Contains(u.Id)).Select(u => new { u.Id, u.TenantId, u.AccountType }).ToListAsync(ct);
            // Contract 1.19: a resource account holds no licence, also through a group it is a member of.
            foreach (var r in holders.Where(h => h.AccountType == Domain.AccountType.Resource))
            {
                result[r.Id].Clear();
            }

            var tenants = holders.ToDictionary(x => x.Id, x => x.TenantId);
            var tenantIds = tenants.Values.Distinct().ToList();
            var live = (await db.Subscriptions.IgnoreQueryFilters()
                    .Where(s => tenantIds.Contains(s.TenantId) && s.DeletedAt == null && s.Status == Domain.SubscriptionStatus.Active &&
                                s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now))
                    .Select(s => new { s.TenantId, s.ProductSku }).ToListAsync(ct))
                .Select(s => (s.TenantId, s.ProductSku)).ToHashSet();
            foreach (var (user, skus) in result)
            {
                if (tenants.TryGetValue(user, out var tenant))
                {
                    skus.RemoveWhere(sku => !live.Contains((tenant, sku)));
                }
            }
        }

        return result;
    }

    /// <summary>Users of the tenant holding the SKU by assignment (directly or through a direct group), whatever the subscription says.</summary>
    public async Task<List<Guid>> HoldersAsync(Guid tenantId, string sku, CancellationToken ct) =>
        await db.Database.SqlQuery<Guid>($"""
            SELECT DISTINCT u.id AS value FROM directory.users u
            WHERE u.tenant_id = {tenantId} AND u.deleted_at IS NULL AND u.account_type <> 'RESOURCE' AND (
                EXISTS (SELECT 1 FROM tenant.license_assignments a WHERE a.user_id = u.id AND a.product_sku = {sku} AND a.deleted_at IS NULL)
                OR EXISTS (SELECT 1 FROM directory.group_members m
                           JOIN tenant.license_assignments a ON a.group_id = m.group_id AND a.product_sku = {sku} AND a.deleted_at IS NULL
                           JOIN directory.groups g ON g.id = m.group_id AND g.deleted_at IS NULL
                           WHERE m.member_user_id = u.id AND m.deleted_at IS NULL))
            """).ToListAsync(ct);

    /// <summary>Whether a subscription gives its SKU at <paramref name="now"/>.</summary>
    public static bool Live(Domain.Subscription s, DateTimeOffset now) =>
        s.DeletedAt == null && s.Status == Domain.SubscriptionStatus.Active && s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now);

    /// <summary>Where each SKU of a user's licences came from: "direct" or a group id (docs/05 8.3 License).</summary>
    public async Task<List<(string Sku, string Via)>> SourcesAsync(Guid userId, CancellationToken ct)
    {
        var direct = await db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null)
            .Select(a => a.ProductSku).ToListAsync(ct);
        var viaGroups = await (from m in db.GroupMembers.IgnoreQueryFilters()
                               join a in db.LicenseAssignments.IgnoreQueryFilters() on m.GroupId equals a.GroupId
                               join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                               where m.MemberUserId == userId && m.DeletedAt == null && a.DeletedAt == null && g.DeletedAt == null
                               select new { a.ProductSku, m.GroupId }).ToListAsync(ct);
        return [.. direct.Select(s => (s, "direct")), .. viaGroups.Select(v => (v.ProductSku, v.GroupId.ToString("D")))];
    }

    /// <summary>Live users of the tenant holding the SKU (directly or through a group).</summary>
    public async Task<int> SeatsUsedAsync(Guid tenantId, string sku, CancellationToken ct) =>
        (await db.Database.SqlQuery<int>($"""
            SELECT count(DISTINCT u.id)::int AS value FROM directory.users u
            WHERE u.tenant_id = {tenantId} AND u.deleted_at IS NULL AND u.account_type <> 'RESOURCE' AND (
                EXISTS (SELECT 1 FROM tenant.license_assignments a WHERE a.user_id = u.id AND a.product_sku = {sku} AND a.deleted_at IS NULL)
                OR EXISTS (SELECT 1 FROM directory.group_members m
                           JOIN tenant.license_assignments a ON a.group_id = m.group_id AND a.product_sku = {sku} AND a.deleted_at IS NULL
                           JOIN directory.groups g ON g.id = m.group_id AND g.deleted_at IS NULL
                           WHERE m.member_user_id = u.id AND m.deleted_at IS NULL))
            """).ToListAsync(ct))[0];

    /// <summary>Seats bought: active subscriptions of the SKU valid now.</summary>
    public async Task<int> SeatsBoughtAsync(Guid tenantId, string sku, DateTimeOffset now, CancellationToken ct) =>
        await db.Subscriptions.IgnoreQueryFilters()
            .Where(s => s.TenantId == tenantId && s.ProductSku == sku && s.DeletedAt == null && s.Status == Domain.SubscriptionStatus.Active &&
                        s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now))
            .SumAsync(s => s.Seats, ct);

    /// <summary>SKU → id of the resource (product) that declares it.</summary>
    public async Task<Dictionary<string, Guid>> SkuOwnersAsync(CancellationToken ct)
    {
        var rows = await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => new { r.Id, r.LicenseSkus }).ToListAsync(ct);
        var map = new Dictionary<string, Guid>(StringComparer.Ordinal);
        foreach (var r in rows)
        {
            foreach (var sku in JsonSerializer.Deserialize<string[]>(r.LicenseSkus) ?? [])
            {
                map[sku] = r.Id;
            }
        }

        return map;
    }
}
