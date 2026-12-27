using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>An assignment that gives its person nothing now (contract 1.45): <c>groupId</c> null = assigned directly; <c>since</c> = from when.</summary>
public sealed record LicenseErrorDto(Guid UserId, string UserPrincipalName, string DisplayName, string Sku, Guid? GroupId, string? GroupName, string Code, DateTimeOffset Since);

/// <summary>
/// Licences (PROMPT 6.3): a user's effective SKUs are their direct assignments plus those of groups they are a
/// <b>direct</b> member of (docs/00 D18). A seat is used by each live user holding the SKU, however many ways.
/// </summary>
public sealed class Licensing(BlueIdDbContext db, TimeProvider clock)
{
    public async Task<Dictionary<Guid, LicenseSet>> EffectiveAsync(IReadOnlyCollection<Guid> userIds, CancellationToken ct)
    {
        var result = userIds.Distinct().ToDictionary(id => id, _ => new LicenseSet());
        if (result.Count == 0)
        {
            return result;
        }

        var ids = result.Keys.ToList();
        // Direct and group licences in one round trip (UNION ALL; this runs at every token issue, P12-08).
        var direct = db.LicenseAssignments.IgnoreQueryFilters()
            .Where(a => a.UserId != null && ids.Contains(a.UserId.Value) && a.DeletedAt == null)
            .Select(a => new { User = a.UserId!.Value, a.ProductSku, a.DisabledPlans });
        var viaGroups = from m in db.GroupMembers.IgnoreQueryFilters()
                        join a in db.LicenseAssignments.IgnoreQueryFilters() on m.GroupId equals a.GroupId
                        join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                        where m.MemberUserId != null && ids.Contains(m.MemberUserId.Value) && m.DeletedAt == null && a.DeletedAt == null && g.DeletedAt == null
                        select new { User = m.MemberUserId!.Value, a.ProductSku, a.DisabledPlans };
        foreach (var x in await direct.Concat(viaGroups).ToListAsync(ct))
        {
            result[x.User].Grant(x.ProductSku, x.DisabledPlans);
        }

        // A licence counts only while its tenant has a live subscription of the SKU (active, within its dates): an expired or
        // suspended subscription takes the product away without touching the assignments (renewing gives it back).
        if (result.Values.Any(s => s.Count > 0))
        {
            var now = clock.GetUtcNow();
            var holders = await db.Users.IgnoreQueryFilters().Where(u => ids.Contains(u.Id)).Select(u => new { u.Id, u.TenantId, u.AccountType }).ToListAsync(ct);
            // Contract 1.19: a resource account holds no licence, also through a group it is a member of.
            foreach (var r in holders.Where(h => h.AccountType is Domain.AccountType.Resource or Domain.AccountType.Partner))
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
            SELECT u.id AS value FROM directory.users u
            JOIN (SELECT a.user_id AS id FROM tenant.license_assignments a
                  WHERE a.tenant_id = {tenantId} AND a.product_sku = {sku} AND a.user_id IS NOT NULL AND a.deleted_at IS NULL
                  UNION
                  SELECT m.member_user_id FROM tenant.license_assignments a
                  JOIN directory.groups g ON g.id = a.group_id AND g.deleted_at IS NULL
                  JOIN directory.group_members m ON m.group_id = g.id AND m.member_user_id IS NOT NULL AND m.deleted_at IS NULL
                  WHERE a.tenant_id = {tenantId} AND a.product_sku = {sku} AND a.deleted_at IS NULL) h ON h.id = u.id
            WHERE u.tenant_id = {tenantId} AND u.deleted_at IS NULL AND u.account_type NOT IN ('RESOURCE', 'PARTNER')
            """).ToListAsync(ct);

    /// <summary>
    /// Contract 1.45 (docs/00 D123): assignments that give nothing now — the person is assigned the SKU, directly or through a group, but the
    /// tenant has no live subscription of it, or the account is a resource account. Computed from the same rows as <see cref="EffectiveAsync"/>
    /// (keep the two in step), never stored: a row leaves the list the moment its cause is gone.
    /// </summary>
    public async Task<Page<LicenseErrorDto>> ErrorsAsync(Guid tenantId, string? sku, Guid? userId, Guid? groupId, int top, string? cursor, bool count, CancellationToken ct)
    {
        top = Math.Clamp(top, 1, DirectoryQueries.MaxTop);
        var now = clock.GetUtcNow();
        var after = Cursor.Decode(cursor);
        var rows = db.Database.SqlQuery<LicenseErrorRow>($"""
            SELECT x.sort_key, x.source_id, x.user_id, x.user_principal_name, x.display_name, x.sku, x.group_id, x.group_name, x.code, x.since FROM (
                SELECT (u.user_principal_name::text || ' ' || h.product_sku) COLLATE "C" AS sort_key, coalesce(h.group_id, {Guid.Empty}) AS source_id,
                       u.id AS user_id, u.user_principal_name::text AS user_principal_name, u.display_name AS display_name, h.product_sku AS sku,
                       h.group_id, h.group_name,
                       CASE WHEN u.account_type = 'RESOURCE' THEN 'resource_account_unlicensed'
                            WHEN s.id IS NULL THEN 'license_subscription_missing'
                            WHEN s.status = 'SUSPENDED' THEN 'license_subscription_suspended'
                            WHEN s.status = 'EXPIRED' OR s.valid_to <= {now} THEN 'license_subscription_expired'
                            WHEN s.valid_from > {now} THEN 'license_subscription_not_started' END AS code,
                       CASE WHEN u.account_type <> 'RESOURCE' AND s.valid_to <= {now} THEN greatest(h.since, s.valid_to) ELSE h.since END AS since
                FROM (
                    SELECT a.user_id, a.product_sku, NULL::uuid AS group_id, NULL::text AS group_name, a.created_at AS since
                    FROM tenant.license_assignments a WHERE a.tenant_id = {tenantId} AND a.user_id IS NOT NULL AND a.deleted_at IS NULL
                    UNION ALL
                    SELECT m.member_user_id, a.product_sku, g.id, g.display_name, greatest(a.created_at, m.created_at)
                    FROM tenant.license_assignments a
                    JOIN directory.groups g ON g.id = a.group_id AND g.deleted_at IS NULL
                    JOIN directory.group_members m ON m.group_id = g.id AND m.member_user_id IS NOT NULL AND m.deleted_at IS NULL
                    WHERE a.tenant_id = {tenantId} AND a.deleted_at IS NULL) h
                JOIN directory.users u ON u.id = h.user_id AND u.deleted_at IS NULL
                LEFT JOIN tenant.subscriptions s ON s.tenant_id = {tenantId} AND s.product_sku = h.product_sku AND s.deleted_at IS NULL) x
            WHERE x.code IS NOT NULL
            """);
        if (sku is not null)
        {
            rows = rows.Where(r => r.sku == sku);
        }

        if (userId is not null)
        {
            rows = rows.Where(r => r.user_id == userId);
        }

        if (groupId is not null)
        {
            rows = rows.Where(r => r.group_id == groupId);
        }

        long? total = count ? await rows.LongCountAsync(ct) : null;
        if (after is not null)
        {
#pragma warning disable CA1309 // translated to SQL
            rows = rows.Where(r => string.Compare(r.sort_key, after.Key) > 0 || (r.sort_key == after.Key && r.source_id > after.Id));
#pragma warning restore CA1309
        }

        var page = await rows.OrderBy(r => r.sort_key).ThenBy(r => r.source_id).Take(top + 1).ToListAsync(ct);
        var next = page.Count > top ? Cursor.Encode(page[top - 1].sort_key, page[top - 1].source_id) : null;
        return new Page<LicenseErrorDto>([.. page.Take(top).Select(r => new LicenseErrorDto(r.user_id, r.user_principal_name, r.display_name, r.sku, r.group_id, r.group_name, r.code, r.since))],
            next, total);
    }

#pragma warning disable IDE1006, CA1707 // column names of the query above
    private sealed record LicenseErrorRow(string sort_key, Guid source_id, Guid user_id, string user_principal_name, string display_name, string sku, Guid? group_id,
        string? group_name, string code, DateTimeOffset since);
#pragma warning restore IDE1006, CA1707

    /// <summary>Whether a subscription gives its SKU at <paramref name="now"/>.</summary>
    public static bool Live(Domain.Subscription s, DateTimeOffset now) =>
        s.DeletedAt == null && s.Status == Domain.SubscriptionStatus.Active && s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now);

    /// <summary>Where each SKU of a user's licences came from: "direct" or a group id (docs/05 8.3 License).</summary>
    public async Task<List<(string Sku, string Via, List<string>? DisabledPlans)>> SourcesAsync(Guid userId, CancellationToken ct)
    {
        var direct = await db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null)
            .Select(a => new { a.ProductSku, a.DisabledPlans }).ToListAsync(ct);
        var viaGroups = await (from m in db.GroupMembers.IgnoreQueryFilters()
                               join a in db.LicenseAssignments.IgnoreQueryFilters() on m.GroupId equals a.GroupId
                               join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                               where m.MemberUserId == userId && m.DeletedAt == null && a.DeletedAt == null && g.DeletedAt == null
                               select new { a.ProductSku, m.GroupId, a.DisabledPlans }).ToListAsync(ct);
        return [.. direct.Select(s => (s.ProductSku, "direct", s.DisabledPlans)), .. viaGroups.Select(v => (v.ProductSku, v.GroupId.ToString("D"), v.DisabledPlans))];
    }

    /// <summary>Live users of the tenant holding the SKU (directly or through a group). Starts from the assignments, not from everyone (BUG-156).</summary>
    public async Task<int> SeatsUsedAsync(Guid tenantId, string sku, CancellationToken ct) =>
        (await db.Database.SqlQuery<int>($"""
            SELECT count(*)::int AS value FROM directory.users u
            JOIN (SELECT a.user_id AS id FROM tenant.license_assignments a
                  WHERE a.tenant_id = {tenantId} AND a.product_sku = {sku} AND a.user_id IS NOT NULL AND a.deleted_at IS NULL
                  UNION
                  SELECT m.member_user_id FROM tenant.license_assignments a
                  JOIN directory.groups g ON g.id = a.group_id AND g.deleted_at IS NULL
                  JOIN directory.group_members m ON m.group_id = g.id AND m.member_user_id IS NOT NULL AND m.deleted_at IS NULL
                  WHERE a.tenant_id = {tenantId} AND a.product_sku = {sku} AND a.deleted_at IS NULL) h ON h.id = u.id
            WHERE u.tenant_id = {tenantId} AND u.deleted_at IS NULL AND u.account_type NOT IN ('RESOURCE', 'PARTNER')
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
