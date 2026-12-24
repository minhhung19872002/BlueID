using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.19 (R5 of BlueMail and BlueDrive): the tenants a platform product serves — active (or trial) tenants with a live
/// subscription to one of the SKUs of the product's resource. Its confidential application may read their directory with client
/// credentials and <c>tenant=&lt;tid&gt;</c>; the check runs when the token is issued and again at every directory call.
/// </summary>
public static class ProductTenants
{
    /// <summary>The product's own confidential first-party application, bound to its resource.</summary>
    public static bool IsProductApplication(ClientApplication app) =>
        app is { FirstParty: true, Kind: ApplicationKind.Confidential, ResourceId: not null, Enabled: true, DeletedAt: null };

    public static async Task<IReadOnlyList<string>> SkusAsync(BlueIdDbContext db, Guid resourceId, CancellationToken ct) =>
        JsonSerializer.Deserialize<string[]>(await db.ApiResources.IgnoreQueryFilters().Where(r => r.Id == resourceId && r.DeletedAt == null)
            .Select(r => r.LicenseSkus).FirstOrDefaultAsync(ct) ?? "[]") ?? [];

    /// <summary>Contract 1.23 (B-06): tenants the admin center serves — every active or trial tenant (BlueAdmin sells nothing itself).</summary>
    public static IQueryable<Tenant> Active(BlueIdDbContext db) =>
        db.Tenants.IgnoreQueryFilters().Where(t => t.DeletedAt == null && (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial));

    /// <summary>Tenants (active or trial) holding a live subscription of one of <paramref name="skus"/> now.</summary>
    public static IQueryable<Tenant> Served(BlueIdDbContext db, IReadOnlyList<string> skus, DateTimeOffset now) =>
        db.Tenants.IgnoreQueryFilters().Where(t => t.DeletedAt == null && (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial) &&
            db.Subscriptions.IgnoreQueryFilters().Any(s => s.TenantId == t.Id && skus.Contains(s.ProductSku) && s.DeletedAt == null &&
                s.Status == SubscriptionStatus.Active && s.ValidFrom <= now && (s.ValidTo == null || s.ValidTo > now)));

    /// <summary>
    /// Contract 1.70 (BUG-182): suspended tenants that hold or held one of <paramref name="skus"/> (null: any tenant, for the admin center). Only for
    /// a product that catches up on what it missed: nothing is served to them.
    /// </summary>
    public static IQueryable<Tenant> Suspended(BlueIdDbContext db, IReadOnlyList<string>? skus) =>
        db.Tenants.IgnoreQueryFilters().Where(t => t.DeletedAt == null && t.Status == TenantStatus.Suspended &&
            (skus == null || db.Subscriptions.IgnoreQueryFilters().Any(s => s.TenantId == t.Id && skus.Contains(s.ProductSku) && s.DeletedAt == null)));

    public static async Task<bool> ServesAsync(BlueIdDbContext db, ClientApplication app, Guid tenantId, DateTimeOffset now, string? adminCenterResource,
        CancellationToken ct)
    {
        if (!IsProductApplication(app))
        {
            return false;
        }

        if (await AdminCenter.IsApplicationAsync(db, app, adminCenterResource, ct))
        {
            return await Active(db).AnyAsync(t => t.Id == tenantId, ct);
        }

        var skus = await SkusAsync(db, app.ResourceId!.Value, ct);
        return skus.Count > 0 && await Served(db, skus, now).AnyAsync(t => t.Id == tenantId, ct);
    }
}
