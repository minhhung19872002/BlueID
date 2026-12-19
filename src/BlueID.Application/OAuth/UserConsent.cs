using BlueID.Application.Apps;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// Whether a person may consent themselves (PROMPT 6.5, docs/00 D97, docs/13 rows 11a, 11d) — the one rule for authorize, the consent page and the
/// device flow. Tenant setting: nobody (only administrators), everyone, or low risk only: every requested permission is a basic OpenID scope or
/// one the tenant classified as low risk, and the application comes from a verified publisher (a Blue product, the tenant's own application, or
/// an application whose catalog listing the platform approved). Scopes needing an administrator are decided elsewhere and never pass here.
/// </summary>
public static class UserConsent
{
    public const string All = "ALL";
    public const string LowRiskVerified = "LOW_RISK_VERIFIED";
    public const string None = "NONE";
    public static readonly string[] Modes = [All, LowRiskVerified, None];

    /// <summary>Always low risk (Entra's recommended defaults): sign-in and the person's basic profile.</summary>
    public static readonly string[] BasicScopes = ["openid", "profile", "email", "offline_access", "bid.locale"];

    public static string ModeOf(Tenant t) => !t.UsersMayConsent ? None : t.ConsentLowRiskOnly ? LowRiskVerified : All;

    public static async Task<bool> MayConsentAsync(BlueIdDbContext db, Guid tenantId, ClientApplication app, IEnumerable<string> scopes, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => t.Id == tenantId)
            .Select(t => new { t.UsersMayConsent, t.ConsentLowRiskOnly }).FirstAsync(ct);
        if (!tenant.UsersMayConsent)
        {
            return false;
        }

        if (!tenant.ConsentLowRiskOnly)
        {
            return true;
        }

        if (!await VerifiedPublisherAsync(db, tenantId, app, ct))
        {
            return false;
        }

        var wanted = scopes.Where(s => !BasicScopes.Contains(s, StringComparer.Ordinal)).Distinct(StringComparer.Ordinal).ToList();
        if (wanted.Count == 0)
        {
            return true;
        }

        var low = await db.PermissionClassifications.IgnoreQueryFilters()
            .Where(c => c.TenantId == tenantId && c.DeletedAt == null && wanted.Contains(c.Scope)).CountAsync(ct);
        return low == wanted.Count;
    }

    public static async Task<bool> VerifiedPublisherAsync(BlueIdDbContext db, Guid tenantId, ClientApplication app, CancellationToken ct)
    {
        if (app.FirstParty || app.TenantId == tenantId)
        {
            return true;
        }

        var listing = await db.CatalogListings.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(l => l.ApplicationId == app.Id && l.DeletedAt == null, ct);
        return listing is not null && AppCatalog.Visible(listing);
    }
}
