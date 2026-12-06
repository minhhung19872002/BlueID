using System.Text.Json;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// Scopes a resource marks "admin consent required" (BUG-103): only an administrator's consent for the organisation (a consent row
/// with no user) grants them — never a person's own consent, at authorize, on the consent page or when approving a device.
/// </summary>
public static class AdminConsentScopes
{
    private sealed record ScopeRow(string Value, bool AdminConsentRequired);

    public static async Task<HashSet<string>> OfAsync(BlueIdDbContext db, IEnumerable<string> scopes, CancellationToken ct)
    {
        var wanted = scopes.ToHashSet(StringComparer.Ordinal);
        var json = await db.ApiResources.IgnoreQueryFilters().Where(r => r.DeletedAt == null).Select(r => r.Scopes).ToListAsync(ct);
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        return json.SelectMany(j => JsonSerializer.Deserialize<ScopeRow[]>(j, options) ?? [])
            .Where(s => s.AdminConsentRequired && wanted.Contains(s.Value)).Select(s => s.Value).ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>Scopes granted by an administrator for the whole organisation.</summary>
    public static async Task<HashSet<string>> GrantedByAdminAsync(BlueIdDbContext db, Guid applicationId, Guid tenantId, CancellationToken ct) =>
        (await db.Consents.IgnoreQueryFilters()
            .Where(c => c.ApplicationId == applicationId && c.TenantId == tenantId && c.UserId == null && c.RevokedAt == null && c.DeletedAt == null)
            .Select(c => c.Scopes).ToListAsync(ct))
        .SelectMany(s => JsonSerializer.Deserialize<string[]>(s) ?? []).ToHashSet(StringComparer.Ordinal);

    /// <summary>Scopes only Blue products may hold: an application a tenant registers never asks for them.</summary>
    public static bool ProductOnly(string scope) => scope.StartsWith("internal.", StringComparison.Ordinal) || scope == "events.poll" ||
        AdminCenter.Reserved(scope);
}
