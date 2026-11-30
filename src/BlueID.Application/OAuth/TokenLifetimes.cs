using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// Lifetimes of the tokens issued for one tenant and resource (docs/05 5.4, PROMPT 2.3): the tenant's token policy and the
/// resource's own overrides; when both set a value the shorter wins (each side only ever shortens what the other allows). Read
/// at every issue, never cached: a change applies to the next token (lesson 5).
/// </summary>
public sealed class TokenLifetimes(BlueIdDbContext db)
{
    public static readonly TimeSpan DefaultAccess = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan DefaultRefresh = TimeSpan.FromDays(14);
    public const int MinAccessMinutes = 5;
    public const int MaxAccessMinutes = 60;
    public const int MinRefreshDays = 1;
    public const int MaxRefreshDays = 90;

    public sealed record Lifetimes(TimeSpan Access, TimeSpan Refresh);

    private sealed record Row(int? TenantAccess, int? TenantRefresh, string? ResourceOverrides);

    public async Task<Lifetimes> ForAsync(Guid tenantId, string? resource, CancellationToken ct)
    {
        // One round trip for both (this runs on every token request).
        var row = await db.Database.SqlQuery<Row>($"""
            SELECT (SELECT p.access_token_minutes FROM policy.token_policies p WHERE p.tenant_id = {tenantId} AND p.deleted_at IS NULL) AS tenant_access,
                   (SELECT p.refresh_token_days FROM policy.token_policies p WHERE p.tenant_id = {tenantId} AND p.deleted_at IS NULL) AS tenant_refresh,
                   (SELECT r.token_lifetime_overrides::text FROM apps.resources r WHERE r.identifier = {resource} AND r.deleted_at IS NULL LIMIT 1) AS resource_overrides
            """).SingleAsync(ct);
        return From(row.TenantAccess, row.TenantRefresh, row.ResourceOverrides);
    }

    /// <summary>
    /// The same rule from values already read (the refresh path reads them with the session and the resource, P12-08). For a public
    /// client (desktop, mobile; contract 1.19) the resource's <c>publicClientRefreshTokenDays</c> takes the place of its
    /// <c>refreshTokenDays</c> when set; the tenant's value still wins when shorter.
    /// </summary>
    public static Lifetimes From(int? tenantAccessMinutes, int? tenantRefreshDays, string? resourceOverrides, bool publicClient = false)
    {
        var (resourceAccess, resourceRefresh, resourcePublicRefresh) = ParseOverrides(resourceOverrides);
        return new Lifetimes(
            Shortest(DefaultAccess, tenantAccessMinutes, resourceAccess, TimeSpan.FromMinutes),
            Shortest(DefaultRefresh, tenantRefreshDays, publicClient ? resourcePublicRefresh ?? resourceRefresh : resourceRefresh, TimeSpan.FromDays));
    }

    /// <summary>The JSON kept in apps.resources.token_lifetime_overrides; values checked against the limits of docs/05 5.4.</summary>
    public static string Overrides(int? accessTokenMinutes, int? refreshTokenDays, int? publicClientRefreshTokenDays = null)
    {
        Check(accessTokenMinutes, refreshTokenDays, publicClientRefreshTokenDays);
        var o = new Dictionary<string, int>();
        if (accessTokenMinutes is { } a)
        {
            o["accessTokenMinutes"] = a;
        }

        if (refreshTokenDays is { } r)
        {
            o["refreshTokenDays"] = r;
        }

        if (publicClientRefreshTokenDays is { } p)
        {
            o["publicClientRefreshTokenDays"] = p;
        }

        return JsonSerializer.Serialize(o);
    }

    public static void Check(int? accessTokenMinutes, int? refreshTokenDays, int? publicClientRefreshTokenDays = null)
    {
        var errors = new List<FieldError>();
        if (accessTokenMinutes is < MinAccessMinutes or > MaxAccessMinutes)
        {
            errors.Add(new FieldError("accessTokenMinutes", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = MinAccessMinutes, ["max"] = MaxAccessMinutes }));
        }

        if (refreshTokenDays is < MinRefreshDays or > MaxRefreshDays)
        {
            errors.Add(new FieldError("refreshTokenDays", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = MinRefreshDays, ["max"] = MaxRefreshDays }));
        }

        if (publicClientRefreshTokenDays is < MinRefreshDays or > MaxRefreshDays)
        {
            errors.Add(new FieldError("publicClientRefreshTokenDays", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = MinRefreshDays, ["max"] = MaxRefreshDays }));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }
    }

    private static (int? Access, int? Refresh, int? PublicRefresh) ParseOverrides(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return (null, null, null);
        }

        using var doc = JsonDocument.Parse(json);
        int? Read(string name) => doc.RootElement.TryGetProperty(name, out var v) && v.TryGetInt32(out var n) ? n : null;
        return (Read("accessTokenMinutes"), Read("refreshTokenDays"), Read("publicClientRefreshTokenDays"));
    }

    private static TimeSpan Shortest(TimeSpan fallback, int? tenant, int? resource, Func<double, TimeSpan> unit)
    {
        var set = new[] { tenant, resource }.OfType<int>().ToList();
        return set.Count == 0 ? fallback : unit(set.Min());
    }
}
