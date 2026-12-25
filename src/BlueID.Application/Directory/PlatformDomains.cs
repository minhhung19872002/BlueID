using System.Text.RegularExpressions;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace BlueID.Application.Directory;

/// <param name="Suffix">Names are added under this domain ("blue.example"); null = this installation gives none.</param>
public sealed record PlatformDomainInfoDto(string? Suffix, int Max, int Used);

/// <summary>
/// Names under the platform's own domain (docs/00 D38, D133): <c>{name}.{BID_PLATFORM_DOMAIN}</c>, verified by construction because the platform owns
/// the parent. Every organisation gets <c>{slug}</c> when it is created and may add a few more; one of them is its fallback.
/// </summary>
public static partial class PlatformDomains
{
    public const int Max = 5;

    [GeneratedRegex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", RegexOptions.CultureInvariant)]
    private static partial Regex LabelPattern();

    /// <summary>Names the service itself uses under the platform domain (BUG-071).</summary>
    private static readonly HashSet<string> Reserved = new(StringComparer.Ordinal)
    {
        "id", "www", "api", "app", "apps", "admin", "portal", "auth", "login", "sso", "oauth", "saml", "scim", "platform", "support", "status",
        "static", "cdn", "assets", "mail", "chat", "drive", "site", "sites", "smtp", "imap", "pop", "mx", "autoconfig", "autodiscover",
        "mta-sts", "dns", "ns1", "ns2", "blueid", "localhost",
        // Contract 1.80: short names become addresses of the products too.
        "office", "bluedrive", "bluesite", "bluemail", "bluechat", "blueoffice", "blueadmin", "files", "docs", "help",
    };

    public static string? Suffix(IConfiguration config) => config["BID_PLATFORM_DOMAIN"] is { Length: > 0 } s ? s.ToLowerInvariant() : null;

    public static bool IsLabel(string? name) => name is not null && LabelPattern().IsMatch(name);

    /// <summary>
    /// Contract 1.80: a short name that products may use as an address ("acme.site.example"): 3 to 50 characters and no "--" (the mark of punycode).
    /// Renaming asks for it; organisations created before may have a wider one.
    /// </summary>
    public static bool IsAddressName(string? name) => IsLabel(name) && name!.Length is >= 3 and <= 50 && !name.Contains("--", StringComparison.Ordinal);

    /// <summary>A name of the service itself: the usual host names, or the issuer's label under the platform domain (id.blue.example → "id").</summary>
    public static bool IsReserved(IConfiguration config, string name)
    {
        if (Reserved.Contains(name))
        {
            return true;
        }

        if (Suffix(config) is not { } platform || !Uri.TryCreate(config["BID_ISSUER"], UriKind.Absolute, out var issuer) ||
            !issuer.Host.EndsWith("." + platform, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var rest = issuer.Host[..^(platform.Length + 1)];
        return string.Equals(rest[(rest.LastIndexOf('.') + 1)..], name, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Whether the name is, or ever was, somebody else's: a platform name is never handed on — mail and sign-in names of the former holder would
    /// reach the new one.
    /// </summary>
    public static Task<bool> TakenAsync(BlueIdDbContext db, Guid? tenantId, string name, string? suffix, CancellationToken ct)
    {
        var domain = suffix is null ? null : $"{name}.{suffix}";
        return db.Domains.IgnoreQueryFilters().Where(d => d.Domain == domain && d.TenantId != tenantId && d.VerifiedAt != null).Select(d => d.Id)
            .Concat(db.TenantSlugs.IgnoreQueryFilters().Where(s => s.Slug == name && s.TenantId != tenantId).Select(s => s.Id))
            .Concat(db.Tenants.IgnoreQueryFilters().Where(t => t.Slug == name && t.Id != tenantId).Select(t => t.Id)).AnyAsync(ct);
    }

    /// <summary>At start: marks the initial domains given before contract 1.55 (the migration does not know the platform's domain). Idempotent.</summary>
    public static async Task BackfillAsync(BlueIdDbContext db, IConfiguration config, CancellationToken ct)
    {
        if (Suffix(config) is not { } suffix)
        {
            return;
        }

        var rows = await (from d in db.Domains.IgnoreQueryFilters()
                          join t in db.Tenants.IgnoreQueryFilters() on d.TenantId equals t.Id
                          where t.Type != TenantType.Platform && d.Domain == t.Slug + "." + suffix && d.VerifiedAt != null && d.DeletedAt == null && !d.IsPlatform &&
                                !db.Domains.IgnoreQueryFilters().Any(x => x.TenantId == t.Id && x.IsPlatform)
                          select d).ToListAsync(ct);
        foreach (var d in rows)
        {
            (d.IsPlatform, d.IsFallback) = (true, true);
        }

        await db.SaveChangesAsync(ct);
    }
}
