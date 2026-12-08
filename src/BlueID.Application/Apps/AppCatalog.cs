using System.Text.Json;
using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using OpenIddict.Abstractions;

namespace BlueID.Application.Apps;

/// <summary>What a platform operator approves and other tenants see (contract 1.35): the listing fields and what the application asks for.</summary>
public sealed record CatalogSnapshot(string Application, string? Publisher, string? Description, string? Category, string? HomepageUrl, string? PrivacyUrl,
    string? TermsUrl, IReadOnlyList<string> Scopes, IReadOnlyList<string> RedirectUris);

/// <summary>How a publisher is shown: its default domain, verified (and not only the platform's initial domain) or not.</summary>
public sealed record CatalogPublisher(string? Domain, bool Verified, string? LogoUrl);

/// <summary>
/// Contract 1.35 (BlueAdmin B-30, docs/00 D75): the platform's application catalog. A listing is reviewed by a platform operator before other tenants
/// see it; the catalog shows the approved snapshot. A change to the application (name, publisher, scopes, redirect URIs) or to the listing after
/// approval puts it back in review — found by comparing the current snapshot with the approved one, so no write path has to remember it.
/// </summary>
public sealed class AppCatalog(BlueIdDbContext db, IOpenIddictApplicationManager apps, MailQueue mail, BidSettings settings, IConfiguration config)
{
    /// <summary>Fixed categories (contract 1.35): products filter and translate them.</summary>
    public static readonly IReadOnlyList<string> Categories =
        ["PRODUCTIVITY", "COMMUNICATION", "FINANCE", "HR", "SALES", "IT", "SECURITY", "EDUCATION", "OTHER"];

    /// <summary>Roles of the publisher's tenant told about a review decision.</summary>
    public static readonly string[] PublisherAdmins = [AdminRoles.GlobalAdmin, AdminRoles.AppAdmin];

    private static readonly JsonSerializerOptions Json = JsonSerializerOptions.Web;

    /// <summary>The current snapshot of an application and its listing, as canonical JSON text (sorted lists).</summary>
    public async Task<string> SnapshotAsync(ClientApplication app, CatalogListing listing, CancellationToken ct)
    {
        var redirects = new List<string>();
        var scopes = new List<string>();
        if (await apps.FindByClientIdAsync(app.ClientId, ct) is { } entry)
        {
            redirects.AddRange((await apps.GetRedirectUrisAsync(entry, ct)).Select(u => u.ToString()));
            scopes.AddRange((await apps.GetPermissionsAsync(entry, ct))
                .Where(p => p.StartsWith(OpenIddictConstants.Permissions.Prefixes.Scope, StringComparison.Ordinal))
                .Select(p => p[OpenIddictConstants.Permissions.Prefixes.Scope.Length..]));
        }

        return JsonSerializer.Serialize(new CatalogSnapshot(app.Name, app.Publisher, listing.Description, listing.Category, listing.HomepageUrl,
            listing.PrivacyUrl, listing.TermsUrl, [.. scopes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
            [.. redirects.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)]), Json);
    }

    public static CatalogSnapshot? Read(string? snapshot) => snapshot is null ? null : JsonSerializer.Deserialize<CatalogSnapshot>(snapshot, Json);

    /// <summary>
    /// The status the contract shows: none while withdrawn; PENDING_REVIEW when a listed application changed since approval.
    /// </summary>
    public static CatalogListingStatus? EffectiveStatus(CatalogListing listing, string current) =>
        !listing.Listed ? null
        : listing.Status == CatalogListingStatus.Listed && !string.Equals(listing.Approved, current, StringComparison.Ordinal) ? CatalogListingStatus.PendingReview
        : listing.Status;

    /// <summary>Other tenants see the approved snapshot while the listing is wanted and not rejected (a rejected change hides it: D75).</summary>
    public static bool Visible(CatalogListing listing) =>
        listing.Listed && listing.Approved is not null && listing.Status != CatalogListingStatus.Rejected && listing.DeletedAt is null;

    public async Task<IReadOnlyDictionary<Guid, CatalogPublisher>> PublishersAsync(IEnumerable<Guid> tenantIds, CancellationToken ct)
    {
        var ids = tenantIds.Distinct().ToList();
        var domains = await db.Domains.IgnoreQueryFilters().AsNoTracking().Where(d => ids.Contains(d.TenantId) && d.DeletedAt == null && d.IsDefault)
            .Select(d => new { d.TenantId, d.Domain, d.VerifiedAt }).ToListAsync(ct);
        var slugs = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => ids.Contains(t.Id)).Select(t => new { t.Id, t.Slug }).ToListAsync(ct);
        var logos = await db.TenantLogos.IgnoreQueryFilters().AsNoTracking().Where(l => ids.Contains(l.TenantId) && l.Purpose == "logo" && l.DeletedAt == null)
            .Select(l => l.TenantId).Distinct().ToListAsync(ct);
        var platformDomain = config["BID_PLATFORM_DOMAIN"];
        return ids.ToDictionary(id => id, id =>
        {
            var d = domains.FirstOrDefault(x => x.TenantId == id);
            var slug = slugs.FirstOrDefault(s => s.Id == id)?.Slug;
            // The platform's initial domain ({slug}.{platform}) comes with every tenant: it proves nothing about the publisher.
            var initial = d is not null && platformDomain is { Length: > 0 } && slug is not null &&
                          string.Equals(d.Domain, $"{slug}.{platformDomain}", StringComparison.OrdinalIgnoreCase);
            return new CatalogPublisher(d?.Domain, d is { VerifiedAt: not null } && !initial,
                logos.Contains(id) ? $"{settings.Issuer}/branding/{id:D}/logo" : null);
        });
    }

    /// <summary>Tells the publisher's administrators the result of a review (their language).</summary>
    public async Task NotifyDecisionAsync(CatalogListing listing, string application, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == listing.TenantId, ct);
        var admins = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                            where a.TenantId == listing.TenantId && PublisherAdmins.Contains(a.RoleCode) && a.DeletedAt == null && u.DeletedAt == null &&
                                  u.Mail != null && u.Status == UserStatus.Active
                            select u).AsNoTracking().Distinct().ToListAsync(ct);
        var approved = listing.Status == CatalogListingStatus.Listed;
        foreach (var admin in admins)
        {
            await mail.EnqueueAsync(listing.TenantId, admin.Id, approved ? "catalog_listing_approved" : "catalog_listing_rejected", admin.Mail!,
                SecurityNotices.LanguageOf(admin, tenant), new Dictionary<string, object?>
                {
                    ["name"] = admin.DisplayName,
                    ["application"] = application,
                    ["reason"] = string.IsNullOrEmpty(listing.ReviewReason) ? "-" : listing.ReviewReason,
                }, ct);
        }
    }
}
