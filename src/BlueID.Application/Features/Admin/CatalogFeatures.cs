using System.Text;
using BlueID.Application.Apps;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// Contract 1.35 (BlueAdmin B-30, docs/00 D75): the platform's application catalog — publishers list, platform operators review, tenants browse.

public sealed record CatalogListingDto(Guid ApplicationId, bool Listed, string? Status, string? ReviewReason, string? Description, string? Category,
    string? HomepageUrl, string? PrivacyUrl, string? TermsUrl, DateTimeOffset? SubmittedAt, DateTimeOffset? ReviewedAt, bool Visible);

public sealed record CatalogItemDto(Guid ApplicationId, string ClientId, string Application, string? Publisher, string? PublisherDomain, bool VerifiedPublisher,
    string? Description, string? Category, string? LogoUrl, string? HomepageUrl, string? PrivacyUrl, string? TermsUrl, IReadOnlyList<string> Scopes,
    IReadOnlyList<string> AdminConsentScopes, bool Added, bool Blocked, bool Consented);

public sealed record CatalogPage(IReadOnlyList<CatalogItemDto> Items, string? NextCursor);

public sealed record CatalogReviewDto(Guid ApplicationId, string ClientId, string Application, string? Publisher, Guid PublisherTenantId, string? PublisherDomain,
    bool VerifiedPublisher, string? Description, string? Category, string? LogoUrl, string? HomepageUrl, string? PrivacyUrl, string? TermsUrl,
    IReadOnlyList<string> Scopes, IReadOnlyList<string> RedirectUris, DateTimeOffset? SubmittedAt, string? Status, string? ReviewReason, CatalogSnapshot? Previous);

public sealed record GetCatalogListing(Guid ApplicationId) : IRequest<CatalogListingDto>;

public sealed record SaveCatalogListing(Guid ApplicationId, CatalogListingInput Input) : IRequest<CatalogListingDto>;

/// <summary>Listed applications of other publishers, by name; 50 a page.</summary>
public sealed record BrowseCatalog(string? Search, string? Category, string? Cursor) : IRequest<CatalogPage>;

public sealed record ListCatalogReviews(string? Status) : IRequest<IReadOnlyList<CatalogReviewDto>>;

public sealed record DecideCatalogReview(Guid ApplicationId, bool Approve, string? Reason) : IRequest<CatalogReviewDto>;

public sealed class CatalogHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, AppCatalog catalog)
    : IRequestHandler<GetCatalogListing, CatalogListingDto>, IRequestHandler<SaveCatalogListing, CatalogListingDto>, IRequestHandler<BrowseCatalog, CatalogPage>,
      IRequestHandler<ListCatalogReviews, IReadOnlyList<CatalogReviewDto>>, IRequestHandler<DecideCatalogReview, CatalogReviewDto>
{
    private const int PageSize = 50;

    public async Task<CatalogListingDto> Handle(GetCatalogListing r, CancellationToken ct)
    {
        var app = await OwnPublishableAsync(r.ApplicationId, ct);
        var row = await db.CatalogListings.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(l => l.ApplicationId == app.Id && l.DeletedAt == null, ct);
        return row is null
            ? new CatalogListingDto(app.Id, false, null, null, null, null, null, null, null, null, null, false)
            : await ListingDtoAsync(app, row, ct);
    }

    public async Task<CatalogListingDto> Handle(SaveCatalogListing r, CancellationToken ct)
    {
        var row = await writer.SaveCatalogListingAsync(me.TenantId, r.ApplicationId, r.Input, me.Actor, ct);
        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstAsync(a => a.Id == r.ApplicationId, ct);
        return await ListingDtoAsync(app, row, ct);
    }

    public async Task<CatalogPage> Handle(BrowseCatalog r, CancellationToken ct)
    {
        var category = string.IsNullOrWhiteSpace(r.Category) ? null : r.Category.Trim().ToUpperInvariant();
        if (category is not null && !AppCatalog.Categories.Contains(category, StringComparer.Ordinal))
        {
            throw AppException.Unprocessable("category_invalid");
        }

        var after = r.Cursor is { Length: > 0 } c ? Cursor(c) : null;
        var rows = await (from l in db.CatalogListings.IgnoreQueryFilters()
                          join a in db.ClientApplications.IgnoreQueryFilters() on l.ApplicationId equals a.Id
                          join t in db.Tenants.IgnoreQueryFilters() on a.TenantId equals t.Id
                          where l.DeletedAt == null && l.Listed && l.Approved != null && l.Status != CatalogListingStatus.Rejected &&
                                a.DeletedAt == null && a.Enabled && a.MultiTenant && !a.FirstParty && a.TenantId != me.TenantId &&
                                t.DeletedAt == null && (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial)
                          select new { a.Id, a.ClientId, a.TenantId, l.Approved }).AsNoTracking().ToListAsync(ct);
        var search = r.Search?.Trim();
        var matching = rows.Select(x => (x.Id, x.ClientId, x.TenantId, Snapshot: AppCatalog.Read(x.Approved)!))
            .Where(x => category is null || x.Snapshot.Category == category)
            .Where(x => string.IsNullOrEmpty(search) || x.Snapshot.Application.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                        (x.Snapshot.Publisher?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false) ||
                        (x.Snapshot.Description?.Contains(search, StringComparison.OrdinalIgnoreCase) ?? false))
            .OrderBy(x => x.Snapshot.Application, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Id)
            .Where(x => after is null || Compare(x.Snapshot.Application, x.Id, after.Value) > 0)
            .Take(PageSize + 1).ToList();
        var page = matching.Take(PageSize).ToList();
        var ids = page.Select(x => x.Id).ToList();
        var added = await db.TenantAppLinks.IgnoreQueryFilters().Where(l => l.TenantId == me.TenantId && ids.Contains(l.ApplicationId) && l.DeletedAt == null)
            .Select(l => l.ApplicationId).ToListAsync(ct);
        var blocked = await db.BlockedApplications.IgnoreQueryFilters().Where(b => b.TenantId == me.TenantId && ids.Contains(b.ApplicationId) && b.DeletedAt == null)
            .Select(b => b.ApplicationId).ToListAsync(ct);
        var consented = await db.Consents.IgnoreQueryFilters()
            .Where(x => x.TenantId == me.TenantId && ids.Contains(x.ApplicationId) && x.UserId == null && x.RevokedAt == null && x.DeletedAt == null)
            .Select(x => x.ApplicationId).ToListAsync(ct);
        var publishers = await catalog.PublishersAsync(page.Select(x => x.TenantId), ct);
        var items = new List<CatalogItemDto>();
        foreach (var x in page)
        {
            var s = x.Snapshot;
            var p = publishers[x.TenantId];
            items.Add(new CatalogItemDto(x.Id, x.ClientId, s.Application, s.Publisher, p.Domain, p.Verified, s.Description, s.Category, p.LogoUrl, s.HomepageUrl,
                s.PrivacyUrl, s.TermsUrl, s.Scopes, [.. (await AdminConsentScopes.OfAsync(db, s.Scopes, ct)).Order(StringComparer.Ordinal)], added.Contains(x.Id),
                blocked.Contains(x.Id), consented.Contains(x.Id)));
        }

        var last = page.LastOrDefault();
        return new CatalogPage(items, matching.Count > PageSize && last.Snapshot is not null ? CursorOf(last.Snapshot.Application, last.Id) : null);
    }

    public async Task<IReadOnlyList<CatalogReviewDto>> Handle(ListCatalogReviews r, CancellationToken ct)
    {
        await Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        CatalogListingStatus? status = r.Status?.Trim().ToUpperInvariant() switch
        {
            null or "" => null,
            "PENDING_REVIEW" => CatalogListingStatus.PendingReview,
            "LISTED" => CatalogListingStatus.Listed,
            "REJECTED" => CatalogListingStatus.Rejected,
            _ => throw new ValidationFailedException([new FieldError("status", "status_invalid")]),
        };
        var rows = await (from l in db.CatalogListings.IgnoreQueryFilters()
                          join a in db.ClientApplications.IgnoreQueryFilters() on l.ApplicationId equals a.Id
                          where l.DeletedAt == null && l.Listed && a.DeletedAt == null
                          select new { l, a }).AsNoTracking().ToListAsync(ct);
        var reviews = new List<(CatalogListing Listing, ClientApplication App, string Current)>();
        foreach (var x in rows)
        {
            var current = await catalog.SnapshotAsync(x.a, x.l, ct);
            if (status is null || AppCatalog.EffectiveStatus(x.l, current) == status)
            {
                reviews.Add((x.l, x.a, current));
            }
        }

        var publishers = await catalog.PublishersAsync(reviews.Select(x => x.App.TenantId), ct);
        return reviews.OrderByDescending(x => x.Listing.SubmittedAt).ThenBy(x => x.App.Id).Take(500)
            .Select(x => ReviewDto(x.Listing, x.App, x.Current, publishers[x.App.TenantId])).ToList();
    }

    public async Task<CatalogReviewDto> Handle(DecideCatalogReview r, CancellationToken ct)
    {
        await Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        ClientApplication? app = null;
        string? current = null;
        var row = await writer.DecideCatalogListingAsync(r.ApplicationId, r.Approve, r.Reason, async listing =>
        {
            app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstAsync(a => a.Id == listing.ApplicationId, ct);
            current = await catalog.SnapshotAsync(app, listing, ct);
            return current;
        }, me.Actor, ct);
        await catalog.NotifyDecisionAsync(row, app!.Name, ct);
        var publishers = await catalog.PublishersAsync([app.TenantId], ct);
        return ReviewDto(row, app, current!, publishers[app.TenantId]);
    }

    private static CatalogReviewDto ReviewDto(CatalogListing l, ClientApplication a, string current, CatalogPublisher p)
    {
        var s = AppCatalog.Read(current)!;
        var status = AppCatalog.EffectiveStatus(l, current);
        // The last approved version, to compare with, while something else waits or was refused.
        var previous = status == CatalogListingStatus.Listed ? null : AppCatalog.Read(l.Approved);
        return new CatalogReviewDto(a.Id, a.ClientId, s.Application, s.Publisher, a.TenantId, p.Domain, p.Verified, s.Description, s.Category, p.LogoUrl,
            s.HomepageUrl, s.PrivacyUrl, s.TermsUrl, s.Scopes, s.RedirectUris, l.SubmittedAt, status is { } st ? EnumConversions.ToUpperName(st) : null,
            l.ReviewReason, previous);
    }

    private async Task<CatalogListingDto> ListingDtoAsync(ClientApplication app, CatalogListing row, CancellationToken ct)
    {
        var status = AppCatalog.EffectiveStatus(row, await catalog.SnapshotAsync(app, row, ct));
        return new CatalogListingDto(app.Id, row.Listed, status is { } s ? EnumConversions.ToUpperName(s) : null, row.ReviewReason, row.Description, row.Category,
            row.HomepageUrl, row.PrivacyUrl, row.TermsUrl, row.SubmittedAt, row.ReviewedAt, AppCatalog.Visible(row));
    }

    private async Task<ClientApplication> OwnPublishableAsync(Guid applicationId, CancellationToken ct)
    {
        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == applicationId && a.TenantId == me.TenantId && a.DeletedAt == null && !a.ConformanceTestClient, ct)
            ?? throw AppException.NotFound("application_not_found");
        return app.MultiTenant && !app.FirstParty ? app : throw AppException.Unprocessable("app_not_multitenant");
    }

    private static int Compare(string name, Guid id, (string Name, Guid Id) after)
    {
        var byName = StringComparer.OrdinalIgnoreCase.Compare(name, after.Name);
        return byName != 0 ? byName : id.CompareTo(after.Id);
    }

    private static string CursorOf(string name, Guid id) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(id.ToString("N") + name)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static (string Name, Guid Id)? Cursor(string cursor)
    {
        try
        {
            var b64 = cursor.Replace('-', '+').Replace('_', '/');
            var text = Encoding.UTF8.GetString(Convert.FromBase64String(b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=')));
            return text.Length >= 32 && Guid.TryParseExact(text[..32], "N", out var id) ? (text[32..], id) : throw new FormatException();
        }
        catch (FormatException)
        {
            throw new ValidationFailedException([new FieldError("cursor", "cursor_invalid")]);
        }
    }
}
