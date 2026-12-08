using BlueID.Application.Apps;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>The listing fields a publisher sends (contract 1.35).</summary>
public sealed record CatalogListingInput(bool Listed, string? Description, string? Category, string? HomepageUrl, string? PrivacyUrl, string? TermsUrl);

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.35 (B-30, docs/00 D75): the publisher's tenant lists (or withdraws) its multi-tenant application. Listing it, or changing a listed one,
    /// sends it to the platform operators' review; the approved version stays visible meanwhile. 422 <c>app_not_multitenant</c>.
    /// </summary>
    Task<CatalogListing> SaveCatalogListingAsync(Guid tenantId, Guid applicationId, CatalogListingInput input, Actor actor, CancellationToken ct);

    /// <summary>
    /// A platform operator approves (the current snapshot becomes the approved one) or rejects (reason required) a listing waiting for review.
    /// <paramref name="current"/> is the application's snapshot now (<see cref="AppCatalog.SnapshotAsync"/>). 404 <c>catalog_review_not_found</c>,
    /// 409 <c>catalog_review_decided</c>.
    /// </summary>
    Task<CatalogListing> DecideCatalogListingAsync(Guid applicationId, bool approve, string? reason, Func<CatalogListing, Task<string>> current, Actor actor,
        CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<CatalogListing> SaveCatalogListingAsync(Guid tenantId, Guid applicationId, CatalogListingInput input, Actor actor, CancellationToken ct)
    {
        await PublishableAsync(tenantId, applicationId, ct);
        var description = input.Description is null ? null : Infrastructure.Text.Identifiers.CleanText(input.Description);
        var category = input.Category?.Trim().ToUpperInvariant();
        var homepage = Url(input.HomepageUrl, "homepageUrl");
        var privacy = Url(input.PrivacyUrl, "privacyUrl");
        var terms = Url(input.TermsUrl, "termsUrl");
        if (description is { Length: > 1000 } || (input.Listed && string.IsNullOrEmpty(description)))
        {
            throw new ValidationFailedException([new FieldError("description", "listing_description_invalid")]);
        }

        if (input.Listed && homepage is null)
        {
            throw new ValidationFailedException([new FieldError("homepageUrl", "listing_url_invalid")]);
        }

        if ((input.Listed || category is not null) && (category is null || !AppCatalog.Categories.Contains(category, StringComparer.Ordinal)))
        {
            throw AppException.Unprocessable("category_invalid");
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.CatalogListings.IgnoreQueryFilters().FirstOrDefaultAsync(l => l.ApplicationId == applicationId && l.DeletedAt == null, ct);
            var before = row is null ? null : new { row.Listed, row.Description, row.Category, row.HomepageUrl, row.PrivacyUrl, row.TermsUrl, Status = row.Status };
            if (row is null)
            {
                row = new CatalogListing { TenantId = tenantId, ApplicationId = applicationId };
                db.CatalogListings.Add(row);
            }

            var changed = row.Description != description || row.Category != category || row.HomepageUrl != homepage || row.PrivacyUrl != privacy ||
                          row.TermsUrl != terms;
            row.Description = description;
            row.Category = category;
            row.HomepageUrl = homepage;
            row.PrivacyUrl = privacy;
            row.TermsUrl = terms;
            if (!input.Listed)
            {
                // Withdrawn: out of the catalog and of the review queue; listing it again is reviewed again.
                row.Listed = false;
                row.Status = null;
            }
            else if (!row.Listed || changed || row.Status is null or CatalogListingStatus.Rejected)
            {
                row.Listed = true;
                row.Status = CatalogListingStatus.PendingReview;
                row.SubmittedAt = clock.GetUtcNow();
                row.ReviewReason = null;
            }

            await SaveUniqueAsync(ct, ("ux_catalog_listings_app", "catalog_listing_conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.catalog_listing_saved", "application", applicationId, before,
                new { row.Listed, row.Description, row.Category, row.HomepageUrl, row.PrivacyUrl, row.TermsUrl, row.Status }), ct);
            return row;
        }, ct);
    }

    public async Task<CatalogListing> DecideCatalogListingAsync(Guid applicationId, bool approve, string? reason, Func<CatalogListing, Task<string>> current,
        Actor actor, CancellationToken ct)
    {
        var text = reason is null ? null : Infrastructure.Text.Identifiers.CleanText(reason);
        if (!approve && text is null or { Length: 0 or > 500 })
        {
            throw new ValidationFailedException([new FieldError("reason", "catalog_review_reason_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            // Two operators deciding at once: the second waits for the first and finds it decided.
            var row = await db.CatalogListings.FromSqlInterpolated(
                    $"SELECT * FROM apps.catalog_listings WHERE application_id = {applicationId} AND deleted_at IS NULL FOR UPDATE")
                .IgnoreQueryFilters().FirstOrDefaultAsync(ct);
            var app = row is null ? null : await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(a => a.Id == applicationId && a.DeletedAt == null, ct);
            if (row is null || app is null || !row.Listed)
            {
                throw AppException.NotFound("catalog_review_not_found");
            }

            var snapshot = await current(row);
            if (AppCatalog.EffectiveStatus(row, snapshot) != CatalogListingStatus.PendingReview)
            {
                throw AppException.Conflict("catalog_review_decided");
            }

            row.Status = approve ? CatalogListingStatus.Listed : CatalogListingStatus.Rejected;
            row.ReviewedAt = clock.GetUtcNow();
            row.ReviewedBy = actor.UserId;
            row.ReviewReason = approve ? null : text;
            if (approve)
            {
                row.Approved = snapshot;
            }

            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, row.TenantId, approve ? "app.catalog_listing_approved" : "app.catalog_listing_rejected", "application",
                applicationId, null, new { app.ClientId, row.ReviewReason }), ct);
            return row;
        }, ct);
    }

    /// <summary>The tenant's own multi-tenant, third-party application (404 for anything else it cannot see, 422 when not multi-tenant).</summary>
    private async Task PublishableAsync(Guid tenantId, Guid applicationId, CancellationToken ct)
    {
        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == applicationId && a.TenantId == tenantId && a.DeletedAt == null && !a.ConformanceTestClient, ct)
            ?? throw AppException.NotFound("application_not_found");
        if (!app.MultiTenant || app.FirstParty)
        {
            throw AppException.Unprocessable("app_not_multitenant");
        }
    }

    private static string? Url(string? value, string field)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = value.Trim();
        return text.Length <= 2000 && Uri.TryCreate(text, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(u.UserInfo)
            ? text
            : throw new ValidationFailedException([new FieldError(field, "listing_url_invalid")]);
    }
}
