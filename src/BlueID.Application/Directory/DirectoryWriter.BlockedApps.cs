using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.34 (B-29, docs/00 D74): blocks an application in the tenant (its own, or another publisher's multi-tenant one). Blocking an
    /// application already blocked updates the reason. First-party applications of the platform: 422 <c>app_not_blockable</c>.
    /// </summary>
    Task<BlockedApplication> BlockApplicationAsync(Guid tenantId, Guid applicationId, string? reason, Actor actor, CancellationToken ct);

    /// <summary>Unblocks: consents, assignments and pending consent requests apply again as they were. 404 <c>app_not_blocked</c>.</summary>
    Task UnblockApplicationAsync(Guid tenantId, Guid applicationId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<BlockedApplication> BlockApplicationAsync(Guid tenantId, Guid applicationId, string? reason, Actor actor, CancellationToken ct)
    {
        var text = reason is null ? null : Infrastructure.Text.Identifiers.CleanText(reason);
        if (text is { Length: > 500 })
        {
            throw new ValidationFailedException([new FieldError("reason", "app_block_reason_invalid")]);
        }

        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == applicationId && a.DeletedAt == null && (a.TenantId == tenantId || a.MultiTenant), ct)
            ?? throw AppException.NotFound("application_not_found");
        if (app.FirstParty)
        {
            throw AppException.Unprocessable("app_not_blockable");
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.BlockedApplications.IgnoreQueryFilters()
                .FirstOrDefaultAsync(b => b.TenantId == tenantId && b.ApplicationId == applicationId && b.DeletedAt == null, ct);
            var before = row is null ? null : new { row.Reason };
            if (row is null)
            {
                row = new BlockedApplication { TenantId = tenantId, ApplicationId = applicationId, BlockedAt = clock.GetUtcNow(), BlockedBy = actor.UserId };
                db.BlockedApplications.Add(row);
            }

            row.Reason = string.IsNullOrEmpty(text) ? null : text;
            await SaveUniqueAsync(ct, ("ux_blocked_applications_live", "app_block_conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "app.blocked" : "app.block_updated", "application", applicationId, before,
                new { row.Reason, app.ClientId }), ct);
            return row;
        }, ct);
    }

    public async Task UnblockApplicationAsync(Guid tenantId, Guid applicationId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var row = await db.BlockedApplications.IgnoreQueryFilters()
                .FirstOrDefaultAsync(b => b.TenantId == tenantId && b.ApplicationId == applicationId && b.DeletedAt == null, ct)
                ?? throw AppException.NotFound("app_not_blocked");
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.unblocked", "application", applicationId, new { row.Reason, row.BlockedAt }, null), ct);
            return true;
        }, ct);
}
