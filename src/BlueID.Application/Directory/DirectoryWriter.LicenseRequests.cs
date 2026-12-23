using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.46 (B-38, docs/00 D124): a member asks for a licence of a SKU the organisation has a live subscription of and they do not
    /// hold. Asking again while a request waits updates its reason; <c>Created</c> is false then.
    /// </summary>
    Task<(LicenseRequest Request, bool Created)> RequestLicenseAsync(Guid tenantId, Guid userId, string sku, string? reason, Actor actor, CancellationToken ct);

    /// <summary>
    /// Approves (assigns the licence directly, in the same transaction: no seat left = 409 and the request keeps waiting) or denies a request,
    /// with an optional message to the person. Someone who got the licence another way meanwhile is approved without a second assignment.
    /// </summary>
    Task<LicenseRequest> DecideLicenseRequestAsync(Guid tenantId, Guid requestId, bool approve, string? message, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<(LicenseRequest Request, bool Created)> RequestLicenseAsync(Guid tenantId, Guid userId, string sku, string? reason, Actor actor, CancellationToken ct)
    {
        var text = Infrastructure.Text.Identifiers.CleanText(reason ?? "");
        if (text.Length is 0 or > 500)
        {
            throw new ValidationFailedException([new FieldError("reason", "license_request_reason_invalid")]);
        }

        var user = await FindUserAsync(tenantId, userId, ct);
        if (user.AccountType != AccountType.Member || await licensing.SeatsBoughtAsync(tenantId, sku, clock.GetUtcNow(), ct) == 0)
        {
            throw AppException.Unprocessable("license_not_requestable");
        }

        if ((await licensing.EffectiveAsync([userId], ct))[userId].Contains(sku))
        {
            throw AppException.Conflict("license_already_assigned");
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.LicenseRequests.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.TenantId == tenantId && r.UserId == userId && r.ProductSku == sku &&
                r.Status == LicenseRequestStatus.Pending && r.DeletedAt == null, ct);
            var created = row is null;
            if (row is null)
            {
                row = new LicenseRequest { TenantId = tenantId, UserId = userId, ProductSku = sku, RequestedAt = clock.GetUtcNow() };
                db.LicenseRequests.Add(row);
            }

            row.Reason = text;
            await SaveUniqueAsync(ct, ("ux_license_requests_pending", "license_request_pending"));
            await audit.WriteAsync(Audit(actor, tenantId, "license.requested", "user", userId, null, new { requestId = row.Id, sku }), ct);
            return (row, created);
        }, ct);
    }

    public async Task<LicenseRequest> DecideLicenseRequestAsync(Guid tenantId, Guid requestId, bool approve, string? message, Actor actor, CancellationToken ct)
    {
        var text = Infrastructure.Text.Identifiers.CleanText(message ?? "");
        if (text.Length > 500)
        {
            throw new ValidationFailedException([new FieldError("message", "license_request_message_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            // Licence changes of a tenant are serialised: two administrators deciding at once, the second finds the request settled.
            await LockTenantAsync(tenantId, ct);
            var row = await db.LicenseRequests.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Id == requestId && r.TenantId == tenantId && r.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("license_request_not_found");
            if (row.Status != LicenseRequestStatus.Pending)
            {
                throw AppException.Conflict("license_request_decided");
            }

            await FindUserAsync(tenantId, row.UserId, ct);
            if (approve && !(await licensing.EffectiveAsync([row.UserId], ct))[row.UserId].Contains(row.ProductSku))
            {
                await AssignLicenseAsync(tenantId, row.UserId, null, row.ProductSku, actor, ct, "request");
            }

            row.Status = approve ? LicenseRequestStatus.Approved : LicenseRequestStatus.Denied;
            row.DecidedAt = clock.GetUtcNow();
            row.DecidedBy = actor.UserId;
            row.DecisionMessage = text.Length == 0 ? null : text;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, approve ? "license.request_approved" : "license.request_denied", "user", row.UserId, null,
                new { requestId = row.Id, sku = row.ProductSku }), ct);
            return row;
        }, ct);
    }
}
