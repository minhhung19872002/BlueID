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

    /// <summary>
    /// Contract 1.57 (B-49, docs/00 D135): the organisation's own way to ask for licences. The message is required while it is on; requests that wait
    /// are decided as before.
    /// </summary>
    Task<LicenseRequestPolicy> SetLicenseRequestPolicyAsync(Guid tenantId, bool ownProcess, string? message, string? url, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<LicenseRequestPolicy> SetLicenseRequestPolicyAsync(Guid tenantId, bool ownProcess, string? message, string? url, Actor actor, CancellationToken ct)
    {
        var errors = new List<FieldError>();
        // Line breaks stay (CleanText alone would join the lines).
        var text = string.Join('\n', (message ?? "").ReplaceLineEndings("\n").Split('\n').Select(Infrastructure.Text.Identifiers.CleanText)).Trim();
        if (text.Length > 1000 || (ownProcess && text.Length == 0))
        {
            errors.Add(new FieldError("message", "license_request_policy_message_invalid"));
        }

        var link = string.IsNullOrWhiteSpace(url) ? null : url.Trim();
        if (link is not null && (link.Length > 2048 || !Uri.TryCreate(link, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(u.UserInfo)))
        {
            errors.Add(new FieldError("url", "license_request_policy_url_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await db.LicenseRequestPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.OwnProcess, row.Message, row.Url };
            if (row is null)
            {
                row = new LicenseRequestPolicy { TenantId = tenantId };
                db.LicenseRequestPolicies.Add(row);
            }

            (row.OwnProcess, row.Message, row.Url) = (ownProcess, text.Length == 0 ? null : text, link);
            await SaveUniqueAsync(ct, ("ux_license_request_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.license_requests_changed", "license_request_policy", row.Id, before,
                new { row.OwnProcess, row.Message, row.Url }), ct);
            return row;
        }, ct);
    }

    public async Task<(LicenseRequest Request, bool Created)> RequestLicenseAsync(Guid tenantId, Guid userId, string sku, string? reason, Actor actor, CancellationToken ct)
    {
        var text = Infrastructure.Text.Identifiers.CleanText(reason ?? "");
        if (text.Length is 0 or > 500)
        {
            throw new ValidationFailedException([new FieldError("reason", "license_request_reason_invalid")]);
        }

        if (await db.LicenseRequestPolicies.IgnoreQueryFilters().AnyAsync(p => p.TenantId == tenantId && p.DeletedAt == null && p.OwnProcess, ct))
        {
            throw AppException.Unprocessable("license_requests_own_process");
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
