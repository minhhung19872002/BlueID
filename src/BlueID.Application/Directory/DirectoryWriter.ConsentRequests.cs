using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.33 (B-28, docs/00 D73): a person asks for an administrator's approval of an application. A pending request of the same
    /// person for the same application is updated (scopes joined, newer reason); <c>Created</c> is false then.
    /// </summary>
    Task<(ConsentRequest Request, bool Created)> RequestConsentAsync(Guid tenantId, Guid userId, Guid applicationId, IReadOnlyList<string> scopes, string reason,
        Actor actor, CancellationToken ct);

    /// <summary>
    /// Approves the application for the whole organisation with the request's scopes (joined to an existing administrator consent), and
    /// settles every pending request for that application whose scopes are now covered. Returns the requests settled.
    /// </summary>
    Task<IReadOnlyList<ConsentRequest>> ApproveConsentRequestAsync(Guid tenantId, Guid requestId, Actor actor, CancellationToken ct);

    /// <summary>Denies the application: every pending request for it in the tenant is denied with the reason. Returns the requests settled.</summary>
    Task<IReadOnlyList<ConsentRequest>> DenyConsentRequestAsync(Guid tenantId, Guid requestId, string? reason, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<(ConsentRequest Request, bool Created)> RequestConsentAsync(Guid tenantId, Guid userId, Guid applicationId, IReadOnlyList<string> scopes,
        string reason, Actor actor, CancellationToken ct)
    {
        var wanted = scopes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        if (wanted.Count == 0)
        {
            throw new ValidationFailedException([new FieldError("scopes", "scopes_required")]);
        }

        var text = Infrastructure.Text.Identifiers.CleanText(reason ?? "");
        if (text.Length is 0 or > 500)
        {
            throw new ValidationFailedException([new FieldError("reason", "consent_request_reason_invalid")]);
        }

        if (!await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == applicationId && a.DeletedAt == null && (a.TenantId == tenantId || a.MultiTenant), ct))
        {
            throw AppException.NotFound("application_not_found");
        }

        // Contract 1.34 (B-29): nothing is asked for an application the organisation blocked.
        if (await OAuth.BlockedApps.IsBlockedAsync(db, applicationId, tenantId, ct))
        {
            throw AppException.Conflict("app_blocked");
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.ConsentRequests.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.TenantId == tenantId && r.ApplicationId == applicationId &&
                r.RequestedBy == userId && r.Status == ConsentRequestStatus.Pending && r.DeletedAt == null, ct);
            var created = row is null;
            if (row is null)
            {
                row = new ConsentRequest
                {
                    TenantId = tenantId, ApplicationId = applicationId, RequestedBy = userId, Status = ConsentRequestStatus.Pending, RequestedAt = clock.GetUtcNow(),
                };
                db.ConsentRequests.Add(row);
            }
            else
            {
                wanted = wanted.Union(JsonSerializer.Deserialize<string[]>(row.Scopes) ?? [], StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            }

            row.Scopes = JsonSerializer.Serialize(wanted);
            row.Reason = text;
            await SaveUniqueAsync(ct, ("ux_consent_requests_pending", "consent_request_pending"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.consent_requested", "consent_request", row.Id, null, new { applicationId, scopes = wanted }), ct);
            return (row, created);
        }, ct);
    }

    public async Task<IReadOnlyList<ConsentRequest>> ApproveConsentRequestAsync(Guid tenantId, Guid requestId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var request = await PendingRequestAsync(tenantId, requestId, ct);
            var existing = await db.Consents.IgnoreQueryFilters().AsNoTracking()
                .Where(c => c.TenantId == tenantId && c.ApplicationId == request.ApplicationId && c.UserId == null && c.RevokedAt == null && c.DeletedAt == null)
                .Select(c => c.Scopes).FirstOrDefaultAsync(ct);
            var granted = new HashSet<string>(JsonSerializer.Deserialize<string[]>(request.Scopes) ?? [], StringComparer.Ordinal);
            granted.UnionWith(existing is null ? [] : JsonSerializer.Deserialize<string[]>(existing) ?? []);
            await GrantTenantConsentAsync(tenantId, request.ApplicationId, [.. granted], actor, ct);

            var settled = await SettleAsync(tenantId, request.ApplicationId, ConsentRequestStatus.Approved, null, actor,
                r => (JsonSerializer.Deserialize<string[]>(r.Scopes) ?? []).All(granted.Contains), ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.consent_request_approved", "consent_request", request.Id, null,
                new { request.ApplicationId, scopes = granted.Order(StringComparer.Ordinal), settled = settled.Count }), ct);
            return settled;
        }, ct);

    public async Task<IReadOnlyList<ConsentRequest>> DenyConsentRequestAsync(Guid tenantId, Guid requestId, string? reason, Actor actor, CancellationToken ct)
    {
        var text = reason is null ? null : Infrastructure.Text.Identifiers.CleanText(reason);
        if (text is { Length: > 500 })
        {
            throw new ValidationFailedException([new FieldError("reason", "consent_request_reason_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            var request = await PendingRequestAsync(tenantId, requestId, ct);
            var settled = await SettleAsync(tenantId, request.ApplicationId, ConsentRequestStatus.Denied, string.IsNullOrEmpty(text) ? null : text, actor, _ => true, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.consent_request_denied", "consent_request", request.Id, null,
                new { request.ApplicationId, settled = settled.Count }), ct);
            return settled;
        }, ct);
    }

    private async Task<ConsentRequest> PendingRequestAsync(Guid tenantId, Guid requestId, CancellationToken ct)
    {
        // Two administrators deciding at once: the second waits for the first and finds the request settled.
        var request = await db.ConsentRequests.FromSqlInterpolated(
                $"SELECT * FROM apps.consent_requests WHERE id = {requestId} AND tenant_id = {tenantId} AND deleted_at IS NULL FOR UPDATE")
            .IgnoreQueryFilters().FirstOrDefaultAsync(ct) ?? throw AppException.NotFound("consent_request_not_found");
        return request.Status == ConsentRequestStatus.Pending ? request : throw AppException.Conflict("consent_request_decided");
    }

    private async Task<List<ConsentRequest>> SettleAsync(Guid tenantId, Guid applicationId, ConsentRequestStatus status, string? reason, Actor actor,
        Func<ConsentRequest, bool> covered, CancellationToken ct)
    {
        var pending = await db.ConsentRequests.IgnoreQueryFilters()
            .Where(r => r.TenantId == tenantId && r.ApplicationId == applicationId && r.Status == ConsentRequestStatus.Pending && r.DeletedAt == null).ToListAsync(ct);
        var settled = pending.Where(covered).ToList();
        foreach (var r in settled)
        {
            r.Status = status;
            r.DecidedBy = actor.UserId;
            r.DecidedAt = clock.GetUtcNow();
            r.DecisionReason = reason;
        }

        await db.SaveChangesAsync(ct);
        return settled;
    }
}
