using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Contract 1.47 (B-39, docs/00 D125): whether platform operators need the organisation's approval for a support session.</summary>
    Task<bool> SetSupportApprovalAsync(Guid tenantId, bool approvalRequired, Actor actor, CancellationToken ct);

    /// <summary>An operator's request to the organisation; it ends by itself after <see cref="DirectoryWriter.SupportRequestLifetime"/>.</summary>
    Task<SupportRequest> RequestSupportAsync(Guid tenantId, Guid userId, Guid operatorId, string operatorName, string reason, int minutes, Actor actor, CancellationToken ct);

    /// <summary>The organisation's answer; only a waiting request that has not run out.</summary>
    Task<SupportRequest> DecideSupportRequestAsync(Guid tenantId, Guid requestId, bool approve, Actor actor, CancellationToken ct);

    /// <summary>The operator who asked starts the approved session, once, before the request runs out.</summary>
    Task<(SupportGrant Grant, string Ticket)> StartApprovedSupportAsync(Guid tenantId, Guid requestId, Guid operatorId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public static readonly TimeSpan SupportRequestLifetime = TimeSpan.FromHours(12);

    public async Task<bool> SetSupportApprovalAsync(Guid tenantId, bool approvalRequired, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
            if (tenant.SupportApprovalRequired != approvalRequired)
            {
                tenant.SupportApprovalRequired = approvalRequired;
                await db.SaveChangesAsync(ct);
                await audit.WriteAsync(Audit(actor, tenantId, "policy.support_access_changed", "tenant", tenantId, new { approvalRequired = !approvalRequired },
                    new { approvalRequired }), ct);
            }

            return approvalRequired;
        }, ct);

    public async Task<SupportRequest> RequestSupportAsync(Guid tenantId, Guid userId, Guid operatorId, string operatorName, string reason, int minutes, Actor actor,
        CancellationToken ct)
    {
        var (tenant, user, cleanReason) = await CheckSupportAsync(tenantId, userId, reason, minutes, ct);
        var now = clock.GetUtcNow();
        var request = new SupportRequest
        {
            TenantId = tenantId, UserId = user.Id, OperatorId = operatorId, OperatorName = operatorName, Reason = cleanReason, Minutes = minutes,
            RequestedAt = now, ExpiresAt = now + SupportRequestLifetime,
        };
        return await InTransactionAsync(async () =>
        {
            db.SupportRequests.Add(request);
            await db.SaveChangesAsync(ct);
            await AuditSupportAsync("support.requested", request, tenant.Slug, user.UserPrincipalName, actor, ct);
            return request;
        }, ct);
    }

    public async Task<SupportRequest> DecideSupportRequestAsync(Guid tenantId, Guid requestId, bool approve, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var request = await LockSupportRequestAsync(tenantId, requestId, ct);
            if (request.Status != SupportRequestStatus.Pending)
            {
                throw AppException.Conflict("support_request_decided");
            }

            request.Status = approve ? SupportRequestStatus.Approved : SupportRequestStatus.Denied;
            request.DecidedBy = actor.UserId;
            request.DecidedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await AuditSupportAsync(approve ? "support.request_approved" : "support.request_denied", request, null, null, actor, ct);
            return request;
        }, ct);

    public async Task<(SupportGrant Grant, string Ticket)> StartApprovedSupportAsync(Guid tenantId, Guid requestId, Guid operatorId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var request = await LockSupportRequestAsync(tenantId, requestId, ct);
            // Another operator's request is not theirs to use: the organisation approved this person.
            if (request.OperatorId != operatorId)
            {
                throw AppException.NotFound("support_request_not_found");
            }

            if (request.Status != SupportRequestStatus.Approved || request.StartedAt is not null)
            {
                throw AppException.Conflict(request.StartedAt is null ? "support_request_not_approved" : "support_request_used");
            }

            request.StartedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            return await GrantSupportAsync(tenantId, request.UserId, operatorId, request.OperatorName, request.Reason, request.Minutes, actor, ct, request.Id);
        }, ct);

    /// <summary>The live request, locked: two administrators, or two starts, one after the other. One that ran out is gone.</summary>
    private async Task<SupportRequest> LockSupportRequestAsync(Guid tenantId, Guid requestId, CancellationToken ct)
    {
        var request = await db.SupportRequests.FromSqlInterpolated(
                $"SELECT * FROM auth.support_requests WHERE id = {requestId} AND tenant_id = {tenantId} AND deleted_at IS NULL FOR UPDATE")
            .IgnoreQueryFilters().FirstOrDefaultAsync(ct) ?? throw AppException.NotFound("support_request_not_found");
        return request.ExpiresAt > clock.GetUtcNow() ? request : throw AppException.Conflict("support_request_expired");
    }

    /// <summary>Both trails: the organisation's and the platform's.</summary>
    private async Task AuditSupportAsync(string action, SupportRequest r, string? slug, string? upn, Actor actor, CancellationToken ct)
    {
        slug ??= await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == r.TenantId).Select(t => t.Slug).FirstAsync(ct);
        upn ??= await db.Users.IgnoreQueryFilters().Where(u => u.Id == r.UserId).Select(u => u.UserPrincipalName).FirstOrDefaultAsync(ct);
        await audit.WriteAsync(Audit(actor, r.TenantId, action, "support_request", r.Id, null,
            new { user = upn, operatorName = r.OperatorName, reason = r.Reason, minutes = r.Minutes }), ct);
        var platform = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).FirstAsync(ct);
        await audit.WriteAsync(Audit(actor, platform, action, "support_request", r.Id, null,
            new { tenant = slug, user = upn, operatorName = r.OperatorName, reason = r.Reason, minutes = r.Minutes }), ct);
    }
}
