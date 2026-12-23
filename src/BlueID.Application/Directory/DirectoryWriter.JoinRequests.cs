using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.61 (docs/00 D139): the group takes requests to join (or no longer does; waiting ones are still decided). The caller checks that the
    /// actor owns the group and may manage it.
    /// </summary>
    Task SetGroupJoinRequestsAsync(Guid tenantId, Guid groupId, bool enabled, Actor actor, CancellationToken ct);

    /// <summary>
    /// A member asks to join. Asking again while a request waits updates its reason; <c>Created</c> is false then. 404 <c>group_not_found</c> for every
    /// group that takes no requests (its existence is not told), 409 <c>member_exists</c>, 409 <c>group_join_refused</c> for a week after a refusal.
    /// </summary>
    Task<(GroupJoinRequest Request, bool Created)> RequestGroupJoinAsync(Guid tenantId, Guid groupId, Guid userId, string? reason, Actor actor, CancellationToken ct);

    /// <summary>Lets the person in (same transaction as the membership: no seat left = 409 and the request keeps waiting) or refuses, with an optional message.</summary>
    Task<GroupJoinRequest> DecideGroupJoinAsync(Guid tenantId, Guid groupId, Guid requestId, bool approve, string? message, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task SetGroupJoinRequestsAsync(Guid tenantId, Guid groupId, bool enabled, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (group.AcceptsJoinRequests == enabled)
        {
            return;
        }

        if (enabled && group.Visibility != GroupVisibility.Private)
        {
            // Anyone may walk into a public group.
            throw AppException.Unprocessable("group_join_requests_private_only");
        }

        await InTransactionAsync(async () =>
        {
            group.AcceptsJoinRequests = enabled;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "group.join_requests_changed", "group", groupId, new { enabled = !enabled }, new { enabled }), ct);
            return true;
        }, ct);
    }

    public async Task<(GroupJoinRequest Request, bool Created)> RequestGroupJoinAsync(Guid tenantId, Guid groupId, Guid userId, string? reason, Actor actor,
        CancellationToken ct)
    {
        var text = Infrastructure.Text.Identifiers.CleanText(reason ?? "");
        if (text.Length > 500)
        {
            throw new ValidationFailedException([new FieldError("reason", "group_join_text_too_long")]);
        }

        if (!await GroupJoinRequests.Open(db, tenantId).AnyAsync(g => g.Id == groupId, ct))
        {
            throw AppException.NotFound("group_not_found");
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            if (await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == groupId && m.MemberUserId == userId && m.DeletedAt == null, ct))
            {
                throw AppException.Conflict("member_exists");
            }

            var now = clock.GetUtcNow();
            var refusedSince = now - GroupJoinRequests.RefusalHolds;
            if (await db.GroupJoinRequests.IgnoreQueryFilters().AnyAsync(r => r.GroupId == groupId && r.UserId == userId && r.Status == GroupJoinRequestStatus.Denied &&
                    r.DecidedAt > refusedSince, ct))
            {
                throw AppException.Conflict("group_join_refused");
            }

            var row = await db.GroupJoinRequests.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.TenantId == tenantId && r.GroupId == groupId && r.UserId == userId &&
                r.Status == GroupJoinRequestStatus.Pending && r.DeletedAt == null, ct);
            // One that ran out counts as asked anew: the owners hear of it again.
            var created = row is null || row.RequestedAt <= now - GroupJoinRequests.ValidFor;
            if (row is null)
            {
                row = new GroupJoinRequest { TenantId = tenantId, GroupId = groupId, UserId = userId };
                db.GroupJoinRequests.Add(row);
            }

            if (created)
            {
                row.RequestedAt = now;
            }

            row.Reason = text.Length == 0 ? null : text;
            await SaveUniqueAsync(ct, ("ux_group_join_requests_pending", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "group.join_requested", "group", groupId, null, new { requestId = row.Id, userId }), ct);
            return (row, created);
        }, ct);
    }

    public async Task<GroupJoinRequest> DecideGroupJoinAsync(Guid tenantId, Guid groupId, Guid requestId, bool approve, string? message, Actor actor, CancellationToken ct)
    {
        var text = Infrastructure.Text.Identifiers.CleanText(message ?? "");
        if (text.Length > 500)
        {
            throw new ValidationFailedException([new FieldError("message", "group_join_text_too_long")]);
        }

        return await InTransactionAsync(async () =>
        {
            // Of two owners who decide at once, the second finds the request settled.
            await LockTenantAsync(tenantId, ct);
            var now = clock.GetUtcNow();
            var row = await db.GroupJoinRequests.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Id == requestId && r.GroupId == groupId && r.TenantId == tenantId && r.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("group_join_request_not_found");
            if (row.Status != GroupJoinRequestStatus.Pending)
            {
                throw AppException.Conflict("group_join_request_decided");
            }

            // The person left, is blocked, got in another way, or the request is too old.
            if (!await GroupJoinRequests.Waiting(db, now).AnyAsync(r => r.Id == requestId, ct))
            {
                throw AppException.NotFound("group_join_request_not_found");
            }

            if (approve)
            {
                await AddMemberAsync(tenantId, groupId, row.UserId, null, actor, ct);
            }

            row.Status = approve ? GroupJoinRequestStatus.Approved : GroupJoinRequestStatus.Denied;
            row.DecidedAt = now;
            row.DecidedBy = actor.UserId;
            row.DecisionMessage = text.Length == 0 ? null : text;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, approve ? "group.join_approved" : "group.join_denied", "group", groupId, null, new { requestId, userId = row.UserId }), ct);
            return row;
        }, ct);
    }
}
