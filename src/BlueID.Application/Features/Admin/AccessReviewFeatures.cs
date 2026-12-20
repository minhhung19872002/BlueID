using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>docs/00 D103 (docs/13 row 18e): an access review with its progress.</summary>
public sealed record AccessReviewDto(Guid Id, string Name, string Kind, Guid? GroupId, string? GroupName, string Reviewers, IReadOnlyList<Guid> ReviewerIds,
    string DefaultDecision, DateTimeOffset CreatedAt, DateTimeOffset EndsAt, string Status, DateTimeOffset? CompletedAt, DateTimeOffset? AppliedAt, int Total,
    int Decided, int Denied, int Removed);

public sealed record AccessReviewItemDto(Guid Id, Guid UserId, string? UserPrincipalName, string? DisplayName, string? RoleCode, string? Decision,
    string? DecidedBy, DateTimeOffset? DecidedAt, string? Justification, string? Outcome);

public sealed record ListAccessReviews : IRequest<IReadOnlyList<AccessReviewDto>>;

public sealed record GetAccessReviewItems(Guid Id) : IRequest<IReadOnlyList<AccessReviewItemDto>>;

public sealed record StartAccessReview(string Name, string Kind, Guid? GroupId, string Reviewers, IReadOnlyList<Guid>? ReviewerIds, string DefaultDecision,
    int DurationDays) : IRequest<AccessReviewDto>;

public sealed record CompleteAccessReview(Guid Id) : IRequest<AccessReviewDto>;

public sealed record CancelAccessReview(Guid Id) : IRequest<Unit>;

/// <summary>One item the signed-in person may decide, with what a reviewer needs to know (last sign-in).</summary>
public sealed record MyAccessReviewItemDto(Guid ItemId, Guid ReviewId, string ReviewName, string Kind, string? GroupName, DateTimeOffset EndsAt, Guid UserId,
    string UserPrincipalName, string DisplayName, DateTimeOffset? LastSignInAt, string? RoleCode, string? Decision, string? Justification);

public sealed record GetMyAccessReviews : IRequest<IReadOnlyList<MyAccessReviewItemDto>>;

public sealed record DecideMyAccessReviewItem(Guid ItemId, string Decision, string? Justification) : IRequest<Unit>;

public sealed class AccessReviewHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, PermissionService permissions, SecurityNotices notices,
    TimeProvider clock)
    : IRequestHandler<ListAccessReviews, IReadOnlyList<AccessReviewDto>>, IRequestHandler<GetAccessReviewItems, IReadOnlyList<AccessReviewItemDto>>,
      IRequestHandler<StartAccessReview, AccessReviewDto>, IRequestHandler<CompleteAccessReview, AccessReviewDto>, IRequestHandler<CancelAccessReview, Unit>,
      IRequestHandler<GetMyAccessReviews, IReadOnlyList<MyAccessReviewItemDto>>, IRequestHandler<DecideMyAccessReviewItem, Unit>
{
    public async Task<IReadOnlyList<AccessReviewDto>> Handle(ListAccessReviews r, CancellationToken ct) => await DtosAsync(null, ct);

    public async Task<IReadOnlyList<AccessReviewItemDto>> Handle(GetAccessReviewItems r, CancellationToken ct)
    {
        if (!await db.AccessReviews.AnyAsync(x => x.Id == r.Id && x.TenantId == me.TenantId, ct))
        {
            throw AppException.NotFound("access_review_not_found");
        }

        return await (from i in db.AccessReviewItems.AsNoTracking()
                      join u in db.Users.IgnoreQueryFilters() on i.UserId equals u.Id into us
                      from u in us.DefaultIfEmpty()
                      join d in db.Users.IgnoreQueryFilters() on i.DecidedBy equals d.Id into ds
                      from d in ds.DefaultIfEmpty()
                      where i.ReviewId == r.Id && i.TenantId == me.TenantId
                      orderby u.UserPrincipalName, i.RoleCode
                      select new AccessReviewItemDto(i.Id, i.UserId, u != null ? u.UserPrincipalName : null, u != null ? u.DisplayName : null, i.RoleCode, i.Decision,
                          d != null ? d.UserPrincipalName : null, i.DecidedAt, i.Justification, i.Outcome)).ToListAsync(ct);
    }

    public async Task<AccessReviewDto> Handle(StartAccessReview r, CancellationToken ct)
    {
        // Policies.write starts reviews; carrying them out removes members or roles, so the author must also be allowed to do that by hand.
        var mine = await permissions.TenantWideAsync(me.UserId, ct);
        if (!mine.Contains(r.Kind switch
            {
                AccessReviewRules.AdminRoles => Permissions.RolesWrite,
                AccessReviewRules.Guests => Permissions.UsersWrite,
                _ => Permissions.GroupsWrite,
            }))
        {
            throw AppException.Forbidden("access_review_permission");
        }

        var review = await writer.StartAccessReviewAsync(me.TenantId,
            new AccessReviewInput(r.Name, r.Kind, r.GroupId, r.Reviewers, r.ReviewerIds, r.DefaultDecision, r.DurationDays), me.Actor, ct);
        await notices.AccessReviewStartedAsync(review, await ReviewersAsync(review, ct), ct);
        return (await DtosAsync(review.Id, ct))[0];
    }

    public async Task<AccessReviewDto> Handle(CompleteAccessReview r, CancellationToken ct)
    {
        await writer.CompleteAccessReviewAsync(me.TenantId, r.Id, me.Actor, ct);
        return (await DtosAsync(r.Id, ct))[0];
    }

    public async Task<Unit> Handle(CancelAccessReview r, CancellationToken ct)
    {
        await writer.CancelAccessReviewAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<MyAccessReviewItemDto>> Handle(GetMyAccessReviews r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var reviews = await db.AccessReviews.AsNoTracking().Where(x => x.TenantId == me.TenantId && x.Status == "ACTIVE" && x.EndsAt > now).ToListAsync(ct);
        var result = new List<MyAccessReviewItemDto>();
        foreach (var review in reviews)
        {
            var groupName = review.GroupId is { } g ? await db.Groups.IgnoreQueryFilters().Where(x => x.Id == g).Select(x => x.DisplayName).FirstOrDefaultAsync(ct) : null;
            var owners = review.GroupId is { } og
                ? await db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == og && o.DeletedAt == null).Select(o => o.UserId).ToListAsync(ct)
                : [];
            var items = await (from i in db.AccessReviewItems.AsNoTracking()
                               join u in db.Users.IgnoreQueryFilters() on i.UserId equals u.Id
                               where i.ReviewId == review.Id
                               orderby u.UserPrincipalName, i.RoleCode
                               select new { i, u.UserPrincipalName, u.DisplayName, u.LastSignInAt, u.ManagerId }).ToListAsync(ct);
            result.AddRange(items.Where(x => AccessReviewRules.MayReview(review, x.i.UserId, me.UserId, owners, x.ManagerId))
                .Select(x => new MyAccessReviewItemDto(x.i.Id, review.Id, review.Name, review.Kind, groupName, review.EndsAt, x.i.UserId, x.UserPrincipalName,
                    x.DisplayName, x.LastSignInAt, x.i.RoleCode, x.i.Decision, x.i.Justification)));
        }

        return result;
    }

    public async Task<Unit> Handle(DecideMyAccessReviewItem r, CancellationToken ct)
    {
        await writer.DecideAccessReviewItemAsync(me.TenantId, r.ItemId, me.UserId, r.Decision, r.Justification, me.Actor, ct);
        return Unit.Value;
    }

    /// <summary>Who decides something in this review, for the start mail.</summary>
    private async Task<IReadOnlyCollection<Guid>> ReviewersAsync(AccessReview review, CancellationToken ct)
    {
        var subjects = await db.AccessReviewItems.IgnoreQueryFilters().Where(i => i.ReviewId == review.Id).Select(i => i.UserId).Distinct().ToListAsync(ct);
        return review.Reviewers switch
        {
            AccessReviewRules.Selected => review.ReviewerIds,
            AccessReviewRules.Self => subjects,
            AccessReviewRules.Owners => await db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == review.GroupId && o.DeletedAt == null)
                .Select(o => o.UserId).Distinct().ToListAsync(ct),
            _ => (await db.Users.IgnoreQueryFilters().Where(u => subjects.Contains(u.Id) && u.ManagerId != null).Select(u => u.ManagerId!.Value).Distinct().ToListAsync(ct))
                .Concat(review.ReviewerIds).Distinct().ToList(),
        };
    }

    private async Task<List<AccessReviewDto>> DtosAsync(Guid? id, CancellationToken ct)
    {
        var reviews = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking()
            .Where(x => x.TenantId == me.TenantId && x.DeletedAt == null && (id == null || x.Id == id))
            .OrderByDescending(x => x.CreatedAt).Take(200).ToListAsync(ct);
        var ids = reviews.Select(x => x.Id).ToList();
        var counts = await db.AccessReviewItems.IgnoreQueryFilters().Where(i => ids.Contains(i.ReviewId) && i.DeletedAt == null).GroupBy(i => i.ReviewId)
            .Select(g => new
            {
                g.Key, Total = g.Count(), Decided = g.Count(i => i.Decision != null), Denied = g.Count(i => i.Decision == "DENY"), Removed = g.Count(i => i.Outcome == "REMOVED"),
            }).ToDictionaryAsync(x => x.Key, ct);
        var groupIds = reviews.Where(x => x.GroupId != null).Select(x => x.GroupId!.Value).ToList();
        var groups = await db.Groups.IgnoreQueryFilters().Where(g => groupIds.Contains(g.Id)).ToDictionaryAsync(g => g.Id, g => g.DisplayName, ct);
        return reviews.Select(x =>
        {
            var c = counts.GetValueOrDefault(x.Id);
            return new AccessReviewDto(x.Id, x.Name, x.Kind, x.GroupId, x.GroupId is { } g ? groups.GetValueOrDefault(g) : null, x.Reviewers, x.ReviewerIds,
                x.DefaultDecision, x.CreatedAt, x.EndsAt, x.Status, x.CompletedAt, x.AppliedAt, c?.Total ?? 0, c?.Decided ?? 0, c?.Denied ?? 0, c?.Removed ?? 0);
        }).ToList();
    }
}
