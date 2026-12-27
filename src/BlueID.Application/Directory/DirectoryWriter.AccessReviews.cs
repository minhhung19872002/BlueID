using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>What an administrator asks for when starting an access review (docs/00 D103).</summary>
public sealed record AccessReviewInput(string Name, string Kind, Guid? GroupId, string Reviewers, IReadOnlyList<Guid>? ReviewerIds, string DefaultDecision, int DurationDays,
    int? RepeatMonths = null);

/// <summary>docs/00 D103: who may decide an item. One rule for the writer (decisions) and the queries (what a reviewer sees).</summary>
public static class AccessReviewRules
{
    public const string GroupMembers = "GROUP_MEMBERS";
    public const string AdminRoles = "ADMIN_ROLES";
    /// <summary>Contract 1.41 (docs/00 D106, docs/13 row 15e): every enabled guest account of the tenant; a removal disables the account.</summary>
    public const string Guests = "GUESTS";
    public const string Owners = "OWNERS";
    public const string Managers = "MANAGERS";
    public const string Selected = "SELECTED";
    public const string Self = "SELF";
    public const int MaxItems = 5000;
    public const int MaxReviewers = 20;

    /// <summary>
    /// Contract 1.60 (docs/00 D138): how often a review may repeat. A round must end before the next one starts, whatever the month: at most 28
    /// days for each month between them.
    /// </summary>
    public static bool RepeatFits(int? months, int durationDays) => months is null || (months is 1 or 3 or 6 or 12 && durationDays <= months * 28);

    /// <summary>Who decides something in this review, for the start mail.</summary>
    public static async Task<IReadOnlyCollection<Guid>> ReviewersAsync(BlueIdDbContext db, AccessReview review, CancellationToken ct)
    {
        var subjects = await db.AccessReviewItems.IgnoreQueryFilters().Where(i => i.ReviewId == review.Id).Select(i => i.UserId).Distinct().ToListAsync(ct);
        return review.Reviewers switch
        {
            Selected => review.ReviewerIds,
            Self => subjects,
            Owners => await db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == review.GroupId && o.DeletedAt == null)
                .Select(o => o.UserId).Distinct().ToListAsync(ct),
            _ => (await db.Users.IgnoreQueryFilters().Where(u => subjects.Contains(u.Id) && u.ManagerId != null).Select(u => u.ManagerId!.Value).Distinct().ToListAsync(ct))
                .Concat(review.ReviewerIds).Distinct().ToList(),
        };
    }

    /// <summary>
    /// Owners, selected people and managers never decide about their own access (only a SELF review asks people about themselves). A person
    /// without a manager is reviewed by the fallback (selected) reviewers of a MANAGERS review.
    /// </summary>
    public static bool MayReview(AccessReview review, Guid subjectId, Guid reviewerId, IReadOnlyCollection<Guid> groupOwners, Guid? subjectManager) =>
        review.Reviewers switch
        {
            Self => reviewerId == subjectId,
            _ when reviewerId == subjectId => false,
            Owners => groupOwners.Contains(reviewerId),
            Selected => review.ReviewerIds.Contains(reviewerId),
            Managers => subjectManager is { } m ? m == reviewerId : review.ReviewerIds.Contains(reviewerId),
            _ => false,
        };
}

public partial interface IDirectoryWriter
{
    /// <summary>docs/00 D103: starts an access review; the items are the direct members / permanent admin roles at this moment.</summary>
    Task<AccessReview> StartAccessReviewAsync(Guid tenantId, AccessReviewInput input, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D103: a reviewer approves or denies one item of an active review (changing their mind is allowed until it ends).</summary>
    Task DecideAccessReviewItemAsync(Guid tenantId, Guid itemId, Guid reviewerId, string decision, string? justification, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D103: ends an active review now and carries out its decisions.</summary>
    Task CompleteAccessReviewAsync(Guid tenantId, Guid reviewId, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D103: stops an active review without changing anyone's access.</summary>
    Task CancelAccessReviewAsync(Guid tenantId, Guid reviewId, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D103: completes reviews whose time is over and finishes applying any interrupted one (background monitor; tests call it).</summary>
    Task<int> RunDueAccessReviewsAsync(CancellationToken ct);

    /// <summary>
    /// Contract 1.60 (docs/00 D138): starts the next round of every repeating review whose time has come, with the people it finds then. A round that
    /// cannot start is left out and says why (<see cref="AccessReview.RepeatProblem"/>). Returns the rounds started (the caller tells the reviewers).
    /// </summary>
    Task<IReadOnlyList<AccessReview>> RepeatAccessReviewsAsync(CancellationToken ct);

    /// <summary>Contract 1.60: no further rounds; a round in progress carries on. 409 <c>access_review_not_repeating</c>.</summary>
    Task StopRepeatingAccessReviewAsync(Guid tenantId, Guid reviewId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<AccessReview> StartAccessReviewAsync(Guid tenantId, AccessReviewInput input, Actor actor, CancellationToken ct)
    {
        var name = Infrastructure.Text.Identifiers.CleanText(input.Name ?? "");
        var errors = new List<FieldError>();
        if (name.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "access_review_name_invalid"));
        }

        if (input.Kind is not (AccessReviewRules.GroupMembers or AccessReviewRules.AdminRoles or AccessReviewRules.Guests))
        {
            errors.Add(new FieldError("kind", "access_review_kind_invalid"));
        }

        var reviewerIds = (input.ReviewerIds ?? []).Distinct().ToList();
        if (input.Reviewers is not (AccessReviewRules.Owners or AccessReviewRules.Managers or AccessReviewRules.Selected or AccessReviewRules.Self) ||
            (input.Reviewers == AccessReviewRules.Owners && input.Kind != AccessReviewRules.GroupMembers) ||
            (input.Reviewers == AccessReviewRules.Selected && reviewerIds.Count == 0) || reviewerIds.Count > AccessReviewRules.MaxReviewers ||
            (input.Reviewers is AccessReviewRules.Owners or AccessReviewRules.Self && reviewerIds.Count > 0))
        {
            errors.Add(new FieldError("reviewers", "access_review_reviewers_invalid"));
        }

        if (input.DefaultDecision is not ("KEEP" or "REMOVE"))
        {
            errors.Add(new FieldError("defaultDecision", "access_review_default_invalid"));
        }

        if (input.DurationDays is < 1 or > 180)
        {
            errors.Add(new FieldError("durationDays", "access_review_duration_invalid"));
        }
        else if (!AccessReviewRules.RepeatFits(input.RepeatMonths, input.DurationDays))
        {
            errors.Add(new FieldError("repeatMonths", "access_review_repeat_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        // Reviewers must be people of this tenant who can sign in to decide.
        var activeReviewers = await db.Users.IgnoreQueryFilters().CountAsync(u => reviewerIds.Contains(u.Id) && u.TenantId == tenantId && u.DeletedAt == null &&
                                                                                 u.Status == UserStatus.Active && u.AccountType != AccountType.Resource && u.AccountType != AccountType.Partner, ct);
        if (activeReviewers != reviewerIds.Count)
        {
            throw new ValidationFailedException([new FieldError("reviewerIds", "access_review_reviewers_invalid")]);
        }

        var items = new List<AccessReviewItem>();
        if (input.Kind == AccessReviewRules.GroupMembers)
        {
            var group = await FindGroupAsync(tenantId, input.GroupId ?? throw new ValidationFailedException([new FieldError("groupId", "access_review_group_invalid")]), ct);
            if (group.Membership == GroupMembership.Dynamic || group.Source is UserSource.Scim or UserSource.LdapSync)
            {
                // Rules or the source directory decide those memberships, not a reviewer.
                throw new ValidationFailedException([new FieldError("groupId", "access_review_group_invalid")]);
            }

            items = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == group.Id && m.MemberUserId != null && m.DeletedAt == null)
                .Select(m => new AccessReviewItem { TenantId = tenantId, UserId = m.MemberUserId!.Value }).Distinct().ToListAsync(ct);
        }
        else if (input.Kind == AccessReviewRules.Guests)
        {
            items = await db.Users.IgnoreQueryFilters()
                .Where(u => u.TenantId == tenantId && u.AccountType == AccountType.Guest && u.Status == UserStatus.Active && u.DeletedAt == null)
                .Select(u => new AccessReviewItem { TenantId = tenantId, UserId = u.Id }).ToListAsync(ct);
        }
        else
        {
            items = await db.AdminRoleAssignments.IgnoreQueryFilters()
                .Where(a => a.TenantId == tenantId && a.UserId != null && a.GroupId == null && a.ExpiresAt == null && a.DeletedAt == null)
                .Select(a => new AccessReviewItem { TenantId = tenantId, UserId = a.UserId!.Value, AssignmentId = a.Id, RoleCode = a.RoleCode }).ToListAsync(ct);
        }

        if (items.Count is 0 or > AccessReviewRules.MaxItems)
        {
            throw new ValidationFailedException([new FieldError("kind", "access_review_empty")]);
        }

        return await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            var review = new AccessReview
            {
                TenantId = tenantId, Name = name, Kind = input.Kind, GroupId = input.Kind == AccessReviewRules.GroupMembers ? input.GroupId : null,
                Reviewers = input.Reviewers, ReviewerIds = reviewerIds, DefaultDecision = input.DefaultDecision, EndsAt = now.AddDays(input.DurationDays),
                RepeatMonths = input.RepeatMonths, NextStartAt = input.RepeatMonths is { } months ? now.AddMonths(months) : null, CreatedBy = actor.UserId,
            };
            db.AccessReviews.Add(review);
            foreach (var item in items)
            {
                item.ReviewId = review.Id;
            }

            db.AccessReviewItems.AddRange(items);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "access_review.started", "access_review", review.Id, null,
                new { review.Name, review.Kind, review.GroupId, review.Reviewers, review.ReviewerIds, review.DefaultDecision, review.EndsAt, review.RepeatMonths, items = items.Count }), ct);
            return review;
        }, ct);
    }

    public async Task DecideAccessReviewItemAsync(Guid tenantId, Guid itemId, Guid reviewerId, string decision, string? justification, Actor actor,
        CancellationToken ct)
    {
        var item = await db.AccessReviewItems.IgnoreQueryFilters().FirstOrDefaultAsync(i => i.Id == itemId && i.TenantId == tenantId && i.DeletedAt == null, ct)
                   ?? throw AppException.NotFound("access_review_item_not_found");
        var review = await db.AccessReviews.IgnoreQueryFilters().FirstAsync(r => r.Id == item.ReviewId, ct);
        if (review.Status != "ACTIVE" || review.EndsAt <= clock.GetUtcNow())
        {
            throw AppException.Conflict("access_review_not_active");
        }

        var owners = review.GroupId is { } g
            ? await db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == g && o.DeletedAt == null).Select(o => o.UserId).ToListAsync(ct)
            : [];
        var manager = await db.Users.IgnoreQueryFilters().Where(u => u.Id == item.UserId).Select(u => u.ManagerId).FirstOrDefaultAsync(ct);
        if (!AccessReviewRules.MayReview(review, item.UserId, reviewerId, owners, manager))
        {
            // The same answer as a missing item: a reviewer learns nothing about reviews that are not theirs.
            throw AppException.NotFound("access_review_item_not_found");
        }

        var reason = Infrastructure.Text.Identifiers.CleanText(justification ?? "");
        if (decision is not ("APPROVE" or "DENY") || reason.Length > 500)
        {
            throw new ValidationFailedException([new FieldError("decision", "access_review_decision_invalid")]);
        }

        await InTransactionAsync(async () =>
        {
            var before = new { item.Decision, item.DecidedBy };
            item.Decision = decision;
            item.DecidedBy = reviewerId;
            item.DecidedAt = clock.GetUtcNow();
            item.Justification = reason.Length == 0 ? null : reason;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "access_review.decided", "access_review", review.Id, before,
                new { item = item.Id, subject = item.UserId, item.RoleCode, decision, justification = item.Justification }), ct);
            return true;
        }, ct);
    }

    public async Task CompleteAccessReviewAsync(Guid tenantId, Guid reviewId, Actor actor, CancellationToken ct)
    {
        var review = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.Id == reviewId && r.TenantId == tenantId && r.DeletedAt == null, ct)
                     ?? throw AppException.NotFound("access_review_not_found");
        if (!await MarkCompletedAsync(review, actor, ct))
        {
            throw AppException.Conflict("access_review_not_active");
        }

        await ApplyAccessReviewAsync(reviewId, ct);
    }

    public async Task CancelAccessReviewAsync(Guid tenantId, Guid reviewId, Actor actor, CancellationToken ct)
    {
        await InTransactionAsync(async () =>
        {
            var changed = await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == reviewId && r.TenantId == tenantId && r.DeletedAt == null && r.Status == "ACTIVE")
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, "CANCELLED").SetProperty(r => r.CompletedAt, clock.GetUtcNow()), ct);
            if (changed == 0)
            {
                throw await db.AccessReviews.IgnoreQueryFilters().AnyAsync(r => r.Id == reviewId && r.TenantId == tenantId && r.DeletedAt == null, ct)
                    ? AppException.Conflict("access_review_not_active")
                    : AppException.NotFound("access_review_not_found");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "access_review.cancelled", "access_review", reviewId, null, null), ct);
            return true;
        }, ct);
    }

    public async Task<int> RunDueAccessReviewsAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var due = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.DeletedAt == null && ((r.Status == "ACTIVE" && r.EndsAt <= now) || (r.Status == "COMPLETED" && r.AppliedAt == null)) &&
                        // BUG-160: in a suspended organisation nobody can answer, and an unanswered item may cost its person the access.
                        db.Tenants.IgnoreQueryFilters().Any(t => t.Id == r.TenantId && t.DeletedAt == null && t.Status != TenantStatus.Suspended && t.Status != TenantStatus.Deleted))
            .OrderBy(r => r.EndsAt).Take(50).ToListAsync(ct);
        foreach (var review in due)
        {
            await DueItemAsync("Access review", review.TenantId, review.Id, async () =>
            {
                if (review.Status != "ACTIVE" || await MarkCompletedAsync(review, Actor.System, ct))
                {
                    await ApplyAccessReviewAsync(review.Id, ct);
                }
            }, ct);
        }

        return due.Count;
    }

    /// <summary>BUG-160: when an organisation is resumed, its open reviews leave the reviewers at least a week to answer.</summary>
    private async Task GiveOpenReviewsTimeAsync(Guid tenantId, CancellationToken ct)
    {
        var until = clock.GetUtcNow().AddDays(7);
        foreach (var review in await db.AccessReviews.IgnoreQueryFilters().Where(r => r.TenantId == tenantId && r.DeletedAt == null && r.Status == "ACTIVE" && r.EndsAt < until)
                     .ToListAsync(ct))
        {
            review.PlannedDays ??= (int)Math.Round((review.EndsAt - review.CreatedAt).TotalDays);
            review.EndsAt = until;
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task<IReadOnlyList<AccessReview>> RepeatAccessReviewsAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        // In a suspended organisation nobody could answer, and an unanswered item may cost its person the access: the round waits.
        var due = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.DeletedAt == null && r.NextStartAt <= now && (r.Status == "CANCELLED" || r.AppliedAt != null) &&
                        db.Tenants.IgnoreQueryFilters().Any(t => t.Id == r.TenantId && t.DeletedAt == null && t.Status != TenantStatus.Suspended && t.Status != TenantStatus.Deleted))
            .OrderBy(r => r.NextStartAt).Take(50).ToListAsync(ct);
        var started = new List<AccessReview>();
        foreach (var last in due)
        {
            var months = last.RepeatMonths!.Value;
            var next = last.NextStartAt!.Value;
            while (next <= now)
            {
                // Rounds missed while the server was down or the organisation suspended are not made up for.
                next = next.AddMonths(months);
            }

            try
            {
                var round = await InTransactionAsync(async () =>
                {
                    // Several nodes run the monitor: the one that takes the date starts the round.
                    if (await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == last.Id && r.NextStartAt == last.NextStartAt)
                            .ExecuteUpdateAsync(s => s.SetProperty(r => r.NextStartAt, (DateTimeOffset?)null).SetProperty(r => r.RepeatProblem, (string?)null), ct) == 0)
                    {
                        return null;
                    }

                    // Reviewers who left meanwhile are left out; a SELECTED review without any cannot start.
                    var reviewers = await db.Users.IgnoreQueryFilters().Where(u => last.ReviewerIds.Contains(u.Id) && u.TenantId == last.TenantId && u.DeletedAt == null &&
                                                                                 u.Status == UserStatus.Active && u.AccountType != AccountType.Resource && u.AccountType != AccountType.Partner).Select(u => u.Id).ToListAsync(ct);
                    var days = last.PlannedDays ?? (int)Math.Round((last.EndsAt - last.CreatedAt).TotalDays);
                    var review = await StartAccessReviewAsync(last.TenantId,
                        new AccessReviewInput(last.Name, last.Kind, last.GroupId, last.Reviewers, reviewers, last.DefaultDecision, days, months), Actor.System, ct);
                    review.NextStartAt = next;
                    review.PreviousReviewId = last.Id;
                    await db.SaveChangesAsync(ct);
                    return review;
                }, ct);
                if (round is not null)
                {
                    started.Add(round);
                }
            }
            catch (AppException e)
            {
                var problem = e is ValidationFailedException { Errors: [var first, ..] } ? first.Code : e.Code;
                await InTransactionAsync(async () =>
                {
                    if (await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == last.Id && r.NextStartAt == last.NextStartAt)
                            .ExecuteUpdateAsync(s => s.SetProperty(r => r.NextStartAt, next).SetProperty(r => r.RepeatProblem, problem), ct) == 1)
                    {
                        await audit.WriteAsync(Audit(Actor.System, last.TenantId, "access_review.round_skipped", "access_review", last.Id, null, new { last.Name, problem, next }), ct);
                    }

                    return true;
                }, ct);
            }

            db.ChangeTracker.Clear();
        }

        return started;
    }

    public async Task StopRepeatingAccessReviewAsync(Guid tenantId, Guid reviewId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var review = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.Id == reviewId && r.TenantId == tenantId && r.DeletedAt == null, ct)
                         ?? throw AppException.NotFound("access_review_not_found");
            if (await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == reviewId && r.NextStartAt != null)
                    .ExecuteUpdateAsync(s => s.SetProperty(r => r.NextStartAt, (DateTimeOffset?)null).SetProperty(r => r.RepeatProblem, (string?)null), ct) == 0)
            {
                throw AppException.Conflict("access_review_not_repeating");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "access_review.repeat_stopped", "access_review", reviewId, new { review.RepeatMonths, review.NextStartAt }, null), ct);
            return true;
        }, ct);

    /// <summary>ACTIVE → COMPLETED exactly once (several nodes, an administrator and the monitor may race).</summary>
    private async Task<bool> MarkCompletedAsync(AccessReview review, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var changed = await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == review.Id && r.Status == "ACTIVE")
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, "COMPLETED").SetProperty(r => r.CompletedAt, clock.GetUtcNow()), ct);
            if (changed == 1)
            {
                await audit.WriteAsync(Audit(actor, review.TenantId, "access_review.completed", "access_review", review.Id, null, null), ct);
            }

            return changed == 1;
        }, ct);

    /// <summary>
    /// Carries out the decisions item by item, each in its own transaction through the normal writer paths (events, licences, audit). An item already
    /// carried out keeps its outcome, so an interrupted run simply continues. Removals are the review's doing: actor "system".
    /// </summary>
    private async Task ApplyAccessReviewAsync(Guid reviewId, CancellationToken ct)
    {
        var review = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking().FirstAsync(r => r.Id == reviewId, ct);
        var pending = await db.AccessReviewItems.IgnoreQueryFilters().AsNoTracking().Where(i => i.ReviewId == reviewId && i.Outcome == null).ToListAsync(ct);
        var actor = new Actor(null, "access_review:" + review.Name, null, null, "system");
        foreach (var item in pending)
        {
            var remove = item.Decision == "DENY" || (item.Decision is null && review.DefaultDecision == "REMOVE");
            var outcome = "KEPT";
            if (remove)
            {
                try
                {
                    if (review.Kind == AccessReviewRules.GroupMembers)
                    {
                        await RemoveMemberAsync(review.TenantId, review.GroupId!.Value, item.UserId, actor, ct);
                    }
                    else if (review.Kind == AccessReviewRules.Guests)
                    {
                        // D106: blocked, not deleted — an administrator can turn the guest back on. Event reason "policy" (docs/05 7.5 has no new value).
                        await SetUserEnabledAsync(review.TenantId, item.UserId, false, "policy", actor, ct);
                    }
                    else
                    {
                        await RemoveAdminRoleAsync(review.TenantId, item.AssignmentId!.Value, actor, ct);
                    }

                    outcome = review.Kind == AccessReviewRules.Guests ? "DISABLED" : "REMOVED";
                }
                catch (AppException e) when (e.Code is "last_global_admin" or "user_is_emergency_account")
                {
                    outcome = "KEPT_LAST_ADMIN";
                }
                catch (AppException)
                {
                    // The member, group or assignment went away meanwhile.
                    outcome = "GONE";
                }
            }

            db.ChangeTracker.Clear();
            await db.AccessReviewItems.IgnoreQueryFilters().Where(i => i.Id == item.Id && i.Outcome == null)
                .ExecuteUpdateAsync(s => s.SetProperty(i => i.Outcome, outcome), ct);
        }

        await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == reviewId && r.AppliedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.AppliedAt, clock.GetUtcNow()), ct);
    }
}
