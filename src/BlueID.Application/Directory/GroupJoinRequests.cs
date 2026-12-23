using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Contract 1.61 (docs/00 D139, docs/13 row 3d): requests to join a private group. Which groups take them, which requests still count, and the mails to
/// the owners (once per new request) and to the person when it is decided.
/// </summary>
public sealed class GroupJoinRequests(BlueIdDbContext db, MailQueue mail, BidSettings settings)
{
    /// <summary>A request nobody answers is gone after this; the person may ask again.</summary>
    public static readonly TimeSpan ValidFor = TimeSpan.FromDays(30);

    /// <summary>After a refusal the person waits this long before asking the same group again.</summary>
    public static readonly TimeSpan RefusalHolds = TimeSpan.FromDays(7);

    /// <summary>
    /// Groups a member may ask to join: private, opted in, kept by hand in BlueID, with an owner who can answer. Privileged groups are taken out by
    /// the caller (they need the group graph).
    /// </summary>
    public static IQueryable<Group> Open(BlueIdDbContext db, Guid tenantId) =>
        db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null && g.AcceptsJoinRequests && g.Visibility == GroupVisibility.Private &&
            g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local &&
            db.GroupOwners.IgnoreQueryFilters().Any(o => o.GroupId == g.Id && o.DeletedAt == null &&
                db.Users.IgnoreQueryFilters().Any(u => u.Id == o.UserId && u.DeletedAt == null && u.Status == UserStatus.Active)));

    /// <summary>Requests an owner still has to answer: not too old, and the person exists and did not get in another way meanwhile.</summary>
    public static IQueryable<GroupJoinRequest> Waiting(BlueIdDbContext db, DateTimeOffset now)
    {
        var since = now - ValidFor;
        return db.GroupJoinRequests.IgnoreQueryFilters().Where(r => r.Status == GroupJoinRequestStatus.Pending && r.DeletedAt == null && r.RequestedAt > since &&
            db.Users.IgnoreQueryFilters().Any(u => u.Id == r.UserId && u.DeletedAt == null && u.Status == UserStatus.Active) &&
            !db.GroupMembers.IgnoreQueryFilters().Any(m => m.GroupId == r.GroupId && m.MemberUserId == r.UserId && m.DeletedAt == null));
    }

    public async Task NotifyOwnersAsync(GroupJoinRequest request, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var group = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstAsync(g => g.Id == request.GroupId, ct);
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == request.UserId, ct);
        var owners = await (from o in db.GroupOwners.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on o.UserId equals u.Id
                            where o.GroupId == request.GroupId && o.DeletedAt == null && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active
                            select u).AsNoTracking().Distinct().ToListAsync(ct);
        foreach (var owner in owners)
        {
            await mail.EnqueueAsync(request.TenantId, owner.Id, "group_join_request", owner.Mail!, SecurityNotices.LanguageOf(owner, tenant), new Dictionary<string, object?>
            {
                ["name"] = owner.DisplayName,
                ["person"] = person.DisplayName,
                ["account"] = person.UserPrincipalName,
                ["group"] = group.DisplayName,
                ["reason"] = request.Reason ?? "-",
                ["link"] = settings.Issuer + "/portal/",
            }, ct);
        }
    }

    public async Task NotifyDecisionAsync(GroupJoinRequest request, CancellationToken ct)
    {
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == request.UserId && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active, ct);
        if (person is null)
        {
            return;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var group = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstAsync(g => g.Id == request.GroupId, ct);
        await mail.EnqueueAsync(request.TenantId, person.Id, request.Status == GroupJoinRequestStatus.Approved ? "group_join_approved" : "group_join_denied", person.Mail!,
            SecurityNotices.LanguageOf(person, tenant), new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["group"] = group.DisplayName,
                ["message"] = request.DecisionMessage ?? "-",
            }, ct);
    }
}
