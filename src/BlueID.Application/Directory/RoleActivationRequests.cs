using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Contract 1.63 (docs/00 D141, docs/13 row 18d): requests to activate a role that needs approval. Which ones still count, who may decide, and the
/// mails to them and to the person.
/// </summary>
public sealed class RoleActivationRequests(BlueIdDbContext db, PermissionService permissions, MailQueue mail, BidSettings settings)
{
    /// <summary>Asked for now, not for some day: the second factor was proven when asking.</summary>
    public static readonly TimeSpan ValidFor = TimeSpan.FromHours(24);

    /// <summary>Requests that still wait: young enough, the eligibility lives and the person can sign in.</summary>
    public static IQueryable<RoleActivationRequest> Waiting(BlueIdDbContext db, DateTimeOffset now)
    {
        var since = now - ValidFor;
        return db.RoleActivationRequests.IgnoreQueryFilters().Where(r => r.Status == RoleActivationRequestStatus.Pending && r.DeletedAt == null && r.RequestedAt > since &&
            db.AdminRoleEligibilities.IgnoreQueryFilters().Any(e => e.Id == r.EligibilityId && e.DeletedAt == null && (e.ExpiresAt == null || e.ExpiresAt > now)) &&
            db.Users.IgnoreQueryFilters().Any(u => u.Id == r.UserId && u.DeletedAt == null && u.Status == UserStatus.Active));
    }

    /// <summary>Everyone else who may assign admin roles in the whole organisation now: whoever could give the role by hand may also approve it.</summary>
    public async Task<List<User>> ApproversAsync(Guid tenantId, Guid requesterId, CancellationToken ct)
    {
        var holders = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                             join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                             where a.TenantId == tenantId && a.Scope == AdminScope.Tenant && a.DeletedAt == null && u.TenantId == tenantId && u.DeletedAt == null &&
                                   u.Status == UserStatus.Active && u.Id != requesterId
                             select u).AsNoTracking().Distinct().ToListAsync(ct);
        var result = new List<User>();
        foreach (var u in holders)
        {
            if ((await permissions.TenantWideAsync(u.Id, ct)).Contains(Permissions.RolesWrite))
            {
                result.Add(u);
            }
        }

        return result;
    }

    public async Task NotifyApproversAsync(RoleActivationRequest request, string role, IReadOnlyList<User> approvers, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == request.UserId, ct);
        foreach (var approver in approvers.Where(a => a.Mail is not null))
        {
            await mail.EnqueueAsync(request.TenantId, approver.Id, "role_activation_request", approver.Mail!, SecurityNotices.LanguageOf(approver, tenant),
                new Dictionary<string, object?>
                {
                    ["name"] = approver.DisplayName,
                    ["person"] = person.DisplayName,
                    ["account"] = person.UserPrincipalName,
                    ["role"] = role,
                    ["hours"] = request.Hours,
                    ["reason"] = request.Justification,
                    ["link"] = settings.Issuer + "/portal/admin/organisation",
                }, ct);
        }
    }

    public async Task NotifyDecisionAsync(RoleActivationRequest request, string role, DateTimeOffset? activeUntil, CancellationToken ct)
    {
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == request.UserId && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active, ct);
        if (person is null)
        {
            return;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var language = SecurityNotices.LanguageOf(person, tenant);
        await mail.EnqueueAsync(request.TenantId, person.Id, activeUntil is null ? "role_activation_denied" : "role_activation_approved", person.Mail!, language,
            new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["role"] = role,
                ["time"] = activeUntil is { } end ? SecurityNotices.FormatTime(end, person, tenant, language) : "-",
                ["message"] = request.DecisionNote ?? "-",
            }, ct);
    }
}
