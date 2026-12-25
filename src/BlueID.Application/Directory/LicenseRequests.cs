using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Contract 1.46 (BlueAdmin B-38, docs/00 D124): mails around licence requests — to the administrators who decide, once per new request, and
/// to the person when it is decided.
/// </summary>
public sealed class LicenseRequests(BlueIdDbContext db, MailQueue mail)
{
    /// <summary>Built-in roles that assign licences (tenant-wide) and hear about new requests.</summary>
    public static readonly string[] Approvers = [AdminRoles.GlobalAdmin, AdminRoles.PlatformAdmin, AdminRoles.UserAdmin];

    public async Task NotifyApproversAsync(LicenseRequest request, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == request.UserId, ct);
        var approvers = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                               join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                               where a.TenantId == request.TenantId && Approvers.Contains(a.RoleCode) && a.Scope == AdminScope.Tenant && a.DeletedAt == null &&
                                     u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active && u.Id != request.UserId
                               select u).AsNoTracking().Distinct().ToListAsync(ct);
        foreach (var approver in approvers)
        {
            await mail.EnqueueAsync(request.TenantId, approver.Id, "license_request", approver.Mail!, SecurityNotices.LanguageOf(approver, tenant),
                new Dictionary<string, object?>
                {
                    ["name"] = approver.DisplayName,
                    ["person"] = person.DisplayName,
                    ["account"] = person.UserPrincipalName,
                    ["sku"] = request.ProductSku,
                    ["reason"] = request.Reason,
                }, ct);
        }
    }

    public async Task NotifyDecisionAsync(LicenseRequest request, CancellationToken ct)
    {
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == request.UserId && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active, ct);
        if (person is null)
        {
            return;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        await mail.EnqueueAsync(request.TenantId, person.Id, request.Status == LicenseRequestStatus.Approved ? "license_request_approved" : "license_request_denied",
            person.Mail!, SecurityNotices.LanguageOf(person, tenant), new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["sku"] = request.ProductSku,
                ["organisation"] = tenant.Name,
                ["message"] = request.DecisionMessage ?? "-",
            }, ct);
    }
}
