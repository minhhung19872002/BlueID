using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Access;

/// <summary>
/// PROMPT 6.6: the accounts no access policy applies to. They only help while they can really be used: an active person who holds full rights
/// over the whole organisation for good — not for a few hours, not for one unit, not through a group (contract 1.79, BUG-206).
/// </summary>
public static class EmergencyAccess
{
    /// <summary>Roles with full rights; the platform tenant's operator is one of them.</summary>
    public static readonly string[] Roles = [Security.AdminRoles.GlobalAdmin, Security.AdminRoles.PlatformAdmin];

    /// <summary>People of the tenant who may be (or stay) an emergency account; one role assignment can be thought away.</summary>
    public static IQueryable<Guid> Candidates(BlueIdDbContext db, Guid tenantId, Guid? withoutAssignment = null) =>
        (from u in db.Users.IgnoreQueryFilters()
         join a in db.AdminRoleAssignments.IgnoreQueryFilters() on u.Id equals a.UserId
         where u.TenantId == tenantId && u.DeletedAt == null && u.Status == UserStatus.Active && u.AccountType == AccountType.Member &&
               a.TenantId == tenantId && Roles.Contains(a.RoleCode) && a.Scope == AdminScope.Tenant && a.GroupId == null && a.DeletedAt == null && a.ExpiresAt == null &&
               (withoutAssignment == null || a.Id != withoutAssignment)
         select u.Id).Distinct();

    /// <summary>The tenant's emergency accounts that work now.</summary>
    public static Task<List<Guid>> UsableAsync(BlueIdDbContext db, Guid tenantId, CancellationToken ct, Guid? withoutAssignment = null)
    {
        var candidates = Candidates(db, tenantId, withoutAssignment);
        return db.EmergencyAccounts.IgnoreQueryFilters().Where(e => e.TenantId == tenantId && e.DeletedAt == null && candidates.Contains(e.UserId))
            .Select(e => e.UserId).ToListAsync(ct);
    }
}
