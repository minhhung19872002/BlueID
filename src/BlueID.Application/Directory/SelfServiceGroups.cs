using BlueID.Application.Common;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// Which groups people manage by themselves (docs/00 D93): the owner's groups, and only assigned groups that BlueID itself keeps (not dynamic,
/// not SCIM/LDAP) and that grant no role or application role.
/// </summary>
public sealed class SelfServiceGroups(BlueIdDbContext db, PrivilegedGroups privileged)
{
    public async Task EnsureOwnerAsync(Guid tenantId, Guid groupId, Guid userId, CancellationToken ct)
    {
        if (!await db.GroupOwners.IgnoreQueryFilters().AnyAsync(o => o.GroupId == groupId && o.UserId == userId && o.TenantId == tenantId && o.DeletedAt == null, ct))
        {
            throw AppException.NotFound("group_not_found");
        }
    }

    public async Task<Group> ManageableAsync(Guid tenantId, Guid groupId, CancellationToken ct)
    {
        var g = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == groupId && x.TenantId == tenantId && x.DeletedAt == null, ct)
                ?? throw AppException.NotFound("group_not_found");
        if (g.Membership != GroupMembership.Assigned || g.Source != UserSource.Local)
        {
            throw AppException.Unprocessable("group_managed_elsewhere");
        }

        return await privileged.IsPrivilegedAsync(tenantId, g.Id, ct) ? throw AppException.Unprocessable("group_privileged") : g;
    }
}
