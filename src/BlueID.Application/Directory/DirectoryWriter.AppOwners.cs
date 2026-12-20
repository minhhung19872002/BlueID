using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.41 (docs/00 D105): makes a member of the tenant an owner of one of the tenant's own registered applications. Already an owner:
    /// returns the row. Product (first-party) applications and other tenants' applications: 422 <c>app_owner_not_allowed</c>; guests,
    /// resource accounts and disabled people: 422 <c>app_owner_not_member</c>; more than 20 owners: 422 <c>app_owners_too_many</c>.
    /// </summary>
    Task<AppOwner> AddAppOwnerAsync(Guid tenantId, Guid applicationId, Guid userId, Actor actor, CancellationToken ct);

    /// <summary>Removes an owner (404 <c>app_owner_not_found</c>).</summary>
    Task RemoveAppOwnerAsync(Guid tenantId, Guid applicationId, Guid userId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxAppOwners = 20;

    public async Task<AppOwner> AddAppOwnerAsync(Guid tenantId, Guid applicationId, Guid userId, Actor actor, CancellationToken ct)
    {
        var app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == applicationId && a.DeletedAt == null && !a.ConformanceTestClient, ct)
            ?? throw AppException.NotFound("application_not_found");
        if (app.TenantId != tenantId)
        {
            throw AppException.NotFound("application_not_found");
        }

        if (app.FirstParty)
        {
            throw AppException.Unprocessable("app_owner_not_allowed");
        }

        var user = await FindUserAsync(tenantId, userId, ct);
        if (user.AccountType != AccountType.Member || user.Status != UserStatus.Active)
        {
            throw AppException.Unprocessable("app_owner_not_member");
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var existing = await db.AppOwners.IgnoreQueryFilters().FirstOrDefaultAsync(o => o.ApplicationId == applicationId && o.UserId == userId, ct);
            if (existing is not null)
            {
                return existing;
            }

            if (await db.AppOwners.IgnoreQueryFilters().CountAsync(o => o.ApplicationId == applicationId, ct) >= MaxAppOwners)
            {
                throw AppException.Unprocessable("app_owners_too_many");
            }

            var row = new AppOwner { TenantId = tenantId, ApplicationId = applicationId, UserId = userId, CreatedBy = actor.UserId };
            db.AppOwners.Add(row);
            await SaveUniqueAsync(ct, ("ux_app_owners", "app_owner_conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "app.owner_added", "application", applicationId, null,
                new { userId, user.UserPrincipalName, app.ClientId }), ct);
            return row;
        }, ct);
    }

    public async Task RemoveAppOwnerAsync(Guid tenantId, Guid applicationId, Guid userId, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var row = await db.AppOwners.IgnoreQueryFilters()
                .FirstOrDefaultAsync(o => o.TenantId == tenantId && o.ApplicationId == applicationId && o.UserId == userId, ct)
                ?? throw AppException.NotFound("app_owner_not_found");
            db.AppOwners.Remove(row);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app.owner_removed", "application", applicationId, new { userId }, null), ct);
            return true;
        }, ct);
}
