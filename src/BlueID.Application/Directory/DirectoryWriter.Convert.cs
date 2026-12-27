using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.24 (docs/00 D57, BlueMail R10): a person who left becomes a shared mailbox. Same id (<c>sub</c>), sign-in name, aliases,
    /// groups; every way to sign in goes (sessions, password, second factors, app passwords, IdP links, admin and app roles, licences).
    /// Products hear <c>user.converted</c>. Not reversible.
    /// </summary>
    Task<User> ConvertToSharedMailboxAsync(Guid tenantId, Guid userId, Guid? ownerId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<User> ConvertToSharedMailboxAsync(Guid tenantId, Guid userId, Guid? ownerId, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        if (user.AccountType != AccountType.Member)
        {
            // Guests' addresses belong to another organisation; a resource account is already one.
            throw AppException.Unprocessable("user_not_convertible");
        }

        if (user.Source is UserSource.Scim or UserSource.LdapSync)
        {
            // The source system owns the person and would push them back as a person (or delete them, and the mailbox with them).
            throw AppException.Unprocessable("user_source_managed");
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            await LockUserAsync(userId, ct);
            // A shared mailbox manages and owns nobody (contract 1.19): the people and resource accounts it had go to someone else first.
            if (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.TenantId == tenantId && u.ManagerId == userId && u.DeletedAt == null, ct))
            {
                throw AppException.Unprocessable("user_has_direct_reports");
            }

            if (await db.EmergencyAccounts.IgnoreQueryFilters().AnyAsync(e => e.TenantId == tenantId && e.UserId == userId && e.DeletedAt == null, ct))
            {
                throw AppException.Conflict("user_is_emergency_account");
            }

            await EnsureNotLastGlobalAdminAsync(tenantId, userId, ct);
            if (ownerId is { } owner)
            {
                await SetManagerAsync(tenantId, userId, owner, actor, ct);
            }

            var now = clock.GetUtcNow();
            var licencesBefore = await licensing.EffectiveAsync([userId], ct);

            // Every way in goes, in the same transaction as the change of kind.
            await db.Passwords.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.EmailTokens.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.MfaMethods.IgnoreQueryFilters().Where(m => m.UserId == userId && m.DeletedAt == null)
                .ExecuteUpdateAsync(m => m.SetProperty(x => x.DeletedAt, now).SetProperty(x => x.IsDefault, false), ct);
            await db.RecoveryCodes.IgnoreQueryFilters().Where(c => c.UserId == userId && c.DeletedAt == null)
                .ExecuteUpdateAsync(c => c.SetProperty(x => x.DeletedAt, now), ct);
            await db.KnownDevices.IgnoreQueryFilters().Where(d => d.UserId == userId)
                .ExecuteUpdateAsync(d => d.SetProperty(x => x.MfaRememberedUntil, (DateTimeOffset?)null), ct);
            await db.FederatedIdentities.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            var adminRoles = await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null)
                .Select(a => new { a.RoleCode, Scope = a.Scope.ToString(), a.ScopeId }).ToListAsync(ct);
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null)
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.RoleActivationRequests.IgnoreQueryFilters().Where(r => r.UserId == userId).ExecuteDeleteAsync(ct);
            await db.AdminRoleEligibilities.IgnoreQueryFilters().Where(e => e.UserId == userId && e.DeletedAt == null)
                .ExecuteUpdateAsync(e => e.SetProperty(x => x.DeletedAt, now), ct);
            await db.AppOwners.IgnoreQueryFilters().Where(o => o.UserId == userId).ExecuteDeleteAsync(ct);
            await db.ApiRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null)
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null)
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.GroupOwnerClaims.IgnoreQueryFilters().Where(c => c.UserId == userId).ExecuteDeleteAsync(ct);
            // A shared mailbox asks for nothing (contracts 1.46, 1.61).
            await db.GroupJoinRequests.IgnoreQueryFilters().Where(r => r.UserId == userId).ExecuteDeleteAsync(ct);
            await db.LicenseRequests.IgnoreQueryFilters().Where(r => r.UserId == userId).ExecuteDeleteAsync(ct);
            var appRoles = await db.AppRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null).ToListAsync(ct);
            foreach (var row in appRoles)
            {
                row.DeletedAt = now;
            }

            user.AccountType = AccountType.Resource;
            user.ResourceKind = ResourceKind.SharedMailbox;
            user.PasswordLastChangedAt = null;
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            await db.SaveChangesAsync(ct);

            // Products learn the new kind first, then lose the person's sessions and app passwords like any revocation (docs/05 7.5),
            // so a product that does not know user.converted still stops at once.
            await ChangeAsync(tenantId, "user", userId, "converted",
                new { accountType = "resource", resourceKind = "shared_mailbox", previousAccountType = "member" }, ct, "user.converted");
            var ended = await EndSessionsAsync(userId, null, "user_converted", ct);
            if (ended.Count > 0)
            {
                await ChangeAsync(tenantId, "user", userId, "sessions_revoked", new { reason = "user_converted", sessionIds = (IReadOnlyList<Guid>?)null }, ct,
                    "user.sessions_revoked");
            }

            if (adminRoles.Count > 0)
            {
                await AdminRolesChangedAsync(tenantId, userId, ct);
            }

            await RevokeAllAppPasswordsAsync(tenantId, userId, ct);
            await db.TemporaryAccessPasses.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            foreach (var g in appRoles.GroupBy(r => r.ResourceId))
            {
                await ChangeAsync(tenantId, "user", userId, "roles", new { added = Array.Empty<string>(), removed = g.Select(r => r.Role).Order(StringComparer.Ordinal) }, ct,
                    "role.assignment_changed", g.Key);
            }

            // A resource account holds no licence (contract 1.19): group licences stop applying too.
            await LicenseEventsAsync(tenantId, licencesBefore, new Dictionary<Guid, LicenseSet> { [userId] = [] }, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.converted", "user", userId, new { accountType = "MEMBER" },
                new { accountType = "RESOURCE", resourceKind = "SHARED_MAILBOX", ownerId = user.ManagerId, adminRoles, appRoles = appRoles.Select(r => new { r.ResourceId, r.Role }) }), ct);
            await RecomputeDynamicForUserAsync(user, actor, ct);
            return user;
        }, ct);
    }
}
