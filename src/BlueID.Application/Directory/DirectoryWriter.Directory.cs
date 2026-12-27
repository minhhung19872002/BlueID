using System.Collections.Concurrent;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public sealed record NewGroup(
    string DisplayName,
    GroupType Type = GroupType.Security,
    string? Description = null,
    string? Mail = null,
    GroupMembership Membership = GroupMembership.Assigned,
    string? DynamicRule = null,
    GroupVisibility Visibility = GroupVisibility.Private,
    string? ExternalId = null,
    UserSource Source = UserSource.Local,
    Guid? OrgUnitId = null,
    bool? AllowGuests = null,
    bool AssignableToRoles = false);

/// <summary>Null = unchanged; "" clears an optional text.</summary>
public sealed record GroupPatch(string? DisplayName = null, string? Description = null, GroupVisibility? Visibility = null, string? DynamicRule = null,
    string? Mail = null, bool? AllowGuests = null);

/// <summary>Who holds an app role: exactly one of user, group, application.</summary>
public sealed record RoleHolder(Guid? UserId = null, Guid? GroupId = null, Guid? ApplicationId = null)
{
    public (string Type, Guid Id) Subject => UserId is { } u ? ("user", u) : GroupId is { } g ? ("group", g) : ("app", ApplicationId!.Value);
}

public partial interface IDirectoryWriter
{
    // Domains (PROMPT 2.1, 6.3)
    Task<TenantDomain> VerifyDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct);
    /// <param name="useFallback">Contract 1.55: removing the default domain makes the fallback the default instead of refusing.</param>
    Task RemoveDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct, bool useFallback = false);
    Task SetDefaultDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct);

    /// <summary>Contract 1.21 (D53): the services a domain carries; a verified domain's change is the event <c>tenant.domain_updated</c>.</summary>
    Task<TenantDomain> SetDomainServicesAsync(Guid tenantId, Guid domainId, IReadOnlyList<string> services, Actor actor, CancellationToken ct);

    // Users
    Task SetManagerAsync(Guid tenantId, Guid userId, Guid? managerId, Actor actor, CancellationToken ct);
    Task SetOrgUnitAsync(Guid tenantId, Guid userId, Guid? orgUnitId, Actor actor, CancellationToken ct);
    Task<User> RenameUserAsync(Guid tenantId, Guid userId, string newUserPrincipalName, Actor actor, CancellationToken ct);
    Task AddAliasAsync(Guid tenantId, Guid userId, string address, Actor actor, CancellationToken ct);
    Task RemoveAliasAsync(Guid tenantId, Guid userId, string address, Actor actor, CancellationToken ct);
    Task DeleteUserAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);
    Task<User> RestoreUserAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);
    Task PurgeUserAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);
    Task ResetMfaAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);

    /// <summary>Sets the person's photo: one image per size 48, 96, 240 (square PNG/JPEG); null removes it.</summary>
    Task SetPhotoAsync(Guid tenantId, Guid userId, IReadOnlyDictionary<int, byte[]>? sizes, Actor actor, CancellationToken ct);

    // Groups
    Task<Group> CreateGroupAsync(Guid tenantId, NewGroup input, Actor actor, CancellationToken ct);
    Task<Group> UpdateGroupAsync(Guid tenantId, Guid groupId, GroupPatch patch, Actor actor, CancellationToken ct);

    /// <summary>Contract 1.44 (B-36): another address mail to the group may use; only groups with mail.</summary>
    Task<Group> AddGroupAliasAsync(Guid tenantId, Guid groupId, string address, Actor actor, CancellationToken ct);
    Task<Group> RemoveGroupAliasAsync(Guid tenantId, Guid groupId, string address, Actor actor, CancellationToken ct);
    /// <param name="reason">Contract 1.28: "expired" when the group expiry policy deletes it (group.deleted.reason); null otherwise.</param>
    Task DeleteGroupAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct, string? reason = null);
    /// <summary>Contract 1.48 (B-40, docs/00 D126): puts the group in an org unit, or takes it out (null).</summary>
    Task<Group> SetGroupOrgUnitAsync(Guid tenantId, Guid groupId, Guid? orgUnitId, Actor actor, CancellationToken ct);
    Task AddMemberAsync(Guid tenantId, Guid groupId, Guid? userId, Guid? memberGroupId, Actor actor, CancellationToken ct);
    Task RemoveMemberAsync(Guid tenantId, Guid groupId, Guid memberId, Actor actor, CancellationToken ct);
    Task AddOwnerAsync(Guid tenantId, Guid groupId, Guid userId, Actor actor, CancellationToken ct);
    Task RemoveOwnerAsync(Guid tenantId, Guid groupId, Guid userId, Actor actor, CancellationToken ct);

    // Organisational units
    Task<OrgUnit> CreateOrgUnitAsync(Guid tenantId, string name, Guid? parentId, Actor actor, CancellationToken ct);
    Task<OrgUnit> UpdateOrgUnitAsync(Guid tenantId, Guid id, string? name, Guid? parentId, bool moveToRoot, Actor actor, CancellationToken ct);
    Task DeleteOrgUnitAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    // Licences and roles
    Task<Subscription> SetSubscriptionAsync(Guid tenantId, string sku, int seats, DateTimeOffset? validTo, Actor actor, CancellationToken ct, bool isTrial = false,
        IReadOnlyDictionary<string, long>? limits = null);

    /// <summary>Marks subscriptions past their end EXPIRED and tells the products (user.license_changed); returns how many ended.</summary>
    Task<int> ExpireSubscriptionsAsync(CancellationToken ct);
    /// <param name="reason">Contract 1.29: "auto_claim" when the licence auto-claim policy assigns it (recorded in the audit); null otherwise.</param>
    Task AssignLicenseAsync(Guid tenantId, Guid? userId, Guid? groupId, string sku, Actor actor, CancellationToken ct, string? reason = null,
        IReadOnlyList<string>? disabledPlans = null);
    /// <summary>Contract 1.54 (B-46, docs/00 D132): the service plans this assignment does not give (the whole list). No seat changes hands.</summary>
    Task SetLicensePlansAsync(Guid tenantId, Guid? userId, Guid? groupId, string sku, IReadOnlyList<string> disabledPlans, Actor actor, CancellationToken ct);
    Task RemoveLicenseAsync(Guid tenantId, Guid? userId, Guid? groupId, string sku, Actor actor, CancellationToken ct);
    Task AssignAppRoleAsync(Guid tenantId, Guid resourceId, string role, RoleHolder holder, Actor actor, CancellationToken ct);
    Task RemoveAppRoleAsync(Guid tenantId, Guid resourceId, string role, RoleHolder holder, Actor actor, CancellationToken ct);
    Task AssignAdminRoleAsync(Guid tenantId, Guid userId, string roleCode, AdminScope scope, Guid? orgUnitId, Actor actor, CancellationToken ct);
    Task RemoveAdminRoleAsync(Guid tenantId, Guid assignmentId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public static readonly TimeSpan RestoreWindow = TimeSpan.FromDays(30);
    public const int MaxOrgUnitDepth = 10;
    private static readonly ConcurrentDictionary<string, Func<User, bool>> CompiledRules = new(StringComparer.Ordinal);
    private static readonly string[] ChangedManager = ["managerId"];
    private static readonly string[] ChangedOrgUnit = ["orgUnitId"];
    private static readonly string[] ChangedName = ["userPrincipalName", "mail", "addresses"];
    private static readonly string[] ChangedAddresses = ["addresses"];
    private static readonly string[] ChangedOwners = ["owners"];

    // ---------------- Domains ----------------

    public async Task<TenantDomain> VerifyDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct)
    {
        var d = await FindDomainAsync(tenantId, domainId, ct);
        if (d.VerifiedAt is not null)
        {
            return d;
        }

        var records = await dns.TxtAsync(d.Domain, ct);
        if (!records.Any(r => string.Equals(r.Trim(), d.VerificationToken, StringComparison.Ordinal)))
        {
            await audit.WriteAsync(new Infrastructure.Audit.AuditEntry("tenant.domain_verify_failed", AuditResult.Failure, tenantId, actor.UserId, actor.Name, actor.Ip,
                actor.UserAgent, "domain", d.Id.ToString("D"), null, new { domain = d.Domain }), ct);
            throw AppException.Unprocessable("domain_txt_not_found");
        }

        return await InTransactionAsync(async () =>
        {
            d.VerifiedAt = clock.GetUtcNow();
            await SaveUniqueAsync(ct, ("ux_domains_domain", "domain_taken"));
            await ChangeAsync(tenantId, "tenant", tenantId, "domain_verified", new { domain = d.Domain, supportedServices = d.SupportedServices }, ct,
                "tenant.domain_verified");
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_verified", "domain", d.Id, null, new { domain = d.Domain }), ct);
            return d;
        }, ct);
    }

    /// <summary>
    /// Who still holds a domain (contract 1.23, B-03): sign-in names of people, deleted ones still restorable included, and addresses.
    /// A domain with any of them cannot be removed (domain_in_use).
    /// </summary>
    public static async Task<(int Users, int Addresses)> DomainUsageAsync(BlueIdDbContext db, Guid tenantId, string domain, DateTimeOffset now, CancellationToken ct)
    {
        var suffix = "@" + domain;
        var addresses = await db.UserAddresses.IgnoreQueryFilters().CountAsync(a => a.TenantId == tenantId && a.DeletedAt == null && a.Address.EndsWith(suffix), ct);
        var users = await db.Users.IgnoreQueryFilters().CountAsync(u => u.TenantId == tenantId && u.UserPrincipalName.EndsWith(suffix) &&
                                                                        (u.DeletedAt == null || u.DeletedRestoreUntil > now), ct);
        return (users, addresses);
    }

    public async Task RemoveDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct, bool useFallback = false)
    {
        var d = await FindDomainAsync(tenantId, domainId, ct);
        // Addresses of deleted (restorable) users still hold the domain. Contract 1.23 (B-03): the answer says how many still use it.
        var (users, addresses) = await DomainUsageAsync(db, tenantId, d.Domain, clock.GetUtcNow(), ct);
        if (addresses > 0 || users > 0)
        {
            throw new AppException(System.Net.HttpStatusCode.Conflict, "domain_in_use", new Dictionary<string, object?> { ["users"] = users, ["addresses"] = addresses });
        }

        if (d.IsFallback)
        {
            throw AppException.Conflict("domain_is_fallback");
        }

        if (d.IsDefault && !useFallback)
        {
            throw AppException.Conflict("domain_is_default");
        }

        await InTransactionAsync(async () =>
        {
            var wasDefault = d.IsDefault;
            d.IsDefault = false;
            d.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            if (wasDefault)
            {
                var fallback = await db.Domains.IgnoreQueryFilters().FirstOrDefaultAsync(x => x.TenantId == tenantId && x.IsFallback && x.DeletedAt == null, ct)
                               ?? throw AppException.Conflict("domain_is_default");
                fallback.IsDefault = true;
                await SaveUniqueAsync(ct, ("ux_domains_one_default", "domain_default_exists"));
                await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_default", "domain", fallback.Id, null, new { domain = fallback.Domain }), ct);
            }

            if (d.VerifiedAt is not null)
            {
                await ChangeAsync(tenantId, "tenant", tenantId, "domain_removed", new { domain = d.Domain }, ct, "tenant.domain_removed");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_removed", "domain", d.Id, null, new { domain = d.Domain }), ct);
            return true;
        }, ct);
    }

    public async Task<TenantDomain> SetDomainServicesAsync(Guid tenantId, Guid domainId, IReadOnlyList<string> services, Actor actor, CancellationToken ct)
    {
        var d = await FindDomainAsync(tenantId, domainId, ct);
        var clean = CleanServices(services);
        if (clean.SequenceEqual(d.SupportedServices))
        {
            return d;
        }

        var before = d.SupportedServices;
        return await InTransactionAsync(async () =>
        {
            d.SupportedServices = clean;
            await db.SaveChangesAsync(ct);
            if (d.VerifiedAt is not null)
            {
                await ChangeAsync(tenantId, "tenant", tenantId, "domain_updated", new { domain = d.Domain, supportedServices = clean }, ct, "tenant.domain_updated");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_services", "domain", d.Id, new { supportedServices = before }, new { supportedServices = clean }), ct);
            return d;
        }, ct);
    }

    /// <summary>Known services only, each once, in a stable order (equal sets compare equal).</summary>
    private static string[] CleanServices(IReadOnlyList<string> services)
    {
        var clean = services.Select(s => (s ?? "").Trim().ToLowerInvariant()).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        if (clean.Any(s => !DomainServices.All.Contains(s)))
        {
            throw new ValidationFailedException([new FieldError("supportedServices", "domain_service_invalid")]);
        }

        return clean;
    }

    public async Task SetDefaultDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct)
    {
        var d = await FindDomainAsync(tenantId, domainId, ct);
        if (d.VerifiedAt is null)
        {
            throw AppException.Unprocessable("domain_not_verified");
        }

        await InTransactionAsync(async () =>
        {
            await db.Domains.IgnoreQueryFilters().Where(x => x.TenantId == tenantId && x.IsDefault && x.Id != domainId)
                .ExecuteUpdateAsync(x => x.SetProperty(v => v.IsDefault, false), ct);
            d.IsDefault = true;
            await SaveUniqueAsync(ct, ("ux_domains_one_default", "domain_default_exists"));
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_default", "domain", d.Id, null, new { domain = d.Domain }), ct);
            return true;
        }, ct);
    }

    private async Task<TenantDomain> FindDomainAsync(Guid tenantId, Guid domainId, CancellationToken ct) =>
        await db.Domains.IgnoreQueryFilters().FirstOrDefaultAsync(x => x.Id == domainId && x.TenantId == tenantId && x.DeletedAt == null, ct)
        ?? throw AppException.NotFound("domain_not_found");

    /// <summary>An address in a verified domain of the tenant, normalised; otherwise a field error.</summary>
    private async Task<string> AddressInTenantAsync(Guid tenantId, string address, string field, CancellationToken ct)
    {
        if (!Identifiers.TryNormalizeAddress(address, out var a))
        {
            throw new ValidationFailedException([new FieldError(field, "address_invalid")]);
        }

        var domain = Identifiers.DomainOf(a);
        if (!await db.Domains.IgnoreQueryFilters().AnyAsync(x => x.TenantId == tenantId && x.Domain == domain && x.VerifiedAt != null && x.DeletedAt == null, ct))
        {
            throw AppException.Unprocessable("domain_not_verified");
        }

        return a;
    }

    // ---------------- Users ----------------

    public async Task SetManagerAsync(Guid tenantId, Guid userId, Guid? managerId, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        if (user.ManagerId == managerId)
        {
            return;
        }

        if (managerId is { } m)
        {
            // A person manages (owns, for a resource account — contract 1.19); a room or a shared mailbox manages nobody.
            if ((await FindUserAsync(tenantId, m, ct)).AccountType == AccountType.Resource)
            {
                throw AppException.Unprocessable("manager_not_a_person");
            }

            // No one manages themselves, directly or up the chain.
            var seen = new HashSet<Guid> { userId };
            for (Guid? cur = m; cur is { } c; )
            {
                if (!seen.Add(c))
                {
                    throw AppException.Unprocessable("manager_cycle");
                }

                cur = await db.Users.IgnoreQueryFilters().Where(u => u.Id == c).Select(u => u.ManagerId).FirstOrDefaultAsync(ct);
            }
        }

        await InTransactionAsync(async () =>
        {
            user.ManagerId = managerId;
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "updated", new { changed = ChangedManager }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.manager_set", "user", userId, null, new { managerId }), ct);
            await RecomputeDynamicForUserAsync(user, actor, ct);
            return true;
        }, ct);
    }

    public async Task SetOrgUnitAsync(Guid tenantId, Guid userId, Guid? orgUnitId, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        if (orgUnitId is { } ou)
        {
            await FindOrgUnitAsync(tenantId, ou, ct);
        }

        if (user.OrgUnitId == orgUnitId)
        {
            return;
        }

        await InTransactionAsync(async () =>
        {
            user.OrgUnitId = orgUnitId;
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "updated", new { changed = ChangedOrgUnit }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.org_unit_set", "user", userId, null, new { orgUnitId }), ct);
            await RecomputeDynamicForUserAsync(user, actor, ct);
            return true;
        }, ct);
    }

    public async Task<User> RenameUserAsync(Guid tenantId, Guid userId, string newUserPrincipalName, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        var upn = await AddressInTenantAsync(tenantId, newUserPrincipalName, "userPrincipalName", ct);
        if (string.Equals(upn, user.UserPrincipalName, StringComparison.OrdinalIgnoreCase))
        {
            return user;
        }

        await EnsureNotConfusableAsync(tenantId, userId, upn, null, ct);

        return await InTransactionAsync(async () =>
        {
            var old = user.UserPrincipalName;
            var addresses = await db.UserAddresses.IgnoreQueryFilters().Where(a => a.UserId == userId && a.DeletedAt == null).ToListAsync(ct);
            // The old name stays as an alias: mail to it keeps arriving (PROMPT 6.3).
            foreach (var a in addresses.Where(a => a.Type == AddressType.Primary))
            {
                a.Type = AddressType.Alias;
            }

            await db.SaveChangesAsync(ct);
            var existing = addresses.FirstOrDefault(a => string.Equals(a.Address, upn, StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                existing.Type = AddressType.Primary;
            }
            else
            {
                db.UserAddresses.Add(new UserAddress { TenantId = tenantId, UserId = userId, Address = upn, Type = AddressType.Primary });
            }

            user.UserPrincipalName = upn;
            user.UpnSkeleton = Confusables.Skeleton(upn);
            user.Mail = upn;
            await SaveUniqueAsync(ct, ("ux_users_upn", "upn_taken"), ("ux_user_addresses_address", "address_taken"));
            await ChangeAsync(tenantId, "user", userId, "updated", new { changed = ChangedName }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.renamed", "user", userId, new { upn = old }, new { upn }), ct);
            return user;
        }, ct);
    }

    public async Task AddAliasAsync(Guid tenantId, Guid userId, string address, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        var a = await AddressInTenantAsync(tenantId, address, "address", ct);
        await InTransactionAsync(async () =>
        {
            db.UserAddresses.Add(new UserAddress { TenantId = tenantId, UserId = userId, Address = a, Type = AddressType.Alias });
            await SaveUniqueAsync(ct, ("ux_user_addresses_address", "address_taken"));
            await ChangeAsync(tenantId, "user", userId, "updated", new { changed = ChangedAddresses }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.alias_added", "user", userId, null, new { address = a }), ct);
            return true;
        }, ct);
    }

    public async Task RemoveAliasAsync(Guid tenantId, Guid userId, string address, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        _ = Identifiers.TryNormalizeAddress(address, out var a);
        var row = await db.UserAddresses.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(x => x.UserId == userId && x.Address == a && x.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("address_not_found");
        if (row.Type == AddressType.Primary)
        {
            throw AppException.Unprocessable("address_is_primary");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "updated", new { changed = ChangedAddresses }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.alias_removed", "user", userId, null, new { address = a }), ct);
            return true;
        }, ct);
    }

    public async Task DeleteUserAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            await LockTenantAsync(tenantId, ct);
            // Under the tenant lock (BUG-119): two parallel removals of the last two administrators cannot both pass.
            await EnsureNotLastGlobalAdminAsync(tenantId, userId, ct);
            var before = await licensing.EffectiveAsync([userId], ct);
            // Soft delete: hidden everywhere, sessions end at once, addresses stay reserved until the person is purged.
            user.Status = UserStatus.Deleted;
            user.DeletedAt = now;
            user.DeletedRestoreUntil = now + RestoreWindow;
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            await db.SaveChangesAsync(ct);
            await EndSessionsAsync(userId, null, "user_deleted", ct);
            await ChangeAsync(tenantId, "user", userId, "deleted", new { restoreUntil = user.DeletedRestoreUntil, permanent = false }, ct, "user.deleted");
            await LicenseEventsAsync(tenantId, before, new Dictionary<Guid, LicenseSet> { [userId] = [] }, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.deleted", "user", userId, null, new { restoreUntil = user.DeletedRestoreUntil }), ct);
            return true;
        }, ct);
    }

    public async Task<User> RestoreUserAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == tenantId && u.DeletedAt != null && u.AccountType != AccountType.Partner, ct)
                   ?? throw AppException.NotFound("user_not_found");
        if (user.DeletedRestoreUntil is not { } until || until <= clock.GetUtcNow())
        {
            throw AppException.Conflict("user_restore_window_passed");
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            user.DeletedAt = null;
            user.DeletedRestoreUntil = null;
            user.Status = UserStatus.Active;
            // A unit can be deleted while its last people are deleted: they come back outside any unit (BUG-153).
            if (user.OrgUnitId is { } unit && !await db.OrgUnits.IgnoreQueryFilters().AnyAsync(o => o.Id == unit && o.DeletedAt == null, ct))
            {
                user.OrgUnitId = null;
            }

            await SaveUniqueAsync(ct, ("ux_users_upn", "upn_taken"), ("ux_users_external_id", "external_id_taken"));
            var after = await licensing.EffectiveAsync([userId], ct);
            await EnsureSeatsAsync(tenantId, after[userId], ct);
            await ChangeAsync(tenantId, "user", userId, "restored", new { }, ct, "user.restored");
            await LicenseEventsAsync(tenantId, new Dictionary<Guid, LicenseSet> { [userId] = [] }, after, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.restored", "user", userId, null, null), ct);
            return user;
        }, ct);
    }

    public async Task PurgeUserAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == tenantId && u.DeletedAt != null, ct)
                   ?? throw AppException.NotFound("user_not_found");
        var held = user.LegalHoldUntil is { } hold && hold > clock.GetUtcNow();
        // BUG-076: an account still active at an application with live outbound provisioning is switched off by the next run (the
        // person is deleted); purging first would forget its remote id and leave it active there for good. The automatic purge
        // retries on its next pass.
        if (await (from o in db.ProvisionedObjects.IgnoreQueryFilters()
                   join p in db.OutboundProvisionings.IgnoreQueryFilters() on o.ProvisioningId equals p.Id
                   where o.UserId == userId && o.Active && o.DeletedAt == null && p.Enabled && p.DeletedAt == null
                   select o.Id).AnyAsync(ct))
        {
            throw AppException.Conflict("user_still_provisioned");
        }

        await LeavePartnerRelationshipsAsync(userId, ct);

        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            // Everything that names the person goes; the audit chain keeps only the id (PROMPT 7: audit is append-only).
            // Under a legal hold a minimal record stays (id, sign-in name, name), no longer restorable, until the hold ends.
            await db.UserAddresses.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.Passwords.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.RecoveryCodes.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.MfaMethods.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.EmailTokens.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.KnownDevices.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.UserPhotos.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.MailMessages.Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.GroupMembers.IgnoreQueryFilters().Where(x => x.MemberUserId == userId).ExecuteDeleteAsync(ct);
            await db.GroupOwners.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.LicenseAssignments.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.AppRoleAssignments.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.ApiRoleAssignments.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            // Contract 1.46 (D124): the person's licence requests go; requests they decided keep the decision without naming them.
            await db.LicenseRequests.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.LicenseRequests.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.LicenseRequests.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.LicenseRequests.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // Contract 1.61 (D139): requests to join groups; those they decided keep the decision without naming them.
            await db.GroupJoinRequests.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.GroupJoinRequests.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.GroupJoinRequests.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.GroupJoinRequests.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // Contract 1.53 (D131): links to take over a group.
            await db.GroupOwnerClaims.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.GroupOwnerClaims.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.GroupOwnerClaims.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // Contract 1.87 (D170): customers they could enter (their accounts there are gone already), and the account when this is one.
            await db.PartnerPeople.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.PartnerPeople.IgnoreQueryFilters().Where(x => x.AccountId == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.AccountId, (Guid?)null), ct);
            await db.PartnerPeople.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.PartnerPeople.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            await db.PartnerRelationships.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.PartnerRelationships.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // Contract 1.42 (D115): runs of lifecycle workflows name the person.
            await db.LifecycleRuns.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            // Contract 1.42 (D113): the sign-up that created the account and any later one at its address.
            var addresses = new[] { user.UserPrincipalName, user.Mail ?? user.UserPrincipalName };
            await db.SignUpRequests.IgnoreQueryFilters().Where(x => x.UserId == userId || (x.TenantId == tenantId && addresses.Contains(x.Email)))
                .ExecuteDeleteAsync(ct);
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.Consents.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            // Contract 1.33: the person's consent requests go; requests they decided keep the decision without naming them.
            await db.ConsentRequests.IgnoreQueryFilters().Where(x => x.RequestedBy == userId).ExecuteDeleteAsync(ct);
            await db.ConsentRequests.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.ConsentRequests.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.ConsentRequests.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // Contract 1.34: blocks the person set stay (the organisation's decision) without naming them.
            await db.BlockedApplications.IgnoreQueryFilters().Where(x => x.BlockedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.BlockedBy, (Guid?)null), ct);
            await db.BlockedApplications.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.BlockedApplications.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // Contract 1.35: catalog reviews an operator decided keep the decision without naming them.
            await db.CatalogListings.IgnoreQueryFilters().Where(x => x.ReviewedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.ReviewedBy, (Guid?)null), ct);
            await db.CatalogListings.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.CatalogListings.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            // SAML Single Logout records of the person's sessions name them (NameID): gone with the sessions (docs/00 D51).
            var userSessions = db.Sessions.IgnoreQueryFilters().Where(x => x.UserId == userId).Select(x => x.Id);
            await db.SamlAppSessions.IgnoreQueryFilters().Where(x => userSessions.Contains(x.SessionId)).ExecuteDeleteAsync(ct);
            await db.FederatedSessions.IgnoreQueryFilters().Where(x => userSessions.Contains(x.SessionId)).ExecuteDeleteAsync(ct);
            await db.Sessions.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.Users.IgnoreQueryFilters().Where(x => x.ManagerId == userId).ExecuteUpdateAsync(x => x.SetProperty(v => v.ManagerId, (Guid?)null), ct);
            await db.AppPasswords.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.TemporaryAccessPasses.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.TemporaryAccessPasses.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.TermsAcceptances.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.UserRisks.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            // Contract 1.63 (D141): requests to activate a role; those they decided keep the decision without naming them.
            await db.RoleActivationRequests.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.RoleActivationRequests.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.RoleActivationRequests.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.RoleActivationRequests.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            await db.AdminRoleEligibilities.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.AppOwners.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            // docs/00 D103: the person's own review items go; as reviewer or author they become anonymous.
            await db.AccessReviewItems.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.AccessReviewItems.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.AccessReviews.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.Database.ExecuteSqlAsync($"UPDATE policy.access_reviews SET reviewer_ids = array_remove(reviewer_ids, {userId}) WHERE {userId} = ANY(reviewer_ids)", ct);
            // docs/00 D104: the person's package requests go; as approver they become anonymous.
            await db.AccessPackageAssignments.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.AccessPackageAssignments.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.AccessPackageAssignments.IgnoreQueryFilters().Where(x => x.FirstDecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.FirstDecidedBy, (Guid?)null), ct);
            await db.Database.ExecuteSqlAsync($"UPDATE policy.access_packages SET second_approver_ids = array_remove(second_approver_ids, {userId}) WHERE {userId} = ANY(second_approver_ids)", ct);
            await db.Database.ExecuteSqlAsync($"UPDATE policy.access_packages SET approver_ids = array_remove(approver_ids, {userId}) WHERE {userId} = ANY(approver_ids)", ct);
            // Later phases' traces of the person (docs/00 D27): federated links, pass-through checks, application assignments,
            // what was pushed to applications (switched off there before a purge is allowed, BUG-076), emergency access.
            await db.FederatedIdentities.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.PassThroughRequests.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.AppAssignments.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.ProvisionedObjects.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            await db.EmergencyAccounts.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            if (!held)
            {
                await db.LegalHolds.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteDeleteAsync(ct);
            }
            // Support grants for or by the person (docs/00 D41); the audit chain keeps that they happened.
            await db.SupportGrants.IgnoreQueryFilters().Where(x => x.UserId == userId || x.OperatorId == userId).ExecuteDeleteAsync(ct);
            await db.SupportRequests.IgnoreQueryFilters().Where(x => x.UserId == userId || x.OperatorId == userId).ExecuteDeleteAsync(ct);
            await db.SupportRequests.IgnoreQueryFilters().Where(x => x.DecidedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.DecidedBy, (Guid?)null), ct);
            await db.SupportRequests.IgnoreQueryFilters().Where(x => x.CreatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.CreatedBy, (Guid?)null), ct);
            await db.SupportRequests.IgnoreQueryFilters().Where(x => x.UpdatedBy == userId).ExecuteUpdateAsync(s => s.SetProperty(x => x.UpdatedBy, (Guid?)null), ct);
            if (held)
            {
                await db.Users.IgnoreQueryFilters().Where(x => x.Id == userId).ExecuteUpdateAsync(x => x
                    .SetProperty(v => v.DeletedRestoreUntil, (DateTimeOffset?)null).SetProperty(v => v.GivenName, (string?)null).SetProperty(v => v.FamilyName, (string?)null)
                    .SetProperty(v => v.JobTitle, (string?)null).SetProperty(v => v.Department, (string?)null).SetProperty(v => v.Office, (string?)null)
                    .SetProperty(v => v.MobilePhone, (string?)null).SetProperty(v => v.BusinessPhone, (string?)null).SetProperty(v => v.EmployeeId, (string?)null)
                    .SetProperty(v => v.EmployeeHireDate, (DateOnly?)null).SetProperty(v => v.EmployeeLeaveDate, (DateOnly?)null)
                    .SetProperty(v => v.PhotoKey, (string?)null).SetProperty(v => v.ManagerId, (Guid?)null).SetProperty(v => v.OrgUnitId, (Guid?)null)
                    .SetProperty(v => v.ExternalId, (string?)null)
                    .SetProperty(v => v.Pronouns, (string?)null).SetProperty(v => v.NamePronunciation, (string?)null).SetProperty(v => v.Extensions, "{}").SetProperty(v => v.SecurityAttributes, "{}"), ct);
                await audit.WriteAsync(Audit(actor, tenantId, "user.purged_minimal", "user", userId, null, new { legalHoldUntil = user.LegalHoldUntil }), ct);
                return true;
            }

            // Sign-in logs stay as statistics without the person: no user id, name hash, address or browser (D27).
            await db.SignInLogs.IgnoreQueryFilters().Where(x => x.UserId == userId).ExecuteUpdateAsync(x => x
                .SetProperty(v => v.UserId, (Guid?)null).SetProperty(v => v.UpnAttemptedHash, Array.Empty<byte>())
                .SetProperty(v => v.Ip, (string?)null).SetProperty(v => v.UserAgent, (string?)null), ct);
            // Earlier events of the person keep their place in the ordered stream, the subject id (products remove them with the
            // final event below) and every non-personal field (restoreUntil, permanent, kind, changed…), but lose the personal
            // ones (D27, contract 1.11: user.created's upn, mail, displayName).
            await db.Database.ExecuteSqlAsync($"""
                UPDATE events.outbox SET payload = payload - 'upn' - 'mail' - 'displayName'
                WHERE subject_type = 'user' AND subject_id = {userId}
                """, ct);
            await db.Users.IgnoreQueryFilters().Where(x => x.Id == userId).ExecuteDeleteAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "hard_deleted", new { restoreUntil = (DateTimeOffset?)null, permanent = true }, ct, "user.deleted");
            await audit.WriteAsync(Audit(actor, tenantId, "user.purged", "user", userId, null, null), ct);
            return true;
        }, ct);
    }

    public async Task ResetMfaAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            var removed = await db.MfaMethods.IgnoreQueryFilters().Where(m => m.UserId == userId && m.DeletedAt == null)
                .ExecuteUpdateAsync(m => m.SetProperty(x => x.DeletedAt, now).SetProperty(x => x.IsDefault, false), ct);
            await db.RecoveryCodes.IgnoreQueryFilters().Where(c => c.UserId == userId && c.DeletedAt == null)
                .ExecuteUpdateAsync(c => c.SetProperty(x => x.DeletedAt, now), ct);
            await db.KnownDevices.IgnoreQueryFilters().Where(d => d.UserId == userId)
                .ExecuteUpdateAsync(d => d.SetProperty(x => x.MfaRememberedUntil, (DateTimeOffset?)null), ct);
            // Whoever held the old factors must sign in again and register anew.
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            await db.SaveChangesAsync(ct);
            await EndSessionsAsync(userId, null, "mfa_reset", ct);
            if (removed > 0)
            {
                await ChangeAsync(tenantId, "user", userId, "credentials_changed", new { kind = "mfa_removed" }, ct, "user.credentials_changed");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "user.mfa_reset", "user", userId, null, new { removed }), ct);
            return true;
        }, ct);
    }

    public static readonly int[] PhotoSizes = [48, 96, 240];
    public const int MaxPhotoBytes = 256 * 1024;
    private static readonly string[] ChangedPhoto = ["photo"];

    public async Task SetPhotoAsync(Guid tenantId, Guid userId, IReadOnlyDictionary<int, byte[]>? sizes, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        var rows = new List<UserPhoto>();
        if (sizes is not null)
        {
            if (!PhotoSizes.All(sizes.ContainsKey) || sizes.Count != PhotoSizes.Length)
            {
                throw new ValidationFailedException([new FieldError("sizes", "photo_sizes_required")]);
            }

            foreach (var (size, bytes) in sizes)
            {
                var probe = bytes.Length is > 0 and <= MaxPhotoBytes ? Infrastructure.Text.ImageProbe.Probe(bytes) : null;
                if (probe is not { } p || p.Width != size || p.Height != size)
                {
                    throw new ValidationFailedException([new FieldError("sizes." + size, "photo_invalid", new Dictionary<string, object?> { ["size"] = size })]);
                }

                rows.Add(new UserPhoto { TenantId = tenantId, UserId = userId, Size = size, ContentType = p.ContentType, Content = bytes });
            }
        }

        await InTransactionAsync(async () =>
        {
            await db.UserPhotos.IgnoreQueryFilters().Where(x => x.UserId == userId && x.DeletedAt == null)
                .ExecuteUpdateAsync(x => x.SetProperty(v => v.DeletedAt, clock.GetUtcNow()), ct);
            db.UserPhotos.AddRange(rows);
            user.PhotoKey = rows.Count == 0 ? null : Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8));
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, "updated", new { changed = ChangedPhoto }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, rows.Count == 0 ? "user.photo_removed" : "user.photo_set", "user", userId, null, null), ct);
            return true;
        }, ct);
    }

    // ---------------- Groups ----------------

    public async Task<Group> CreateGroupAsync(Guid tenantId, NewGroup input, Actor actor, CancellationToken ct)
    {
        var name = Identifiers.CleanText(input.DisplayName);
        if (name.Length is 0 or > 256)
        {
            throw new ValidationFailedException([new FieldError("displayName", "display_name_invalid")]);
        }

        if (GroupNaming.Applies(input.Source))
        {
            // Contract 1.28 (B-22): the tenant's naming policy, at the one place every new group passes.
            name = GroupNaming.Apply(await policies.GroupAsync(tenantId, ct), name);
        }

        var mail = await GroupMailAsync(tenantId, input.Type, input.Mail, ct);
        EnsureGuestSetting(input.Type, input.AllowGuests);
        EnsureRoleAssignable(input);
        var rule = input.Membership == GroupMembership.Dynamic ? await ValidateRuleAsync(tenantId, input.DynamicRule, ct) : input.DynamicRule is null ? null
            : throw new ValidationFailedException([new FieldError("dynamicRule", "group_rule_only_dynamic")]);
        if (input.OrgUnitId is { } ou)
        {
            await FindOrgUnitAsync(tenantId, ou, ct);
        }

        var group = new Group
        {
            TenantId = tenantId,
            DisplayName = name,
            OrgUnitId = input.OrgUnitId,
            Description = Clean(input.Description),
            Mail = mail,
            Type = input.Type,
            Membership = input.Membership,
            DynamicRule = rule,
            Visibility = input.Visibility,
            AllowGuests = input.AllowGuests ?? false,
            AssignableToRoles = input.AssignableToRoles,
            Source = input.Source,
            ExternalId = Clean(input.ExternalId),
        };
        return await InTransactionAsync(async () =>
        {
            db.Groups.Add(group);
            if (mail is not null)
            {
                db.UserAddresses.Add(new UserAddress { TenantId = tenantId, GroupId = group.Id, Address = mail, Type = AddressType.Primary });
            }

            await SaveUniqueAsync(ct, ("ux_user_addresses_address", "group_mail_taken"), ("ux_groups_external_id", "external_id_taken"));
            await ChangeAsync(tenantId, "group", group.Id, "created",
                new { name, type = EnumConversions.ToUpperName(group.Type), mail, visibility = EnumConversions.ToUpperName(group.Visibility), allowGuests = group.GuestSetting },
                ct, "group.created");
            await audit.WriteAsync(Audit(actor, tenantId, "group.created", "group", group.Id, null, new { name, type = group.Type.ToString(), mail, rule, group.OrgUnitId, allowGuests = group.GuestSetting, group.AssignableToRoles }), ct);
            if (rule is not null)
            {
                await RecomputeDynamicGroupAsync(group, actor, ct);
            }

            return group;
        }, ct);
    }

    public async Task<Group> UpdateGroupAsync(Guid tenantId, Guid groupId, GroupPatch patch, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        var changed = new List<string>();
        if (patch.DisplayName is { } dn)
        {
            var n = Identifiers.CleanText(dn);
            if (n.Length is 0 or > 256)
            {
                throw new ValidationFailedException([new FieldError("displayName", "display_name_invalid")]);
            }

            if (n != group.DisplayName && GroupNaming.Applies(group.Source))
            {
                // Contract 1.28: a rename follows the naming policy too (the stored name carries prefix and suffix).
                n = GroupNaming.Apply(await policies.GroupAsync(tenantId, ct), n);
            }

            if (n != group.DisplayName)
            {
                group.DisplayName = n;
                changed.Add("displayName");
            }
        }

        if (patch.Description is { } desc && Clean(desc) != group.Description)
        {
            group.Description = Clean(desc);
            changed.Add("description");
        }

        if (patch.Visibility is { } vis && vis != group.Visibility)
        {
            group.Visibility = vis;
            changed.Add("visibility");
        }

        var ruleChanged = false;
        EnsureGuestSetting(group.Type, patch.AllowGuests);
        if (patch.AllowGuests is { } guests && guests != group.AllowGuests)
        {
            // Guests who are in stay (contract 1.84); a dynamic group follows the new setting at once.
            group.AllowGuests = guests;
            changed.Add("allowGuests");
            ruleChanged = group.Membership == GroupMembership.Dynamic;
        }

        if (patch.DynamicRule is { } r)
        {
            if (group.Membership != GroupMembership.Dynamic)
            {
                throw new ValidationFailedException([new FieldError("dynamicRule", "group_rule_only_dynamic")]);
            }

            var rule = await ValidateRuleAsync(tenantId, r, ct);
            if (rule != group.DynamicRule)
            {
                group.DynamicRule = rule;
                changed.Add("dynamicRule");
                ruleChanged = true;
            }
        }

        string? newMail = null;
        if (patch.Mail is { } m && !string.Equals(m, group.Mail ?? "", StringComparison.OrdinalIgnoreCase))
        {
            newMail = await GroupMailAsync(tenantId, group.Type, m.Length == 0 ? null : m, ct);
            changed.Add("mail");
        }

        if (changed.Count == 0)
        {
            return group;
        }

        return await InTransactionAsync(async () =>
        {
            if (changed.Contains("mail"))
            {
                // The old primary address is given up; aliases stay (contract 1.44). An alias chosen as the new address becomes the primary one.
                await db.UserAddresses.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == null && a.Type == AddressType.Primary)
                    .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
                group.Mail = newMail;
                var alias = await db.UserAddresses.IgnoreQueryFilters()
                    .FirstOrDefaultAsync(a => a.GroupId == groupId && a.DeletedAt == null && a.Type == AddressType.Alias && a.Address == newMail, ct);
                if (alias is not null)
                {
                    alias.Type = AddressType.Primary;
                }
                else if (newMail is not null)
                {
                    db.UserAddresses.Add(new UserAddress { TenantId = tenantId, GroupId = groupId, Address = newMail, Type = AddressType.Primary });
                }
            }

            await SaveUniqueAsync(ct, ("ux_user_addresses_address", "group_mail_taken"));
            await ChangeAsync(tenantId, "group", groupId, "updated", new { changed }, ct, "group.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "group.updated", "group", groupId, null, new { changed }), ct);
            if (ruleChanged)
            {
                await RecomputeDynamicGroupAsync(group, actor, ct);
            }

            return group;
        }, ct);
    }

    public async Task<Group> SetGroupOrgUnitAsync(Guid tenantId, Guid groupId, Guid? orgUnitId, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (orgUnitId is { } ou)
        {
            await FindOrgUnitAsync(tenantId, ou, ct);
        }

        if (group.OrgUnitId == orgUnitId)
        {
            return group;
        }

        var before = group.OrgUnitId;
        return await InTransactionAsync(async () =>
        {
            group.OrgUnitId = orgUnitId;
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "group", groupId, "updated", new { changed = ChangedOrgUnit }, ct, "group.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "group.org_unit_set", "group", groupId, new { orgUnitId = before }, new { orgUnitId }), ct);
            return group;
        }, ct);
    }

    public async Task<Group> AddGroupAliasAsync(Guid tenantId, Guid groupId, string address, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (group.Mail is null)
        {
            throw new ValidationFailedException([new FieldError("address", "group_mail_not_allowed")]);
        }

        var a = await AddressInTenantAsync(tenantId, address, "address", ct);
        return await InTransactionAsync(async () =>
        {
            db.UserAddresses.Add(new UserAddress { TenantId = tenantId, GroupId = groupId, Address = a, Type = AddressType.Alias });
            await SaveUniqueAsync(ct, ("ux_user_addresses_address", "address_taken"));
            await ChangeAsync(tenantId, "group", groupId, "updated", new { changed = ChangedAddresses }, ct, "group.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "group.alias_added", "group", groupId, null, new { address = a }), ct);
            return group;
        }, ct);
    }

    public async Task<Group> RemoveGroupAliasAsync(Guid tenantId, Guid groupId, string address, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        _ = Identifiers.TryNormalizeAddress(address, out var a);
        var row = await db.UserAddresses.IgnoreQueryFilters().FirstOrDefaultAsync(x => x.GroupId == groupId && x.Address == a && x.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("address_not_found");
        if (row.Type == AddressType.Primary)
        {
            throw AppException.Unprocessable("address_is_primary");
        }

        return await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "group", groupId, "updated", new { changed = ChangedAddresses }, ct, "group.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "group.alias_removed", "group", groupId, new { address = a }, null), ct);
            return group;
        }, ct);
    }

    public async Task DeleteGroupAsync(Guid tenantId, Guid groupId, Actor actor, CancellationToken ct, string? reason = null)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            await LockTenantAsync(tenantId, ct);
            var users = await DirectUsersAsync(groupId, ct);
            var before = await licensing.EffectiveAsync(users, ct);
            group.DeletedAt = now;
            // Contract 1.25 (B-19): restorable for the same window as people; links below share its deletion time.
            group.RestoreUntil = now + RestoreWindow;
            await db.SaveChangesAsync(ct);
            await db.GroupMembers.IgnoreQueryFilters().Where(m => (m.GroupId == groupId || m.MemberGroupId == groupId) && m.DeletedAt == null)
                .ExecuteUpdateAsync(m => m.SetProperty(x => x.DeletedAt, now), ct);
            await db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == groupId && o.DeletedAt == null).ExecuteUpdateAsync(o => o.SetProperty(x => x.DeletedAt, now), ct);
            await db.UserAddresses.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == null).ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == null).ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.AppRoleAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == null).ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await db.ApiRoleAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.DeletedAt == null).ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await ChangeAsync(tenantId, "group", groupId, "deleted", reason is null
                ? new { restoreUntil = group.RestoreUntil, permanent = false }
                : (object)new { restoreUntil = group.RestoreUntil, permanent = false, reason }, ct, "group.deleted");
            await LicenseEventsAsync(tenantId, before, await licensing.EffectiveAsync(users, ct), ct);
            await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.GroupId == groupId && a.UserId == null && a.DeletedAt == null)
                .ExecuteUpdateAsync(a => a.SetProperty(x => x.DeletedAt, now), ct);
            await SyncGroupRolesAsync(group, actor, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "group.deleted", "group", groupId, null, new { group.DisplayName, reason }), ct);
            return true;
        }, ct);
    }

    public async Task AddMemberAsync(Guid tenantId, Guid groupId, Guid? userId, Guid? memberGroupId, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (group.Membership == GroupMembership.Dynamic)
        {
            throw AppException.Unprocessable("group_is_dynamic");
        }

        if ((userId is null) == (memberGroupId is null))
        {
            throw new ValidationFailedException([new FieldError("member", "member_invalid")]);
        }

        if (userId is { } u)
        {
            await FindUserAsync(tenantId, u, ct);
        }
        else
        {
            await FindGroupAsync(tenantId, memberGroupId!.Value, ct);
        }

        await InTransactionAsync(async () =>
        {
            // One lock per tenant for membership changes: two parallel nestings cannot together close a cycle.
            await LockTenantAsync(tenantId, ct);
            await EnsureMayJoinAsync(group, userId is { } joining ? [joining] : [], memberGroupId is not null, ct);
            if (memberGroupId is { } child)
            {
                if (child == groupId || (await graph.DescendantGroupsAsync(child, ct)).Contains(groupId))
                {
                    throw AppException.Unprocessable("group_nesting_cycle");
                }

                if (await graph.DepthAboveAsync(groupId, ct) + 1 + await graph.DepthBelowAsync(child, ct) > GroupGraph.MaxDepth)
                {
                    throw AppException.Unprocessable("group_nesting_too_deep");
                }
            }

            var users = userId is { } one ? [one] : new List<Guid>();
            var before = await licensing.EffectiveAsync(users, ct);
            db.GroupMembers.Add(new GroupMember { TenantId = tenantId, GroupId = groupId, MemberUserId = userId, MemberGroupId = memberGroupId });
            await SaveUniqueAsync(ct, ("ux_group_members_user", "member_exists"), ("ux_group_members_group", "member_exists"));
            var after = await licensing.EffectiveAsync(users, ct);
            await EnsureSeatsAsync(tenantId, after.Values.SelectMany(x => x).ToHashSet(StringComparer.Ordinal), ct);
            await MembershipChangedAsync(tenantId, groupId, [(userId is null ? "group" : "user", userId ?? memberGroupId!.Value)], [], ct);
            await LicenseEventsAsync(tenantId, before, after, ct);
            await SyncGroupRolesAsync(group, actor, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "group.member_added", "group", groupId, null, new { userId, groupId = memberGroupId }), ct);
            return true;
        }, ct);
    }

    public async Task RemoveMemberAsync(Guid tenantId, Guid groupId, Guid memberId, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        if (group.Membership == GroupMembership.Dynamic)
        {
            throw AppException.Unprocessable("group_is_dynamic");
        }

        var row = await db.GroupMembers.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(m => m.GroupId == groupId && (m.MemberUserId == memberId || m.MemberGroupId == memberId) && m.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("member_not_found");
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var users = row.MemberUserId is { } u ? [u] : new List<Guid>();
            var before = await licensing.EffectiveAsync(users, ct);
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await MembershipChangedAsync(tenantId, groupId, [], [(row.MemberUserId is null ? "group" : "user", memberId)], ct);
            await LicenseEventsAsync(tenantId, before, await licensing.EffectiveAsync(users, ct), ct);
            await SyncGroupRolesAsync(group, actor, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "group.member_removed", "group", groupId, null, new { memberId }), ct);
            return true;
        }, ct);
    }

    public async Task AddOwnerAsync(Guid tenantId, Guid groupId, Guid userId, Actor actor, CancellationToken ct)
    {
        await FindGroupAsync(tenantId, groupId, ct);
        await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            // The tenant's lock: a member taking over a group without an owner (contract 1.53) sees this one.
            await LockTenantAsync(tenantId, ct);
            db.GroupOwners.Add(new GroupOwner { TenantId = tenantId, GroupId = groupId, UserId = userId });
            await SaveUniqueAsync(ct, ("ux_group_owners", "owner_exists"));
            await ChangeAsync(tenantId, "group", groupId, "updated", new { changed = ChangedOwners }, ct, "group.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "group.owner_added", "group", groupId, null, new { userId }), ct);
            return true;
        }, ct);
    }

    public async Task RemoveOwnerAsync(Guid tenantId, Guid groupId, Guid userId, Actor actor, CancellationToken ct)
    {
        await FindGroupAsync(tenantId, groupId, ct);
        var row = await db.GroupOwners.IgnoreQueryFilters().FirstOrDefaultAsync(o => o.GroupId == groupId && o.UserId == userId && o.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("owner_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "group", groupId, "updated", new { changed = ChangedOwners }, ct, "group.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "group.owner_removed", "group", groupId, null, new { userId }), ct);
            return true;
        }, ct);
    }

    private async Task<Group> FindGroupAsync(Guid tenantId, Guid groupId, CancellationToken ct) =>
        await db.Groups.IgnoreQueryFilters().FirstOrDefaultAsync(g => g.Id == groupId && g.TenantId == tenantId && g.DeletedAt == null, ct)
        ?? throw AppException.NotFound("group_not_found");

    private async Task<string?> GroupMailAsync(Guid tenantId, GroupType type, string? mail, CancellationToken ct)
    {
        // Distribution and mail-enabled security groups have an address; plain security groups have none.
        if (type == GroupType.Security)
        {
            return string.IsNullOrEmpty(mail) ? null : throw new ValidationFailedException([new FieldError("mail", "group_mail_not_allowed")]);
        }

        return string.IsNullOrEmpty(mail)
            ? throw new ValidationFailedException([new FieldError("mail", "group_mail_required")])
            : await AddressInTenantAsync(tenantId, mail, "mail", ct);
    }

    private static void EnsureGuestSetting(GroupType type, bool? allowGuests)
    {
        if (allowGuests is not null && type != GroupType.Collaboration)
        {
            throw new ValidationFailedException([new FieldError("allowGuests", "group_guest_setting_not_allowed")]);
        }
    }

    /// <summary>
    /// Contract 1.84 (docs/00 D167): a collaboration group holds people only, and guests only when it allows them. Every way that adds members
    /// by hand or by synchronisation passes here; dynamic groups apply the same rule in <see cref="TakesGuests"/>.
    /// </summary>
    private async Task EnsureMayJoinAsync(Group group, IReadOnlyCollection<Guid> users, bool groups, CancellationToken ct)
    {
        if (group.AssignableToRoles)
        {
            if (groups)
            {
                throw AppException.Unprocessable("group_nesting_not_allowed");
            }

            // Guests and resource accounts never hold an admin role.
            if (users.Count > 0 && await db.Users.IgnoreQueryFilters().AnyAsync(u => users.Contains(u.Id) && u.AccountType != AccountType.Member, ct))
            {
                throw AppException.Unprocessable("group_role_members_only");
            }
        }

        if (group.Type != GroupType.Collaboration)
        {
            return;
        }

        if (groups)
        {
            throw AppException.Unprocessable("group_nesting_not_allowed");
        }

        if (users.Count > 0 && (!group.AllowGuests || await CollaborationGuests.BlockedAsync(db, group.TenantId, ct)) && await db.Users.IgnoreQueryFilters().AnyAsync(u => users.Contains(u.Id) && u.AccountType == AccountType.Guest, ct))
        {
            throw AppException.Unprocessable("group_guests_not_allowed");
        }
    }

    private static bool TakesGuests(GroupType type, bool allowGuests) => type != GroupType.Collaboration || allowGuests;

    private async Task<string> ValidateRuleAsync(Guid tenantId, string? rule, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(rule))
        {
            throw new ValidationFailedException([new FieldError("dynamicRule", "group_rule_required")]);
        }

        try
        {
            Filter.Parse(rule, await db.WithExtensionsAsync(tenantId, FilterAttributes.DynamicRule, rule, ct));
        }
        catch (AppException ex)
        {
            throw new ValidationFailedException([new FieldError("dynamicRule", "group_rule_invalid", ex.Args)]);
        }

        return rule.Trim();
    }

    private Task<List<Guid>> DirectUsersAsync(Guid groupId, CancellationToken ct) =>
        db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == groupId && m.MemberUserId != null && m.DeletedAt == null)
            .Select(m => m.MemberUserId!.Value).ToListAsync(ct);

    /// <summary>change_log (payload for groups/delta) and the group.membership_changed event.</summary>
    private async Task MembershipChangedAsync(Guid tenantId, Guid groupId, IReadOnlyList<(string Type, Guid Id)> added, IReadOnlyList<(string Type, Guid Id)> removed,
        CancellationToken ct)
    {
        if (added.Count == 0 && removed.Count == 0)
        {
            return;
        }

        var payload = new
        {
            added = added.Select(a => new { type = a.Type, id = a.Id }).ToList(),
            removed = removed.Select(a => new { type = a.Type, id = a.Id }).ToList(),
        };
        await ChangeAsync(tenantId, "group", groupId, "members", payload, ct, "group.membership_changed", logPayload: payload);
    }

    /// <summary>Re-evaluates every dynamic group of the tenant for one person (after a change of their attributes).</summary>
    private async Task RecomputeDynamicForUserAsync(User user, Actor actor, CancellationToken ct)
    {
        var groups = await db.Groups.IgnoreQueryFilters()
            .Where(g => g.TenantId == user.TenantId && g.Membership == GroupMembership.Dynamic && g.DeletedAt == null && g.DynamicRule != null)
            .Select(g => new { g.Id, g.DynamicRule, g.Type, g.AllowGuests }).ToListAsync(ct);
        if (groups.Count == 0)
        {
            return;
        }

        await LockTenantAsync(user.TenantId, ct);
        var guestsBlocked = user.AccountType == AccountType.Guest && await CollaborationGuests.BlockedAsync(db, user.TenantId, ct);
        var current = (await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == user.Id && m.DeletedAt == null)
            .Select(m => m.GroupId).ToListAsync(ct)).ToHashSet();
        var before = await licensing.EffectiveAsync([user.Id], ct);
        var changes = new List<(Guid Group, bool Added)>();
        var attributes = await db.WithExtensionsAsync(user.TenantId, FilterAttributes.DynamicRule, string.Join('\n', groups.Select(g => g.DynamicRule)), ct);
        // The same rule text means the same test only where the extension attributes have the same types.
        var types = string.Join(',', attributes.Where(a => a.Key.StartsWith(ExtensionAttributes.FilterPrefix, StringComparison.Ordinal))
            .OrderBy(a => a.Key, StringComparer.Ordinal).Select(a => $"{a.Key}:{a.Value.Kind}"));
        foreach (var g in groups)
        {
            var key = g.DynamicRule!.Contains(ExtensionAttributes.FilterPrefix, StringComparison.Ordinal) ? g.DynamicRule + "\n" + types : g.DynamicRule;
            var match = user.DeletedAt is null && user.AccountType != AccountType.Partner && (user.AccountType != AccountType.Guest || TakesGuests(g.Type, g.AllowGuests)) && CompiledRules.GetOrAdd(key, _ => Filter.Parse(g.DynamicRule, attributes).Compile())(user);
            // docs/00 D171: the organisation keeps guests out; one who is in already stays.
            if (match && !current.Contains(g.Id) && !(guestsBlocked && g.Type == GroupType.Collaboration))
            {
                db.GroupMembers.Add(new GroupMember { TenantId = user.TenantId, GroupId = g.Id, MemberUserId = user.Id });
                changes.Add((g.Id, true));
            }
            else if (!match && current.Contains(g.Id))
            {
                await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == g.Id && m.MemberUserId == user.Id && m.DeletedAt == null)
                    .ExecuteUpdateAsync(m => m.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
                changes.Add((g.Id, false));
            }
        }

        if (changes.Count == 0)
        {
            return;
        }

        await SaveUniqueAsync(ct, ("ux_group_members_user", "member_exists"));
        var after = await licensing.EffectiveAsync([user.Id], ct);
        await EnsureSeatsAsync(user.TenantId, after[user.Id], ct);
        foreach (var (g, added) in changes)
        {
            await MembershipChangedAsync(user.TenantId, g, added ? [("user", user.Id)] : [], added ? [] : [("user", user.Id)], ct);
        }

        await LicenseEventsAsync(user.TenantId, before, after, ct);
        await audit.WriteAsync(Audit(actor, user.TenantId, "group.dynamic_recomputed", "user", user.Id, null,
            new { added = changes.Where(c => c.Added).Select(c => c.Group), removed = changes.Where(c => !c.Added).Select(c => c.Group) }), ct);
    }

    /// <summary>Re-evaluates a dynamic group for every person of the tenant (after its rule changed), in SQL.</summary>
    private async Task RecomputeDynamicGroupAsync(Group group, Actor actor, CancellationToken ct)
    {
        await LockTenantAsync(group.TenantId, ct);
        var rule = Filter.Parse(group.DynamicRule!, await db.WithExtensionsAsync(group.TenantId, FilterAttributes.DynamicRule, group.DynamicRule!, ct));
        var guests = TakesGuests(group.Type, group.AllowGuests);
        var matching = (await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == group.TenantId && u.DeletedAt == null && u.AccountType != AccountType.Partner && (guests || u.AccountType != AccountType.Guest)).Where(rule)
            .Select(u => u.Id).ToListAsync(ct)).ToHashSet();
        var current = (await DirectUsersAsync(group.Id, ct)).ToHashSet();
        var add = matching.Except(current).ToList();
        if (add.Count > 0 && group.Type == GroupType.Collaboration && await CollaborationGuests.BlockedAsync(db, group.TenantId, ct))
        {
            // docs/00 D171: the organisation keeps guests out; those who are in already stay.
            add = await db.Users.IgnoreQueryFilters().Where(u => add.Contains(u.Id) && u.AccountType != AccountType.Guest).Select(u => u.Id).ToListAsync(ct);
        }

        var remove = current.Except(matching).ToList();
        if (add.Count == 0 && remove.Count == 0)
        {
            return;
        }

        var touched = add.Concat(remove).ToList();
        var before = await licensing.EffectiveAsync(touched, ct);
        foreach (var u in add)
        {
            db.GroupMembers.Add(new GroupMember { TenantId = group.TenantId, GroupId = group.Id, MemberUserId = u });
        }

        if (remove.Count > 0)
        {
            await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == group.Id && m.MemberUserId != null && remove.Contains(m.MemberUserId.Value) && m.DeletedAt == null)
                .ExecuteUpdateAsync(m => m.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
        }

        await SaveUniqueAsync(ct, ("ux_group_members_user", "member_exists"));
        var after = await licensing.EffectiveAsync(touched, ct);
        await EnsureSeatsAsync(group.TenantId, after.Values.SelectMany(x => x).ToHashSet(StringComparer.Ordinal), ct);
        await MembershipChangedAsync(group.TenantId, group.Id, add.Select(u => ("user", u)).ToList(), remove.Select(u => ("user", u)).ToList(), ct);
        await LicenseEventsAsync(group.TenantId, before, after, ct);
        await audit.WriteAsync(Audit(actor, group.TenantId, "group.dynamic_recomputed", "group", group.Id, null, new { added = add.Count, removed = remove.Count }), ct);
    }

    // ---------------- Organisational units ----------------

    public async Task<OrgUnit> CreateOrgUnitAsync(Guid tenantId, string name, Guid? parentId, Actor actor, CancellationToken ct)
    {
        var n = Identifiers.CleanText(name);
        if (n.Length is 0 or > 256)
        {
            throw new ValidationFailedException([new FieldError("name", "org_unit_name_invalid")]);
        }

        if (parentId is { } p)
        {
            await FindOrgUnitAsync(tenantId, p, ct);
            if (await OrgUnitDepthAsync(p, ct) >= MaxOrgUnitDepth)
            {
                throw AppException.Unprocessable("org_unit_too_deep");
            }
        }

        var ou = new OrgUnit { TenantId = tenantId, Name = n, ParentId = parentId };
        return await InTransactionAsync(async () =>
        {
            db.OrgUnits.Add(ou);
            await SaveUniqueAsync(ct, ("ux_org_units_name", "org_unit_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, "org_unit.created", "org_unit", ou.Id, null, new { name = n, parentId }), ct);
            // Contract 1.19 (R4 of BlueDrive): products follow the unit tree by events (and GET /directory/v1/orgUnits).
            await ChangeAsync(tenantId, "org_unit", ou.Id, "created", new { id = ou.Id, parentId, name = n }, ct, "org_unit.created");
            return ou;
        }, ct);
    }

    public async Task<OrgUnit> UpdateOrgUnitAsync(Guid tenantId, Guid id, string? name, Guid? parentId, bool moveToRoot, Actor actor, CancellationToken ct)
    {
        var ou = await FindOrgUnitAsync(tenantId, id, ct);
        var before = new { ou.Name, ou.ParentId };
        if (name is not null)
        {
            var n = Identifiers.CleanText(name);
            if (n.Length is 0 or > 256)
            {
                throw new ValidationFailedException([new FieldError("name", "org_unit_name_invalid")]);
            }

            ou.Name = n;
        }

        if (moveToRoot)
        {
            ou.ParentId = null;
        }
        else if (parentId is { } p && p != ou.ParentId)
        {
            await FindOrgUnitAsync(tenantId, p, ct);
            // Not under itself or one of its own children.
            for (Guid? cur = p; cur is { } c; cur = await db.OrgUnits.IgnoreQueryFilters().Where(o => o.Id == c).Select(o => o.ParentId).FirstOrDefaultAsync(ct))
            {
                if (c == id)
                {
                    throw AppException.Unprocessable("org_unit_cycle");
                }
            }

            ou.ParentId = p;
        }

        return await InTransactionAsync(async () =>
        {
            await SaveUniqueAsync(ct, ("ux_org_units_name", "org_unit_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, "org_unit.updated", "org_unit", id, before, new { ou.Name, ou.ParentId }), ct);
            await ChangeAsync(tenantId, "org_unit", id, "updated", new { id, parentId = ou.ParentId, name = ou.Name }, ct, "org_unit.updated");
            return ou;
        }, ct);
    }

    public async Task DeleteOrgUnitAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var ou = await FindOrgUnitAsync(tenantId, id, ct);
        if (await db.OrgUnits.IgnoreQueryFilters().AnyAsync(o => o.ParentId == id && o.DeletedAt == null, ct) ||
            await db.Users.IgnoreQueryFilters().AnyAsync(u => u.OrgUnitId == id && u.DeletedAt == null, ct) ||
            await db.Groups.IgnoreQueryFilters().AnyAsync(g => g.OrgUnitId == id && g.DeletedAt == null, ct) ||
            await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.ScopeId == id && a.DeletedAt == null, ct))
        {
            throw AppException.Conflict("org_unit_not_empty");
        }

        await InTransactionAsync(async () =>
        {
            ou.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "org_unit.deleted", "org_unit", id, new { ou.Name }, null), ct);
            await ChangeAsync(tenantId, "org_unit", id, "deleted", new { id }, ct, "org_unit.deleted");
            return true;
        }, ct);
    }

    private async Task<OrgUnit> FindOrgUnitAsync(Guid tenantId, Guid id, CancellationToken ct) =>
        await db.OrgUnits.IgnoreQueryFilters().FirstOrDefaultAsync(o => o.Id == id && o.TenantId == tenantId && o.DeletedAt == null, ct)
        ?? throw AppException.NotFound("org_unit_not_found");

    private async Task<int> OrgUnitDepthAsync(Guid id, CancellationToken ct)
    {
        var depth = 0;
        for (Guid? cur = id; cur is { } c && depth <= MaxOrgUnitDepth; depth++)
        {
            cur = await db.OrgUnits.IgnoreQueryFilters().Where(o => o.Id == c).Select(o => o.ParentId).FirstOrDefaultAsync(ct);
        }

        return depth;
    }

    // ---------------- Licences ----------------

    public async Task<Subscription> SetSubscriptionAsync(Guid tenantId, string sku, int seats, DateTimeOffset? validTo, Actor actor, CancellationToken ct, bool isTrial = false,
        IReadOnlyDictionary<string, long>? limits = null)
    {
        // Contract 1.20: null keeps the subscription's limits; an empty set goes back to the SKU's defaults.
        SkuLimits.Check(limits, "limits");
        if (isTrial && validTo is null)
        {
            throw new ValidationFailedException([new FieldError("validTo", "subscription_trial_needs_end")]);
        }

        if (!(await licensing.SkuOwnersAsync(ct)).ContainsKey(sku))
        {
            throw new ValidationFailedException([new FieldError("sku", "license_sku_unknown")]);
        }

        if (seats is < 0 or > 1_000_000)
        {
            throw new ValidationFailedException([new FieldError("seats", "policy_value_out_of_range", new Dictionary<string, object?> { ["min"] = 0, ["max"] = 1_000_000 })]);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await db.Subscriptions.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.TenantId == tenantId && s.ProductSku == sku && s.DeletedAt == null, ct);
            if (row is null)
            {
                row = new Subscription { TenantId = tenantId, ProductSku = sku, ValidFrom = clock.GetUtcNow() };
                db.Subscriptions.Add(row);
            }

            var before = new { row.Seats, row.ValidTo, row.IsTrial, Status = EnumConversions.ToUpperName(row.Status) };
            var now = clock.GetUtcNow();
            var wasLive = db.Entry(row).State != EntityState.Added && Licensing.Live(row, now);
            // Fewer seats than in use is refused: the administrator frees seats first (no one loses a product silently).
            if (row.ValidTo != validTo)
            {
                row.ExpiryWarnedAt = null;
            }

            row.Seats = seats;
            row.ValidTo = validTo;
            if (limits is not null)
            {
                row.Limits = limits.Count == 0 ? null : JsonSerializer.Serialize(limits);
            }

            row.IsTrial = isTrial;
            row.Status = SubscriptionStatus.Active;
            await db.SaveChangesAsync(ct);
            // Renewing a lapsed subscription (or ending one by a date in the past) changes what the holders may use (docs/05 7.2).
            await SubscriptionEventsAsync(tenantId, sku, wasLive, Licensing.Live(row, now), ct);
            await SubscriptionChangedAsync(row, Licensing.Live(row, now), ct);
            if (await licensing.SeatsUsedAsync(tenantId, sku, ct) > await licensing.SeatsBoughtAsync(tenantId, sku, clock.GetUtcNow(), ct))
            {
                throw AppException.Conflict("license_seats_in_use");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "license.subscription_set", "subscription", row.Id, before, new { sku, seats, validTo, isTrial }), ct);
            return row;
        }, ct);
    }

    public async Task AssignLicenseAsync(Guid tenantId, Guid? userId, Guid? groupId, string sku, Actor actor, CancellationToken ct, string? reason = null,
        IReadOnlyList<string>? disabledPlans = null)
    {
        // Contract 1.19: a resource account takes no seat and holds no licence (group licences pass it by, Licensing).
        if (userId is { } holder && await db.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == holder && (u.AccountType == AccountType.Resource || u.AccountType == AccountType.Partner), ct))
        {
            throw AppException.Unprocessable("resource_account_unlicensed");
        }

        var users = await LicenseHoldersAsync(tenantId, userId, groupId, ct);
        if (!(await licensing.SkuOwnersAsync(ct)).ContainsKey(sku))
        {
            throw new ValidationFailedException([new FieldError("sku", "license_sku_unknown")]);
        }

        var off = await CheckPlansAsync(sku, disabledPlans ?? [], ct);
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var before = await licensing.EffectiveAsync(users, ct);
            db.LicenseAssignments.Add(new LicenseAssignment { TenantId = tenantId, UserId = userId, GroupId = groupId, ProductSku = sku, DisabledPlans = off });
            await SaveUniqueAsync(ct, ("ux_license_assignments_user", "license_already_assigned"), ("ux_license_assignments_group", "license_already_assigned"));
            await EnsureSeatsAsync(tenantId, new HashSet<string>(StringComparer.Ordinal) { sku }, ct);
            await LicenseEventsAsync(tenantId, before, await licensing.EffectiveAsync(users, ct), ct);
            await audit.WriteAsync(Audit(actor, tenantId, "license.assigned", userId is null ? "group" : "user", userId ?? groupId!.Value, null,
                off is not null ? new { sku, reason, disabledPlans = off } : reason is null ? new { sku } : (object)new { sku, reason }), ct);
            return true;
        }, ct);
    }

    public async Task SetLicensePlansAsync(Guid tenantId, Guid? userId, Guid? groupId, string sku, IReadOnlyList<string> disabledPlans, Actor actor, CancellationToken ct)
    {
        var users = await LicenseHoldersAsync(tenantId, userId, groupId, ct);
        var off = await CheckPlansAsync(sku, disabledPlans, ct);
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await db.LicenseAssignments.IgnoreQueryFilters()
                          .FirstOrDefaultAsync(a => a.TenantId == tenantId && a.UserId == userId && a.GroupId == groupId && a.ProductSku == sku && a.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("license_not_assigned");
            var was = row.DisabledPlans;
            if ((was ?? []).ToHashSet(StringComparer.Ordinal).SetEquals(off ?? []))
            {
                return true;
            }

            var before = await licensing.EffectiveAsync(users, ct);
            row.DisabledPlans = off;
            await db.SaveChangesAsync(ct);
            await LicenseEventsAsync(tenantId, before, await licensing.EffectiveAsync(users, ct), ct);
            await audit.WriteAsync(Audit(actor, tenantId, "license.plans_changed", userId is null ? "group" : "user", userId ?? groupId!.Value,
                new { sku, disabledPlans = was ?? [] }, new { sku, disabledPlans = off ?? [] }), ct);
            return true;
        }, ct);
    }

    /// <summary>The list to store (sorted, once each); null = nothing off. Only plans the product declares for the SKU.</summary>
    private async Task<List<string>?> CheckPlansAsync(string sku, IReadOnlyList<string> disabled, CancellationToken ct)
    {
        if (disabled.Count == 0)
        {
            return null;
        }

        var owner = (await licensing.SkuOwnersAsync(ct)).TryGetValue(sku, out var id) ? id : Guid.Empty;
        var declared = ServicePlans.Of(await db.ApiResources.IgnoreQueryFilters().Where(r => r.Id == owner).Select(r => r.ServicePlans).FirstOrDefaultAsync(ct), sku)
            .Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        return disabled.All(p => p is not null && declared.Contains(p)) ? disabled.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList()
            : throw new ValidationFailedException([new FieldError("disabledPlans", "service_plan_unknown")]);
    }

    public async Task RemoveLicenseAsync(Guid tenantId, Guid? userId, Guid? groupId, string sku, Actor actor, CancellationToken ct)
    {
        var users = await LicenseHoldersAsync(tenantId, userId, groupId, ct);
        var row = await db.LicenseAssignments.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(a => a.TenantId == tenantId && a.UserId == userId && a.GroupId == groupId && a.ProductSku == sku && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("license_not_assigned");
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var before = await licensing.EffectiveAsync(users, ct);
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await LicenseEventsAsync(tenantId, before, await licensing.EffectiveAsync(users, ct), ct);
            await audit.WriteAsync(Audit(actor, tenantId, "license.removed", userId is null ? "group" : "user", userId ?? groupId!.Value, null, new { sku }), ct);
            return true;
        }, ct);
    }

    private async Task<List<Guid>> LicenseHoldersAsync(Guid tenantId, Guid? userId, Guid? groupId, CancellationToken ct)
    {
        if ((userId is null) == (groupId is null))
        {
            throw new ValidationFailedException([new FieldError("principal", "member_invalid")]);
        }

        if (userId is { } u)
        {
            await FindUserAsync(tenantId, u, ct);
            return [u];
        }

        await FindGroupAsync(tenantId, groupId!.Value, ct);
        return await DirectUsersAsync(groupId.Value, ct);
    }

    /// <summary>Within the tenant lock: refuse when any SKU is used by more people than seats bought.</summary>
    private async Task EnsureSeatsAsync(Guid tenantId, IReadOnlySet<string> skus, CancellationToken ct)
    {
        foreach (var sku in skus)
        {
            if (await licensing.SeatsUsedAsync(tenantId, sku, ct) > await licensing.SeatsBoughtAsync(tenantId, sku, clock.GetUtcNow(), ct))
            {
                throw new AppException(System.Net.HttpStatusCode.Conflict, "license_seats_exhausted", new Dictionary<string, object?> { ["sku"] = sku });
            }
        }
    }

    public async Task<int> ExpireSubscriptionsAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var due = await db.Subscriptions.IgnoreQueryFilters().AsNoTracking()
            .Where(s => s.DeletedAt == null && s.Status == SubscriptionStatus.Active && s.ValidTo != null && s.ValidTo <= now)
            .Select(s => new { s.Id, s.TenantId, s.ProductSku }).ToListAsync(ct);
        foreach (var d in due)
        {
            await DueItemAsync("Subscription", d.TenantId, d.Id, () => InTransactionAsync(async () =>
            {
                await LockTenantAsync(d.TenantId, ct);
                var row = await db.Subscriptions.IgnoreQueryFilters().FirstAsync(s => s.Id == d.Id, ct);
                if (row.Status != SubscriptionStatus.Active || row.ValidTo is not { } end || end > now)
                {
                    return 0; // renewed or ended by another node meanwhile
                }

                row.Status = SubscriptionStatus.Expired;
                await db.SaveChangesAsync(ct);
                await SubscriptionEventsAsync(d.TenantId, d.ProductSku, true, false, ct);
                await SubscriptionChangedAsync(row, false, ct);
                await audit.WriteAsync(Audit(Actor.System, d.TenantId, "license.subscription_expired", "subscription", row.Id, null,
                    new { sku = d.ProductSku, validTo = end, row.IsTrial }), ct);
                return 0;
            }, ct), ct);
        }

        return due.Count;
    }

    /// <summary>The SKU appears for or disappears from everyone holding it when its subscription starts or stops giving it.</summary>
    /// <summary>
    /// Contract 1.19 (R8 of BlueDrive): tenant.subscription_changed to the product owning the SKU whenever a subscription is set, renewed,
    /// changed or expires — a product prepares a new tenant (or its quota) without waiting for the first person to sign in.
    /// </summary>
    private async Task SubscriptionChangedAsync(Subscription row, bool live, CancellationToken ct)
    {
        if ((await licensing.SkuOwnersAsync(ct)).TryGetValue(row.ProductSku, out var resource))
        {
            var defaults = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Id == resource).Select(r => r.SkuLimits).FirstOrDefaultAsync(ct);
            await ChangeAsync(row.TenantId, "tenant", row.TenantId, "subscription_changed",
                new
                {
                    sku = row.ProductSku, live, seats = row.Seats, validFrom = row.ValidFrom, validTo = row.ValidTo, trial = row.IsTrial,
                    limits = SkuLimits.Effective(defaults, row.ProductSku, row.Limits),
                }, ct, "tenant.subscription_changed", resource);
        }
    }

    private async Task SubscriptionEventsAsync(Guid tenantId, string sku, bool wasLive, bool isLive, CancellationToken ct)
    {
        if (wasLive == isLive)
        {
            return;
        }

        var holders = await licensing.HoldersAsync(tenantId, sku, ct);
        // What the holders have now is read (the event names their service plans, contract 1.54); what they had differs by this SKU only.
        var after = await licensing.EffectiveAsync(holders, ct);
        var before = new Dictionary<Guid, LicenseSet>();
        foreach (var (user, held) in after)
        {
            var was = held.Copy();
            Set(held, isLive);
            Set(was, wasLive);
            before[user] = was;
        }

        await LicenseEventsAsync(tenantId, before, after, ct);

        void Set(LicenseSet of, bool live)
        {
            if (!live)
            {
                of.Remove(sku);
            }
            else if (!of.Contains(sku))
            {
                of.Grant(sku, null);
            }
        }
    }

    /// <summary>user.license_changed per user and per product (only the SKUs of the receiving resource, docs/05 7.2).</summary>
    private async Task LicenseEventsAsync(Guid tenantId, Dictionary<Guid, LicenseSet> before, Dictionary<Guid, LicenseSet> after, CancellationToken ct)
    {
        Dictionary<string, Guid>? owners = null;
        Dictionary<Guid, string>? plans = null;
        foreach (var (user, now) in after)
        {
            var was = before.TryGetValue(user, out var b) ? b : [];
            var added = now.Except(was).ToList();
            var removed = was.Except(now).ToList();
            // Contract 1.54: the same SKU with other service plans.
            var changed = now.Intersect(was).Where(s => !now.SamePlans(s, was)).ToList();
            if (added.Count == 0 && removed.Count == 0 && changed.Count == 0)
            {
                continue;
            }

            owners ??= await licensing.SkuOwnersAsync(ct);
            await ChangeAsync(tenantId, "user", user, "updated", null, ct);
            plans ??= await db.ApiResources.IgnoreQueryFilters().Where(r => r.ServicePlans != "{}").Select(r => new { r.Id, r.ServicePlans }).ToDictionaryAsync(r => r.Id, r => r.ServicePlans, ct);
            foreach (var resource in added.Concat(removed).Concat(changed).Where(owners.ContainsKey).Select(s => owners[s]).Distinct())
            {
                var (plus, minus) = (added.Where(s => owners.GetValueOrDefault(s) == resource).Order(StringComparer.Ordinal), removed.Where(s => owners.GetValueOrDefault(s) == resource).Order(StringComparer.Ordinal));
                // Contract 1.54: a product that declares service plans also learns which are on now.
                await ChangeAsync(tenantId, "user", user, "licenses",
                    plans.TryGetValue(resource, out var declared) ? new { added = plus, removed = minus, plans = ServicePlans.Enabled(declared, now) ?? [] } : (object)new { added = plus, removed = minus },
                    ct, "user.license_changed", resource);
            }
        }
    }

    // ---------------- Roles ----------------

    public async Task AssignAppRoleAsync(Guid tenantId, Guid resourceId, string role, RoleHolder holder, Actor actor, CancellationToken ct)
    {
        await CheckRoleAsync(tenantId, resourceId, role, holder, ct);
        await InTransactionAsync(async () =>
        {
            db.AppRoleAssignments.Add(new AppRoleAssignment
            {
                TenantId = tenantId, ResourceId = resourceId, Role = role, UserId = holder.UserId, GroupId = holder.GroupId, ApplicationId = holder.ApplicationId,
            });
            await SaveUniqueAsync(ct, ("ux_app_role_assignments", "role_already_assigned"));
            var (type, id) = holder.Subject;
            await ChangeAsync(tenantId, type, id, "roles", new { added = new[] { role }, removed = Array.Empty<string>() }, ct, "role.assignment_changed", resourceId);
            await audit.WriteAsync(Audit(actor, tenantId, "app_role.assigned", type, id, null, new { resourceId, role }), ct);
            return true;
        }, ct);
    }

    public async Task RemoveAppRoleAsync(Guid tenantId, Guid resourceId, string role, RoleHolder holder, Actor actor, CancellationToken ct)
    {
        var row = await db.AppRoleAssignments.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.TenantId == tenantId && a.ResourceId == resourceId && a.Role == role &&
            a.UserId == holder.UserId && a.GroupId == holder.GroupId && a.ApplicationId == holder.ApplicationId && a.DeletedAt == null, ct)
            ?? throw AppException.NotFound("role_not_assigned");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            var (type, id) = holder.Subject;
            await ChangeAsync(tenantId, type, id, "roles", new { added = Array.Empty<string>(), removed = new[] { role } }, ct, "role.assignment_changed", resourceId);
            await audit.WriteAsync(Audit(actor, tenantId, "app_role.removed", type, id, null, new { resourceId, role }), ct);
            return true;
        }, ct);
    }

    private async Task CheckRoleAsync(Guid tenantId, Guid resourceId, string role, RoleHolder holder, CancellationToken ct)
    {
        var resource = await db.ApiResources.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.Id == resourceId && r.DeletedAt == null, ct)
                       ?? throw AppException.NotFound("resource_not_found");
        var roles = JsonSerializer.Deserialize<JsonElement[]>(resource.AppRoles) ?? [];
        if (!roles.Any(r => r.TryGetProperty("value", out var v) && v.GetString() == role))
        {
            throw new ValidationFailedException([new FieldError("role", "app_role_unknown")]);
        }

        // Contract 1.23 (docs/00 D56): AdminCenter.Read comes only with the admin center's own tenant tokens, never by assignment.
        if (role == OAuth.AdminCenter.ReadRole)
        {
            throw new ValidationFailedException([new FieldError("role", "app_role_reserved")]);
        }

        var count = (holder.UserId is null ? 0 : 1) + (holder.GroupId is null ? 0 : 1) + (holder.ApplicationId is null ? 0 : 1);
        if (count != 1)
        {
            throw new ValidationFailedException([new FieldError("principal", "member_invalid")]);
        }

        if (holder.UserId is { } u)
        {
            await FindUserAsync(tenantId, u, ct);
        }
        else if (holder.GroupId is { } g)
        {
            await FindGroupAsync(tenantId, g, ct);
        }
        else if (!await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == holder.ApplicationId && a.DeletedAt == null &&
                                                                                   (a.TenantId == tenantId || a.MultiTenant), ct))
        {
            throw AppException.NotFound("application_not_found");
        }
    }

    public async Task AssignAdminRoleAsync(Guid tenantId, Guid userId, string roleCode, AdminScope scope, Guid? orgUnitId, Actor actor, CancellationToken ct)
    {
        await ValidateRoleGrantAsync(tenantId, userId, roleCode, scope, orgUnitId, ct);
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            db.AdminRoleAssignments.Add(new AdminRoleAssignment
            {
                TenantId = tenantId, UserId = userId, RoleCode = roleCode, Scope = scope, ScopeId = scope == AdminScope.OrgUnit ? orgUnitId : null,
            });
            await SaveUniqueAsync(ct, ("ux_admin_role_assignments", "role_already_assigned"));
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.assigned", "user", userId, null, new { role = roleCode, scope = scope.ToString(), orgUnitId }), ct);
            await AdminRolesChangedAsync(tenantId, userId, ct);
            return true;
        }, ct);
    }

    /// <summary>
    /// A tenant never loses its last usable global administrator (BUG-078): deleting or disabling the person who is the only active
    /// holder is refused, whoever asks — an administrator, SCIM or the Connect agent. The same for the last platform operator (BUG-204):
    /// that role comes only from the seed, so nobody could give it back.
    /// </summary>
    private async Task EnsureNotLastGlobalAdminAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        foreach (var role in Access.EmergencyAccess.Roles)
        {
            var holders = await ActiveHoldersAsync(tenantId, role, ct);
            if (holders.Contains(userId) && holders.Count <= 1)
            {
                throw AppException.Conflict("last_global_admin");
            }
        }

        // The last emergency account that works stays too: policies may be on that only it can pass (BUG-206).
        if (await Access.EmergencyAccess.UsableAsync(db, tenantId, ct) is [var last] && last == userId)
        {
            throw AppException.Conflict("user_is_emergency_account");
        }
    }

    /// <summary>
    /// People who can use the role now and permanently, for the whole tenant, given to them directly: a role through a group (contract 1.86) does
    /// not count, so no change of a group can ever take the last one away.
    /// </summary>
    private Task<List<Guid>> ActiveHoldersAsync(Guid tenantId, string role, CancellationToken ct) =>
        (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
         join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
         where a.TenantId == tenantId && a.RoleCode == role && a.Scope == AdminScope.Tenant &&
               a.GroupId == null && a.DeletedAt == null && a.ExpiresAt == null && u.DeletedAt == null && u.Status == UserStatus.Active
         select u.Id).Distinct().ToListAsync(ct);

    public async Task RemoveAdminRoleAsync(Guid tenantId, Guid assignmentId, Actor actor, CancellationToken ct)
    {
        var row = await db.AdminRoleAssignments.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.Id == assignmentId && a.TenantId == tenantId && a.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("role_not_assigned");
        if (row is { UserId: not null, GroupId: not null })
        {
            // The person has it through the group: take them out of the group, or the role from the group.
            throw AppException.Conflict("role_from_group");
        }

        if (row.PartnershipId is not null)
        {
            // Contract 1.87 (D170): the relationship gives it: take the role, or all of it, back there.
            throw AppException.Conflict("role_from_partner");
        }

        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            if (row.GroupId is null && Access.EmergencyAccess.Roles.Contains(row.RoleCode) && row.Scope == AdminScope.Tenant && row.ExpiresAt is null)
            {
                // Somebody else who can sign in keeps the role; under the tenant lock, so two parallel removals cannot both pass (BUG-204).
                if (!(await ActiveHoldersAsync(tenantId, row.RoleCode, ct)).Any(id => id != row.UserId))
                {
                    throw AppException.Conflict("last_global_admin");
                }

                if (await Access.EmergencyAccess.UsableAsync(db, tenantId, ct) is [var last] && last == row.UserId &&
                    (await Access.EmergencyAccess.UsableAsync(db, tenantId, ct, withoutAssignment: row.Id)).Count == 0)
                {
                    throw AppException.Conflict("user_is_emergency_account");
                }
            }

            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.removed", row.GroupId is null ? "user" : "group", row.UserId ?? row.GroupId ?? Guid.Empty, null, new { role = row.RoleCode, scope = row.Scope.ToString(), row.ScopeId }), ct);
            if (row.UserId is { } holder)
            {
                await AdminRolesChangedAsync(tenantId, holder, ct);
            }
            else if (row.GroupId is { } g)
            {
                await SyncGroupRolesAsync(await FindGroupAsync(tenantId, g, ct), actor, ct);
            }

            return true;
        }, ct);
    }

    /// <summary>
    /// Contract 1.85 (BlueAdmin B-56, docs/00 D168): products hear which admin roles the person has left, exactly as <c>bid_admin_roles</c> would say
    /// it now. The caller holds the tenant lock from the start of its transaction: two changes at once would otherwise both send an old list.
    /// </summary>
    private async Task AdminRolesChangedAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var roles = await Security.AdminRoles.InTokens(db.AdminRoleAssignments.IgnoreQueryFilters().AsNoTracking(), tenantId, userId, clock.GetUtcNow()).ToListAsync(ct);
        await ChangeAsync(tenantId, "user", userId, "admin_roles", new { adminRoles = roles }, ct, "user.admin_roles_changed");
    }

    /// <summary>Serialises membership, licence and dynamic-group changes of one tenant (transaction-scoped advisory lock).</summary>
    private Task LockTenantAsync(Guid tenantId, CancellationToken ct) => LockTenantAsync(db, tenantId, ct);

    /// <summary>The same lock for callers that run a precondition and writer calls in one transaction (SCIM If-Match, docs/00 D52).</summary>
    internal static Task LockTenantAsync(BlueIdDbContext db, Guid tenantId, CancellationToken ct) =>
        db.Database.SqlQuery<int>($"SELECT 1 AS value FROM (SELECT pg_advisory_xact_lock(hashtextextended({"dir:" + tenantId.ToString("N")}, 0))) x").ToListAsync(ct);
}
