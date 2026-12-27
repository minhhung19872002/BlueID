using System.Security.Cryptography;
using BlueID.Application.Access;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public sealed record PartnerPersonInput(Guid UserId, IReadOnlyList<string>? Roles);

/// <summary>Contract 1.87 (BlueAdmin B-58, docs/00 D170): partner relationships. Every change is in the audit log of both organisations.</summary>
public partial interface IDirectoryWriter
{
    /// <summary>The partner makes an invitation; the code is returned once and only its hash is kept.</summary>
    Task<(PartnerRelationship Row, string Code)> InvitePartnerCustomerAsync(Guid partnerTenantId, string? name, IReadOnlyList<string>? roles, int days, Actor actor, CancellationToken ct);

    Task WithdrawPartnerInvitationAsync(Guid partnerTenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>The invitation behind a code as the customer may accept it, or the reason why not.</summary>
    Task<PartnerRelationship> FindPartnerInvitationAsync(Guid customerTenantId, string? code, CancellationToken ct);

    Task<PartnerRelationship> AcceptPartnerInvitationAsync(Guid customerTenantId, string? code, IReadOnlyList<string>? roles, Actor actor, CancellationToken ct);

    Task DeclinePartnerInvitationAsync(Guid customerTenantId, string? code, Actor actor, CancellationToken ct);

    /// <summary>The customer takes one role back; the last one ends the relationship.</summary>
    Task RemovePartnerRoleAsync(Guid customerTenantId, Guid id, string role, Actor actor, CancellationToken ct);

    /// <summary>Either side ends it: roles and sessions go in the same transaction.</summary>
    Task EndPartnerRelationshipAsync(Guid tenantId, Guid id, PartnerEndedBy by, Actor actor, CancellationToken ct);

    /// <summary>The partner says which of its people may enter, each with some of the accepted roles (the whole list).</summary>
    Task SetPartnerPeopleAsync(Guid partnerTenantId, Guid id, IReadOnlyList<PartnerPersonInput>? people, Actor actor, CancellationToken ct);

    /// <summary>The account a person of the partner enters the customer with; made at the first time.</summary>
    Task<User> EnterCustomerAsync(Guid id, Guid homeUserId, Actor actor, CancellationToken ct);

    /// <summary>Ends relationships whose time is over; returns how many.</summary>
    Task<int> ExpirePartnerRelationshipsAsync(CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<(PartnerRelationship Row, string Code)> InvitePartnerCustomerAsync(Guid partnerTenantId, string? name, IReadOnlyList<string>? roles, int days,
        Actor actor, CancellationToken ct)
    {
        var clean = Identifiers.CleanText(name ?? "").Trim();
        var chosen = CleanRoles(roles);
        var errors = new List<FieldError>();
        if (clean.Length is < 1 or > 128)
        {
            errors.Add(new FieldError("name", "partner_name_invalid"));
        }

        if (chosen.Length == 0 || chosen.Except(PartnerAccess.DelegableRoles).Any())
        {
            errors.Add(new FieldError("roles", "partner_role_not_delegable"));
        }

        if (days is < 1 or > PartnerAccess.MaxDays)
        {
            errors.Add(new FieldError("days", "policy_value_out_of_range", new Dictionary<string, object?> { ["min"] = 1, ["max"] = PartnerAccess.MaxDays }));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        var code = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var row = new PartnerRelationship
        {
            TenantId = partnerTenantId, Name = clean, Roles = chosen, Days = days, CodeHash = HashCode(code), Status = PartnerRelationshipStatus.Invited,
            CodeExpiresAt = clock.GetUtcNow() + PartnerAccess.InvitationLifetime,
        };
        await InTransactionAsync(async () =>
        {
            db.PartnerRelationships.Add(row);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, partnerTenantId, "partner.invited", "partner_relationship", row.Id, null, new { name = clean, roles = chosen, days, expiresAt = row.CodeExpiresAt }), ct);
            return true;
        }, ct);
        return (row, code);
    }

    public Task WithdrawPartnerInvitationAsync(Guid partnerTenantId, Guid id, Actor actor, CancellationToken ct) =>
        InTransactionAsync(async () =>
        {
            // Decided in the statement itself: an acceptance at the same moment wins or loses, never both.
            if (await db.PartnerRelationships.IgnoreQueryFilters()
                    .Where(r => r.Id == id && r.TenantId == partnerTenantId && r.Status == PartnerRelationshipStatus.Invited && r.DeletedAt == null)
                    .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, PartnerRelationshipStatus.Withdrawn).SetProperty(r => r.EndedAt, clock.GetUtcNow())
                        .SetProperty(r => r.EndedBy, PartnerEndedBy.Partner), ct) != 1)
            {
                throw AppException.NotFound("partner_invitation_not_found");
            }

            await audit.WriteAsync(Audit(actor, partnerTenantId, "partner.invitation_withdrawn", "partner_relationship", id, null, null), ct);
            return true;
        }, ct);

    public async Task<PartnerRelationship> FindPartnerInvitationAsync(Guid customerTenantId, string? code, CancellationToken ct)
    {
        var hash = HashCode((code ?? "").Trim());
        var row = await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.CodeHash == hash && r.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("partner_invitation_not_found");
        if (row.TenantId == customerTenantId)
        {
            throw AppException.Conflict("partner_invitation_own");
        }

        if (row.Status != PartnerRelationshipStatus.Invited)
        {
            throw AppException.Conflict(row.Status == PartnerRelationshipStatus.Withdrawn ? "partner_invitation_withdrawn" : "partner_invitation_used");
        }

        if (row.CodeExpiresAt <= clock.GetUtcNow())
        {
            throw AppException.Conflict("partner_invitation_expired");
        }

        var sides = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => (t.Id == customerTenantId || t.Id == row.TenantId) && t.DeletedAt == null).ToListAsync(ct);
        if (sides.Any(t => t.Id == customerTenantId && t.Type == TenantType.Platform))
        {
            // Its administrators run the service for everybody: nobody else gets a role there.
            throw AppException.Unprocessable("platform_tenant_protected");
        }

        return sides.Count == 2 && sides.All(t => t.Status is TenantStatus.Active or TenantStatus.Trial && t.DeletionScheduledFor is null)
            ? row
            : throw AppException.NotFound("partner_invitation_not_found");
    }

    public async Task<PartnerRelationship> AcceptPartnerInvitationAsync(Guid customerTenantId, string? code, IReadOnlyList<string>? roles, Actor actor, CancellationToken ct)
    {
        var found = await FindPartnerInvitationAsync(customerTenantId, code, ct);
        var chosen = CleanRoles(roles);
        if (chosen.Length == 0 || chosen.Except(found.Roles).Any() || chosen.Except(PartnerAccess.DelegableRoles).Any())
        {
            throw new ValidationFailedException([new FieldError("roles", "partner_role_not_delegable")]);
        }

        return await InTransactionAsync(async () =>
        {
            await LockBothAsync(found.TenantId, customerTenantId, ct);
            // Again under the locks: accepted once, whoever is first.
            var row = await db.PartnerRelationships.IgnoreQueryFilters().FirstAsync(r => r.Id == found.Id, ct);
            await db.Entry(row).ReloadAsync(ct);
            await FindPartnerInvitationAsync(customerTenantId, code, ct);
            var now = clock.GetUtcNow();
            row.Status = PartnerRelationshipStatus.Active;
            row.CustomerTenantId = customerTenantId;
            row.Roles = chosen;
            row.AcceptedAt = now;
            row.EndsAt = now.AddDays(row.Days);
            await db.SaveChangesAsync(ct);
            await AuditBothAsync(actor, customerTenantId, row, "partner.accepted", null, new { row.Name, roles = chosen, endsAt = row.EndsAt }, ct);
            return row;
        }, ct);
    }

    public async Task DeclinePartnerInvitationAsync(Guid customerTenantId, string? code, Actor actor, CancellationToken ct)
    {
        var found = await FindPartnerInvitationAsync(customerTenantId, code, ct);
        await InTransactionAsync(async () =>
        {
            if (await db.PartnerRelationships.IgnoreQueryFilters().Where(r => r.Id == found.Id && r.Status == PartnerRelationshipStatus.Invited)
                    .ExecuteUpdateAsync(s => s.SetProperty(r => r.Status, PartnerRelationshipStatus.Declined).SetProperty(r => r.EndedAt, clock.GetUtcNow())
                        .SetProperty(r => r.EndedBy, PartnerEndedBy.Customer), ct) != 1)
            {
                throw AppException.Conflict("partner_invitation_used");
            }

            // The partner hears that somebody declined, not which organisation it was.
            await audit.WriteAsync(Audit(actor, customerTenantId, "partner.declined", "partner_relationship", found.Id, null, new { found.Name }), ct);
            await audit.WriteAsync(Audit(Actor.System, found.TenantId, "partner.declined", "partner_relationship", found.Id, null, new { found.Name }), ct);
            return true;
        }, ct);
    }

    public async Task RemovePartnerRoleAsync(Guid customerTenantId, Guid id, string role, Actor actor, CancellationToken ct) =>
        await ChangeActiveAsync(customerTenantId, id, PartnerEndedBy.Customer, async row =>
        {
            if (!row.Roles.Contains(role))
            {
                throw AppException.NotFound("role_not_assigned");
            }

            if (row.Roles.Length == 1)
            {
                await EndAsync(row, PartnerEndedBy.Customer, actor, customerTenantId, ct);
                return;
            }

            row.Roles = [.. row.Roles.Where(r => r != role)];
            await db.SaveChangesAsync(ct);
            await AuditBothAsync(actor, customerTenantId, row, "partner.role_removed", new { role }, new { roles = row.Roles }, ct);
            await SyncPartnerPeopleAsync(row, actor, ct);
        }, ct);

    public async Task EndPartnerRelationshipAsync(Guid tenantId, Guid id, PartnerEndedBy by, Actor actor, CancellationToken ct) =>
        await ChangeActiveAsync(tenantId, id, by, row => EndAsync(row, by, actor, tenantId, ct), ct);

    public async Task SetPartnerPeopleAsync(Guid partnerTenantId, Guid id, IReadOnlyList<PartnerPersonInput>? people, Actor actor, CancellationToken ct)
    {
        var wanted = (people ?? []).Select(p => (p.UserId, Roles: CleanRoles(p.Roles))).ToList();
        if (wanted.Count > PartnerAccess.MaxPeople || wanted.Select(p => p.UserId).Distinct().Count() != wanted.Count)
        {
            throw new ValidationFailedException([new FieldError("people", "partner_people_invalid")]);
        }

        await ChangeActiveAsync(partnerTenantId, id, PartnerEndedBy.Partner, async row =>
        {
            var ids = wanted.Select(p => p.UserId).ToList();
            var able = await db.Users.IgnoreQueryFilters().CountAsync(u => ids.Contains(u.Id) && u.TenantId == partnerTenantId && u.DeletedAt == null &&
                                                                           u.AccountType == AccountType.Member && u.Status == UserStatus.Active, ct);
            if (able != ids.Count || wanted.Any(p => p.Roles.Length == 0 || p.Roles.Except(row.Roles).Any()))
            {
                throw new ValidationFailedException([new FieldError("people", "partner_people_invalid")]);
            }

            var rows = await db.PartnerPeople.IgnoreQueryFilters().Where(p => p.RelationshipId == row.Id).ToListAsync(ct);
            foreach (var gone in rows.Where(p => p.DeletedAt is null && !ids.Contains(p.UserId)))
            {
                gone.DeletedAt = clock.GetUtcNow();
                gone.Roles = [];
            }

            foreach (var (user, roles) in wanted)
            {
                var person = rows.FirstOrDefault(p => p.UserId == user);
                if (person is null)
                {
                    person = new PartnerPerson { TenantId = partnerTenantId, RelationshipId = row.Id, UserId = user };
                    db.PartnerPeople.Add(person);
                }

                person.DeletedAt = null;
                person.Roles = roles;
            }

            await db.SaveChangesAsync(ct);
            await AuditBothAsync(actor, partnerTenantId, row, "partner.people_changed", null, new { people = wanted.Select(p => new { userId = p.UserId, roles = p.Roles }) }, ct);
            await SyncPartnerPeopleAsync(row, actor, ct);
        }, ct);
    }

    public async Task<User> EnterCustomerAsync(Guid id, Guid homeUserId, Actor actor, CancellationToken ct)
    {
        var home = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == homeUserId && u.DeletedAt == null && u.Status == UserStatus.Active && u.AccountType == AccountType.Member, ct);
        var peek = await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.Id == id && r.DeletedAt == null, ct);
        // One answer for everything: an id says nothing to somebody the partner did not name.
        if (home is null || peek?.CustomerTenantId is not { } customer || peek.TenantId != home.TenantId)
        {
            throw AppException.NotFound("partner_relationship_not_found");
        }

        return await InTransactionAsync(async () =>
        {
            await LockBothAsync(peek.TenantId, customer, ct);
            var row = await db.PartnerRelationships.IgnoreQueryFilters().FirstAsync(r => r.Id == id, ct);
            await db.Entry(row).ReloadAsync(ct);
            var person = await db.PartnerPeople.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.RelationshipId == id && p.UserId == homeUserId && p.DeletedAt == null, ct);
            if (person is null || row.Status != PartnerRelationshipStatus.Active || row.EndsAt <= clock.GetUtcNow())
            {
                throw AppException.NotFound("partner_relationship_not_found");
            }

            var partner = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == row.TenantId).Select(t => t.Name).FirstAsync(ct);
            // The customer's logs and pages always say whose person this is.
            var name = $"{home.DisplayName} ({partner})";
            name = name.Length > 256 ? name[..256] : name;
            var account = person.AccountId is { } known ? await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == known, ct) : null;
            if (account is null)
            {
                var domain = await db.Domains.IgnoreQueryFilters().Where(d => d.TenantId == customer && d.IsDefault && d.VerifiedAt != null && d.DeletedAt == null)
                                 .Select(d => d.Domain).FirstOrDefaultAsync(ct) ?? throw AppException.Unprocessable("domain_not_verified");
                var at = home.UserPrincipalName.LastIndexOf('@');
                var upn = $"{home.UserPrincipalName[..at]}_{home.UserPrincipalName[(at + 1)..]}#partner-{row.Id.ToString("N")[^12..]}#@{domain}";
                account = new User
                {
                    TenantId = customer, AccountType = AccountType.Partner, UserPrincipalName = upn, UpnSkeleton = Confusables.Skeleton(upn), HomeUserId = home.Id,
                    HomeTenantId = home.TenantId, Locale = home.Locale, TimeZone = home.TimeZone, HourCycle = home.HourCycle, DisplayName = name,
                    DisplayNameSkeleton = Confusables.Skeleton(name),
                };
                db.Users.Add(account);
                await db.SaveChangesAsync(ct);
                person.AccountId = account.Id;
            }

            account.DisplayName = name;
            account.DisplayNameSkeleton = Confusables.Skeleton(name);
            await db.SaveChangesAsync(ct);
            await SyncPartnerPeopleAsync(row, actor, ct);
            await AuditBothAsync(actor, row.TenantId, row, "partner.entered", null, new { accountId = account.Id, person = home.DisplayName, roles = person.Roles }, ct);
            return account;
        }, ct);
    }

    public async Task<int> ExpirePartnerRelationshipsAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var due = await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.Status == PartnerRelationshipStatus.Active && r.EndsAt <= now && r.DeletedAt == null).OrderBy(r => r.EndsAt)
            .Select(r => new { r.Id, r.TenantId }).Take(500).ToListAsync(ct);
        var ended = 0;
        foreach (var r in due)
        {
            await DueItemAsync("Partner relationship", r.TenantId, r.Id, async () =>
            {
                await EndPartnerRelationshipAsync(r.TenantId, r.Id, PartnerEndedBy.Expiry, Actor.System, ct);
                ended++;
            }, ct);
        }

        return ended;
    }

    /// <summary>Before an organisation is purged: nothing of it stays behind at the other side, and nobody keeps a role there.</summary>
    private async Task EndPartnerRelationshipsOfAsync(Guid tenantId, CancellationToken ct)
    {
        var live = await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(r => (r.TenantId == tenantId || r.CustomerTenantId == tenantId) && r.Status == PartnerRelationshipStatus.Active && r.DeletedAt == null)
            .Select(r => new { r.Id, r.TenantId }).ToListAsync(ct);
        foreach (var r in live)
        {
            await EndPartnerRelationshipAsync(tenantId, r.Id, r.TenantId == tenantId ? PartnerEndedBy.Partner : PartnerEndedBy.Customer, Actor.System, ct);
        }
    }

    /// <summary>Before a person is purged: their accounts at customers go at once.</summary>
    private async Task LeavePartnerRelationshipsAsync(Guid homeUserId, CancellationToken ct)
    {
        var mine = await db.PartnerPeople.IgnoreQueryFilters().AsNoTracking().Where(p => p.UserId == homeUserId)
            .Join(db.PartnerRelationships.IgnoreQueryFilters().Where(r => r.Status == PartnerRelationshipStatus.Active), p => p.RelationshipId, r => r.Id,
                (p, r) => new { p.Id, p.AccountId, r.TenantId, RelationshipId = r.Id }).ToListAsync(ct);
        foreach (var m in mine)
        {
            await ChangeActiveAsync(m.TenantId, m.RelationshipId, PartnerEndedBy.Expiry, async row =>
            {
                await db.PartnerPeople.IgnoreQueryFilters().Where(p => p.Id == m.Id)
                    .ExecuteUpdateAsync(s => s.SetProperty(p => p.DeletedAt, clock.GetUtcNow()).SetProperty(p => p.Roles, Array.Empty<string>()), ct);
                await SyncPartnerPeopleAsync(row, Actor.System, ct);
                await RetireAccountsAsync(m.AccountId is { } a ? [a] : [], ct);
            }, ct);
        }
    }

    private async Task RetireAccountsAsync(IReadOnlyList<Guid> accounts, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        await db.Users.IgnoreQueryFilters().Where(u => accounts.Contains(u.Id) && u.DeletedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.Status, UserStatus.Deleted).SetProperty(u => u.DeletedAt, now)
                .SetProperty(u => u.DeletedRestoreUntil, now + PartnerAccess.AccountKept).SetProperty(u => u.SecurityStamp, Guid.NewGuid().ToString("N")), ct);
    }

    private async Task ChangeActiveAsync(Guid tenantId, Guid id, PartnerEndedBy side, Func<PartnerRelationship, Task> change, CancellationToken ct)
    {
        var peek = await db.PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
                       .FirstOrDefaultAsync(r => r.Id == id && r.CustomerTenantId != null && r.DeletedAt == null &&
                                                 (side == PartnerEndedBy.Customer ? r.CustomerTenantId == tenantId : r.TenantId == tenantId), ct)
                   ?? throw AppException.NotFound("partner_relationship_not_found");
        await InTransactionAsync(async () =>
        {
            await LockBothAsync(peek.TenantId, peek.CustomerTenantId!.Value, ct);
            var row = await db.PartnerRelationships.IgnoreQueryFilters().FirstAsync(r => r.Id == id, ct);
            await db.Entry(row).ReloadAsync(ct);
            // A relationship past its end that nobody closed yet changes no more; only the ending itself still runs.
            if (row.Status != PartnerRelationshipStatus.Active || (side != PartnerEndedBy.Expiry && row.EndsAt <= clock.GetUtcNow()))
            {
                throw AppException.Conflict("partner_relationship_ended");
            }

            await change(row);
            return true;
        }, ct);
    }

    private async Task EndAsync(PartnerRelationship row, PartnerEndedBy by, Actor actor, Guid actingTenant, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        row.Status = by == PartnerEndedBy.Expiry ? PartnerRelationshipStatus.Expired : PartnerRelationshipStatus.Ended;
        row.EndedAt = now;
        row.EndedBy = by;
        await db.SaveChangesAsync(ct);
        await AuditBothAsync(actor, actingTenant, row, "partner.ended", null, new { row.Name, by = by.ToString() }, ct);
        await SyncPartnerPeopleAsync(row, actor, ct);
        // The accounts are of no more use: gone from now on, erased by the purge of deleted people.
        await RetireAccountsAsync(await db.PartnerPeople.IgnoreQueryFilters().Where(p => p.RelationshipId == row.Id && p.AccountId != null)
            .Select(p => p.AccountId!.Value).ToListAsync(ct), ct);
    }

    /// <summary>
    /// Makes the accounts' role rows match what the customer accepted and the partner gave each person; people left without a role lose their sessions.
    /// The caller holds the locks of both organisations.
    /// </summary>
    private async Task SyncPartnerPeopleAsync(PartnerRelationship row, Actor actor, CancellationToken ct)
    {
        var customer = row.CustomerTenantId!.Value;
        var live = row.Status == PartnerRelationshipStatus.Active;
        var now = clock.GetUtcNow();
        foreach (var person in await db.PartnerPeople.IgnoreQueryFilters().Where(p => p.RelationshipId == row.Id).OrderBy(p => p.Id).ToListAsync(ct))
        {
            person.Roles = [.. person.Roles.Intersect(row.Roles)];
            if (person.AccountId is not { } account)
            {
                continue;
            }

            string[] wanted = live && person.DeletedAt is null ? person.Roles : [];
            var held = await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.TenantId == customer && a.UserId == account && a.DeletedAt == null).ToListAsync(ct);
            var removed = held.Where(a => !wanted.Contains(a.RoleCode)).ToList();
            var added = wanted.Except(held.Select(a => a.RoleCode)).ToList();
            removed.ForEach(a => a.DeletedAt = now);
            db.AdminRoleAssignments.AddRange(added.Select(r => new AdminRoleAssignment
            {
                TenantId = customer, UserId = account, RoleCode = r, ExpiresAt = row.EndsAt, PartnershipId = row.Id,
            }));
            await db.SaveChangesAsync(ct);
            if (added.Count + removed.Count > 0)
            {
                await audit.WriteAsync(Audit(InCustomer(actor, row, customer), customer, "admin_role.partner_changed", "user", account, new { roles = held.Select(a => a.RoleCode).Order() },
                    new { roles = wanted.Order(), partnershipId = row.Id }), ct);
                await AdminRolesChangedAsync(customer, account, ct);
            }

            if (wanted.Length == 0)
            {
                var ids = await EndSessionsAsync(account, null, "partner_access_ended", ct);
                if (ids.Count > 0)
                {
                    await ChangeAsync(customer, "user", account, "sessions_revoked", new { reason = "partner_access_ended", sessionIds = ids }, ct, "user.sessions_revoked");
                }
            }
        }

        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// The side that acts names its person; the other side reads which organisation it was, not who (an id of a stranger's directory says nothing there).
    /// </summary>
    private async Task AuditBothAsync(Actor actor, Guid actingTenant, PartnerRelationship row, string action, object? before, object? after, CancellationToken ct)
    {
        var names = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == row.TenantId || t.Id == row.CustomerTenantId).ToDictionaryAsync(t => t.Id, t => t.Name, ct);
        foreach (var tenant in new[] { row.CustomerTenantId!.Value, row.TenantId })
        {
            var who = tenant == actingTenant ? actor : actor.UserId is null ? actor : new Actor(null, "partner: " + names[actingTenant], null, null);
            await audit.WriteAsync(Audit(who, tenant, action, "partner_relationship", row.Id, before,
                new { change = after, partner = names[row.TenantId], customer = names[row.CustomerTenantId.Value] }), ct);
        }
    }

    private static Actor InCustomer(Actor actor, PartnerRelationship row, Guid customer) =>
        actor.UserId is null ? actor : new Actor(null, $"partner relationship {row.Name}", null, null);

    /// <summary>Always in the same order: two organisations can be each other's partner.</summary>
    private async Task LockBothAsync(Guid a, Guid b, CancellationToken ct)
    {
        foreach (var t in new[] { a, b }.Distinct().Order())
        {
            await LockTenantAsync(t, ct);
        }
    }

    private static string[] CleanRoles(IReadOnlyList<string>? roles) =>
        [.. (roles ?? []).Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim().ToUpperInvariant()).Distinct().Order(StringComparer.Ordinal)];

    private static byte[] HashCode(string code) => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(code));
}
