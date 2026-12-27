using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Me;

// PROMPT 6.7: recent sign-in activity, applications with access (revocable), my groups, devices, download my data.

public sealed record MySignInDto(long Id, DateTimeOffset OccurredAt, string Result, string? FailureCode, string? ClientId, string? Application, string? Ip,
    string? UserAgent, bool MfaUsed);

/// <summary>The person's own sign-ins, newest first; <paramref name="Before"/> pages by id.</summary>
public sealed record ListMySignIns(long? Before = null, int Top = 50) : IRequest<IReadOnlyList<MySignInDto>>;

public sealed record MyAppDto(Guid ConsentId, Guid ApplicationId, string Name, string? Publisher, IReadOnlyList<string> Scopes, DateTimeOffset GrantedAt);

public sealed record ListMyApps : IRequest<IReadOnlyList<MyAppDto>>;

public sealed record RevokeMyApp(Guid ConsentId) : IRequest<Unit>;

/// <summary>The Group object of docs/05 8.3 as one of my groups, also through other groups.</summary>
/// <param name="CanLeave">Contract 1.78 (BUG-201): false = I am in it only through another group, or the group is kept elsewhere (a rule, SCIM, LDAP).</param>
public sealed record MyGroupDto(
    Guid Id, string DisplayName, string? Description, string? Mail, GroupType Type, GroupMembership Membership, string? DynamicRule,
    GroupVisibility Visibility, UserSource Source, string? ExternalId, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, IReadOnlyList<AddressDto> Addresses,
    Guid? OrgUnitId, bool? AllowGuests, bool? GuestAccess, bool IsAssignableToRole, bool CanLeave);

public sealed record ListMyGroups : IRequest<IReadOnlyList<MyGroupDto>>;

public sealed record MyDeviceDto(Guid Id, DateTimeOffset LastSeenAt, string? Ip, string? UserAgent, DateTimeOffset? RememberedUntil);

public sealed record ListMyDevices : IRequest<IReadOnlyList<MyDeviceDto>>;

/// <summary>Forget a device: it counts as new again and loses "remember this device".</summary>
public sealed record ForgetMyDevice(Guid Id) : IRequest<Unit>;

/// <summary>Everything BlueID holds about the person, as JSON (no secrets, hashes or other people's data).</summary>
public sealed record ExportMyData : IRequest<JsonElement>;

public sealed class MyAccountHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, ConsentTokens consentTokens, DirectoryQueries queries,
    AuditWriter audit, TimeProvider clock)
    : IRequestHandler<ListMySignIns, IReadOnlyList<MySignInDto>>, IRequestHandler<ListMyApps, IReadOnlyList<MyAppDto>>, IRequestHandler<RevokeMyApp, Unit>,
      IRequestHandler<ListMyGroups, IReadOnlyList<MyGroupDto>>, IRequestHandler<ListMyDevices, IReadOnlyList<MyDeviceDto>>,
      IRequestHandler<ForgetMyDevice, Unit>, IRequestHandler<ExportMyData, JsonElement>
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    public async Task<IReadOnlyList<MySignInDto>> Handle(ListMySignIns r, CancellationToken ct)
    {
        var top = Math.Clamp(r.Top, 1, 200);
        var rows = await (from l in db.SignInLogs.AsNoTracking()
                          join a in db.ClientApplications.IgnoreQueryFilters() on l.ClientId equals a.ClientId into apps
                          from a in apps.DefaultIfEmpty()
                          where l.UserId == me.UserId && l.Kind == SignInKind.Interactive && (r.Before == null || l.Id < r.Before)
                          orderby l.Id descending
                          select new { l, Name = a == null ? null : a.Name }).Take(top).ToListAsync(ct);
        return rows.Select(x => new MySignInDto(x.l.Id, x.l.OccurredAt, EnumConversions.ToUpperName(x.l.Result), x.l.FailureCode, x.l.ClientId, x.Name, x.l.Ip,
            x.l.UserAgent, x.l.MfaUsed)).ToList();
    }

    public async Task<IReadOnlyList<MyAppDto>> Handle(ListMyApps r, CancellationToken ct)
    {
        var rows = await (from c in db.Consents.IgnoreQueryFilters()
                          join a in db.ClientApplications.IgnoreQueryFilters() on c.ApplicationId equals a.Id
                          where c.UserId == me.UserId && c.TenantId == me.TenantId && c.RevokedAt == null && c.DeletedAt == null
                          orderby a.Name
                          select new { c, a.Name, a.Publisher }).AsNoTracking().ToListAsync(ct);
        return rows.Select(x => new MyAppDto(x.c.Id, x.c.ApplicationId, x.Name, x.Publisher, JsonSerializer.Deserialize<string[]>(x.c.Scopes) ?? [], x.c.GrantedAt))
            .ToList();
    }

    public async Task<Unit> Handle(RevokeMyApp r, CancellationToken ct)
    {
        // Only the person's own consents (an administrator's consent for the tenant is revoked in the admin portal).
        if (!await db.Consents.IgnoreQueryFilters().AnyAsync(c => c.Id == r.ConsentId && c.UserId == me.UserId && c.TenantId == me.TenantId, ct))
        {
            throw AppException.NotFound("consent_not_found");
        }

        var consent = await writer.RevokeConsentAsync(me.TenantId, r.ConsentId, me.Actor, ct);
        await consentTokens.RevokeAsync(consent, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<MyGroupDto>> Handle(ListMyGroups r, CancellationToken ct)
    {
        var all = await queries.MemberOfAsync(await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct), true, ct);
        var direct = (await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == me.UserId && m.DeletedAt == null).Select(m => m.GroupId)
            .ToListAsync(ct)).ToHashSet();
        return all.Select(g => new MyGroupDto(g.Id, g.DisplayName, g.Description, g.Mail, g.Type, g.Membership, g.DynamicRule, g.Visibility, g.Source, g.ExternalId,
            g.CreatedAt, g.UpdatedAt, g.Addresses, g.OrgUnitId, g.AllowGuests, g.GuestAccess, g.IsAssignableToRole,
            direct.Contains(g.Id) && g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local)).ToList();
    }

    public async Task<IReadOnlyList<MyDeviceDto>> Handle(ListMyDevices r, CancellationToken ct) =>
        await db.KnownDevices.AsNoTracking().Where(d => d.UserId == me.UserId && d.DeletedAt == null).OrderByDescending(d => d.LastSeenAt).ThenBy(d => d.Id)
            .Select(d => new MyDeviceDto(d.Id, d.LastSeenAt, d.Ip, d.UserAgent, d.MfaRememberedUntil)).ToListAsync(ct);

    public async Task<Unit> Handle(ForgetMyDevice r, CancellationToken ct)
    {
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var n = await db.KnownDevices.Where(d => d.Id == r.Id && d.UserId == me.UserId && d.DeletedAt == null)
            .ExecuteUpdateAsync(d => d.SetProperty(x => x.DeletedAt, clock.GetUtcNow()).SetProperty(x => x.MfaRememberedUntil, (DateTimeOffset?)null), ct);
        if (n == 0)
        {
            throw AppException.NotFound("device_not_found");
        }

        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("user.device_forgotten", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "user",
            me.UserId.ToString("D"), null, new { deviceId = r.Id }), ct);
        await tx.CommitAsync(ct);
        return Unit.Value;
    }

    public async Task<JsonElement> Handle(ExportMyData r, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
        var profile = await queries.UserDtoAsync(user, ct);
        var methods = await db.MfaMethods.AsNoTracking().Where(m => m.UserId == me.UserId && m.DeletedAt == null)
            .Select(m => new { m.Id, Type = m.Type.ToString(), m.Name, m.Email, m.CreatedAt, m.LastUsedAt, m.ConfirmedAt }).ToListAsync(ct);
        var appPasswords = await db.AppPasswords.AsNoTracking().Where(a => a.UserId == me.UserId && a.DeletedAt == null)
            .Select(a => new { a.Id, a.Name, a.ResourceId, a.CreatedAt, a.LastUsedAt, a.LastUsedIp, a.RevokedAt }).ToListAsync(ct);
        var sessions = await db.Sessions.AsNoTracking().Where(s => s.UserId == me.UserId)
            .Select(s => new { s.Id, s.CreatedAt, s.LastSeenAt, s.Ip, s.UserAgent, s.RevokedAt, s.RevokeReason }).ToListAsync(ct);
        var audits = await db.AuditLogs.AsNoTracking().Where(l => l.TenantId == me.TenantId && (l.ActorId == me.UserId || l.EntityId == me.UserId.ToString()))
            .OrderByDescending(l => l.Id).Take(1000).Select(l => new { l.OccurredAt, l.Action, l.Ip, Result = l.Result.ToString() }).ToListAsync(ct);
        // Later phases (docs/00 D27): links to the organisation's identity providers, applications the person is assigned to.
        var federated = await (from f in db.FederatedIdentities.AsNoTracking()
                               join p in db.IdentityProviders.AsNoTracking() on f.ProviderId equals p.Id
                               where f.UserId == me.UserId
                               select new { provider = p.Name, f.Subject, f.CreatedAt }).ToListAsync(ct);
        var assigned = await (from x in db.AppAssignments.AsNoTracking()
                              join app in db.SamlApplications.AsNoTracking() on x.AppId equals app.Id
                              where x.UserId == me.UserId
                              select new { application = app.Name, x.CreatedAt }).ToListAsync(ct);
        // Contract 1.64 (BUG-161): what the person asked for, holds and accepted. Deciders are other people and are left out; what they told the person is not.
        var licences = await db.LicenseAssignments.AsNoTracking().Where(x => x.UserId == me.UserId).OrderBy(x => x.CreatedAt)
            .Select(x => new { sku = x.ProductSku, x.CreatedAt }).ToListAsync(ct);
        var licenceRequests = await db.LicenseRequests.AsNoTracking().Where(x => x.UserId == me.UserId).OrderBy(x => x.RequestedAt)
            .Select(x => new { sku = x.ProductSku, x.Reason, Status = x.Status.ToString(), x.RequestedAt, x.DecidedAt, message = x.DecisionMessage }).ToListAsync(ct);
        // IgnoreQueryFilters on a joined table switches the filter of the first one off too: what was taken back is left out here (BUG-217).
        var joinRequests = await (from x in db.GroupJoinRequests.AsNoTracking()
                                  join g in db.Groups.IgnoreQueryFilters() on x.GroupId equals g.Id
                                  where x.UserId == me.UserId && x.DeletedAt == null
                                  orderby x.RequestedAt
                                  select new { @group = g.DisplayName, x.Reason, Status = x.Status.ToString(), x.RequestedAt, x.DecidedAt, message = x.DecisionMessage }).ToListAsync(ct);
        var packages = await (from x in db.AccessPackageAssignments.AsNoTracking()
                              join p in db.AccessPackages.IgnoreQueryFilters() on x.PackageId equals p.Id
                              where x.UserId == me.UserId && x.DeletedAt == null
                              orderby x.CreatedAt
                              select new { package = p.Name, x.Status, reason = x.Justification, requestedAt = x.CreatedAt, x.DecidedAt, x.DeliveredAt, x.ExpiresAt, x.EndedAt })
            .ToListAsync(ct);
        var roles = await db.AdminRoleAssignments.AsNoTracking().Where(x => x.UserId == me.UserId).OrderBy(x => x.CreatedAt)
            .Select(x => new { role = x.RoleCode, Scope = x.Scope.ToString(), x.CreatedAt, x.ExpiresAt }).ToListAsync(ct);
        var eligibleRoles = await db.AdminRoleEligibilities.AsNoTracking().Where(x => x.UserId == me.UserId).OrderBy(x => x.CreatedAt)
            .Select(x => new { role = x.RoleCode, Scope = x.Scope.ToString(), x.CreatedAt, x.ExpiresAt }).ToListAsync(ct);
        var roleRequests = await (from x in db.RoleActivationRequests.AsNoTracking()
                                  join e in db.AdminRoleEligibilities.IgnoreQueryFilters() on x.EligibilityId equals e.Id
                                  where x.UserId == me.UserId && x.DeletedAt == null
                                  orderby x.RequestedAt
                                  select new { role = e.RoleCode, x.Hours, reason = x.Justification, Status = x.Status.ToString(), x.RequestedAt, x.DecidedAt, message = x.DecisionNote })
            .ToListAsync(ct);
        var terms = await (from x in db.TermsAcceptances.AsNoTracking()
                           join d in db.TermsOfUse.IgnoreQueryFilters() on x.TermsId equals d.Id
                           where x.UserId == me.UserId && x.DeletedAt == null
                           orderby x.AcceptedAt
                           select new { terms = d.Name, x.Version, x.AcceptedAt, x.Ip }).ToListAsync(ct);
        var ownedApplications = await (from x in db.AppOwners.AsNoTracking()
                                       join app in db.ClientApplications.IgnoreQueryFilters() on x.ApplicationId equals app.Id
                                       where x.UserId == me.UserId && x.DeletedAt == null
                                       select new { application = app.Name, x.CreatedAt }).ToListAsync(ct);
        var productRoles = await (from x in db.AppRoleAssignments.AsNoTracking()
                                  join r1 in db.ApiResources.IgnoreQueryFilters() on x.ResourceId equals r1.Id
                                  where x.UserId == me.UserId && x.DeletedAt == null
                                  select new { product = r1.Name, role = x.Role, x.CreatedAt }).ToListAsync(ct);
        var export = new
        {
            exportedAt = clock.GetUtcNow(),
            identityProviderLinks = federated,
            assignedApplications = assigned,
            directLicences = licences,
            licenceRequests,
            groupJoinRequests = joinRequests,
            accessPackages = packages,
            adminRoles = roles,
            productRoles,
            eligibleAdminRoles = eligibleRoles,
            roleActivationRequests = roleRequests,
            acceptedTerms = terms,
            ownedApplications,
            profile,
            groups = await Handle(new ListMyGroups(), ct),
            signInMethods = methods,
            appPasswords,
            applications = await Handle(new ListMyApps(), ct),
            devices = await Handle(new ListMyDevices(), ct),
            sessions,
            signIns = await Handle(new ListMySignIns(null, 200), ct),
            activity = audits,
        };
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("user.data_exported", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "user",
            me.UserId.ToString("D"), null, null), ct);
        return JsonSerializer.SerializeToElement(export, Web);
    }
}

/// <summary>What "this wasn't me" did: the person's other sessions ended, and where to change the password (null without a BlueID password).</summary>
public sealed record ReportedSignInDto(long SignInId, int SessionsEnded, string? PasswordChangeUrl);

/// <summary>
/// "This wasn't me" on one of the person's own sign-ins (Entra My Sign-ins, docs/13 row 2c): every other session of the person ends at once
/// (products are told through the usual session events), the report goes into the tenant's audit log for the administrators, and the answer
/// points to the password change. The sign-in log itself stays as it was (append-only).
/// </summary>
public sealed record ReportMySignIn(long Id) : IRequest<ReportedSignInDto>;

public sealed class ReportMySignInHandler(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, AuditWriter audit, Auth.PasswordService passwords)
    : IRequestHandler<ReportMySignIn, ReportedSignInDto>
{
    public async Task<ReportedSignInDto> Handle(ReportMySignIn r, CancellationToken ct)
    {
        var row = await db.SignInLogs.AsNoTracking().FirstOrDefaultAsync(l => l.Id == r.Id && l.UserId == me.UserId, ct)
                  ?? throw AppException.NotFound("sign_in_not_found");
        var others = await db.Sessions.Where(s => s.UserId == me.UserId && s.Id != me.SessionId && s.RevokedAt == null)
            .Select(s => s.Id).ToListAsync(ct);
        var ended = others.Count == 0 ? 0 : await writer.RevokeSessionsAsync(me.TenantId, me.UserId, others, "reported_sign_in", me.Actor, ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("user.sign_in_reported", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "user",
            me.UserId.ToString("D"), null, new { signInId = row.Id, row.OccurredAt, row.Ip, row.UserAgent, row.ClientId, result = row.Result.ToString(), sessionsEnded = ended }),
            ct);
        var hasPassword = await passwords.CurrentAsync(me.UserId, ct) is not null;
        return new ReportedSignInDto(row.Id, ended, hasPassword ? "/password/change?ReturnUrl=%2Fportal%2Fsecurity" : null);
    }
}

/// <summary>An organisation the person belongs to (docs/13 row 2e, Entra "Organizations"): the home one, or one that invited them as a guest.</summary>
public sealed record MyOrganizationDto(Guid TenantId, string Name, string Relationship, bool Current, DateTimeOffset? Since);

public sealed record ListMyOrganizations : IRequest<IReadOnlyList<MyOrganizationDto>>;

/// <summary>What leaving did; <c>SignedOut</c> = the current session was the guest session that just ended.</summary>
public sealed record LeftOrganizationDto(Guid TenantId, bool SignedOut);

/// <summary>
/// Leave an organisation the person is a guest of (docs/00 D85): the guest account there is deleted as an administrator would (sessions end,
/// products hear <c>user.deleted</c>, restorable for 30 days by that organisation); the home organisation cannot be left.
/// </summary>
public sealed record LeaveMyOrganization(Guid TenantId) : IRequest<LeftOrganizationDto>;

public sealed class MyOrganizationHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, AuditWriter audit)
    : IRequestHandler<ListMyOrganizations, IReadOnlyList<MyOrganizationDto>>, IRequestHandler<LeaveMyOrganization, LeftOrganizationDto>
{
    /// <summary>The person behind the session: the home account of a linked guest, else the signed-in account itself.</summary>
    private async Task<User> BaseAsync(CancellationToken ct)
    {
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
        return user.HomeUserId is { } home
            ? await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == home && u.DeletedAt == null, ct) ?? user
            : user;
    }

    /// <summary>Guest accounts of the person: linked to the home account, or (an email-code guest) the account itself.</summary>
    private IQueryable<User> GuestAccounts(User person) =>
        db.Users.IgnoreQueryFilters().Where(u => u.AccountType == AccountType.Guest && u.DeletedAt == null && u.InvitationState == BlueID.Application.Guests.GuestStates.Accepted
                                                 && (u.HomeUserId == person.Id || u.Id == person.Id));

    public async Task<IReadOnlyList<MyOrganizationDto>> Handle(ListMyOrganizations r, CancellationToken ct)
    {
        var person = await BaseAsync(ct);
        var rows = await (from u in GuestAccounts(person)
                          join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                          where t.DeletedAt == null
                          orderby t.Name
                          select new { t.Id, t.Name, u.CreatedAt }).AsNoTracking().ToListAsync(ct);
        var list = new List<MyOrganizationDto>();
        if (person.AccountType != AccountType.Guest)
        {
            var home = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == person.TenantId, ct);
            list.Add(new MyOrganizationDto(home.Id, home.Name, "home", home.Id == me.TenantId, person.CreatedAt));
        }

        list.AddRange(rows.Select(x => new MyOrganizationDto(x.Id, x.Name, "guest", x.Id == me.TenantId, x.CreatedAt)));
        return list;
    }

    public async Task<LeftOrganizationDto> Handle(LeaveMyOrganization r, CancellationToken ct)
    {
        var person = await BaseAsync(ct);
        if (person.AccountType != AccountType.Guest && person.TenantId == r.TenantId)
        {
            throw AppException.Conflict("organization_is_home");
        }

        var guest = await GuestAccounts(person).Where(u => u.TenantId == r.TenantId).AsNoTracking().FirstOrDefaultAsync(ct)
                    ?? throw AppException.NotFound("organization_not_found");
        await writer.DeleteUserAsync(guest.TenantId, guest.Id, me.Actor, ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("user.left_organization", AuditResult.Success, guest.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "user",
            guest.Id.ToString("D"), null, new { homeUserId = guest.HomeUserId, homeTenantId = guest.HomeTenantId }), ct);
        return new LeftOrganizationDto(guest.TenantId, guest.TenantId == me.TenantId);
    }
}
