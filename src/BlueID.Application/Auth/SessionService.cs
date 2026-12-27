using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

/// <summary>SupportGrantId: the session is a platform operator's support session (docs/00 D41), read from the row, never from the cookie.</summary>
/// <summary>A valid session, its person, and the tenant's token policy (null = none set).</summary>
public sealed record LoadedSession(Session Session, User User, int? TenantAccessMinutes, int? TenantRefreshDays)
{
    /// <summary>Contract 1.34 (B-29): the person's organisation blocked the application asked about (read in the same query, P12-08).</summary>
    public bool AppBlocked { get; init; }
}

public sealed record SessionCheck(bool IsValid, Guid TenantId, Guid UserId, Guid SessionId, Guid? SupportGrantId = null);

/// <summary>Browser sessions of BlueID (auth.sessions). Every request with a session cookie is checked here.</summary>
public sealed class SessionService(BlueIdDbContext db, OAuth.BackchannelLogoutQueue backchannel, Guests.GuestAccess guests, TimeProvider clock)
{
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromDays(14);
    private static readonly TimeSpan TouchEvery = TimeSpan.FromMinutes(5);

    public async Task<Session> CreateAsync(User user, IReadOnlyList<string> amr, string? ip, string? userAgent, CancellationToken ct, Guid? parentSessionId = null,
        bool persistent = true)
    {
        // Contract 1.19: every way in ends here; a resource account gets no session, whichever way asked (last line of defence).
        if (user.AccountType == AccountType.Resource)
        {
            throw new InvalidOperationException("A resource account never signs in.");
        }

        var now = clock.GetUtcNow();
        var s = new Session
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            CreatedAt = now,
            LastSeenAt = now,
            Ip = ip,
            UserAgent = userAgent is { Length: > 512 } ua ? ua[..512] : userAgent,
            Amr = JsonSerializer.Serialize(amr),
            ExpiresAt = now + DefaultLifetime,
            ParentSessionId = parentSessionId,
            Persistent = persistent,
        };
        db.Sessions.Add(s);
        await db.SaveChangesAsync(ct);
        return s;
    }

    /// <summary>
    /// Session not revoked or expired, user active, tenant active, security stamp unchanged. Same rule for every way
    /// in (lesson 8). Platform-level query: runs before the tenant of the request is known.
    /// </summary>
    private async Task<bool> SupportGrantHoldsAsync(Guid grantId, DateTimeOffset now, CancellationToken ct)
    {
        var op = await (from g in db.SupportGrants.IgnoreQueryFilters()
                        join u in db.Users.IgnoreQueryFilters() on g.OperatorId equals u.Id
                        join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                        where g.Id == grantId && g.EndsAt > now && u.DeletedAt == null && u.Status == UserStatus.Active && t.Type == TenantType.Platform
                        select new { u.Id, u.TenantId }).FirstOrDefaultAsync(ct);
        if (op is null)
        {
            return false;
        }

        // Read across tenants: the request is in the supported person's tenant, the operator's roles live in the platform tenant.
        var roles = await db.AdminRoleAssignments.IgnoreQueryFilters()
            .Where(a => a.UserId == op.Id && a.TenantId == op.TenantId && a.DeletedAt == null && a.Scope == AdminScope.Tenant)
            .Select(a => a.RoleCode).ToListAsync(ct);
        return roles.Any(r => Security.AdminRoles.BuiltIn.TryGetValue(r, out var perms) && perms.Contains(Security.Permissions.PlatformTenantsWrite));
    }

    public async Task<SessionCheck> ValidateAsync(Guid userId, Guid sessionId, string stamp, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var row = await (from s in db.Sessions.IgnoreQueryFilters()
                         join u in db.Users.IgnoreQueryFilters() on s.UserId equals u.Id
                         join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                         where s.Id == sessionId && s.UserId == userId
                         select new { s.TenantId, s.RevokedAt, s.ExpiresAt, s.LastSeenAt, s.DeletedAt, s.ParentSessionId, s.SupportGrantId, u.Status, u.SecurityStamp, u.AccountType,
                             UserDeleted = u.DeletedAt, TenantStatus = t.Status })
            .AsNoTracking().FirstOrDefaultAsync(ct);
        var valid = row is not null && row.RevokedAt is null && row.DeletedAt is null && row.ExpiresAt > now && row.UserDeleted is null &&
                    row.Status == UserStatus.Active && row.TenantStatus is TenantStatus.Active or TenantStatus.Trial &&
                    System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                        System.Text.Encoding.UTF8.GetBytes(row.SecurityStamp), System.Text.Encoding.UTF8.GetBytes(stamp));
        valid = valid && await StillHoldsAsync(userId, sessionId, row!.ParentSessionId, row.SupportGrantId, row.AccountType, null, row.LastSeenAt, now, ct);
        return new SessionCheck(valid, row?.TenantId ?? Guid.Empty, userId, sessionId, row?.SupportGrantId);
    }

    /// <summary>
    /// The token endpoint's check (P12-08): the session and its person, loaded and validated in one round trip (they are needed anyway to
    /// issue the tokens); null when the session no longer holds. Same rules as <see cref="ValidateAsync"/> — the stamp is the user's own.
    /// </summary>
    public async Task<LoadedSession?> LoadValidAsync(Guid userId, Guid sessionId, CancellationToken ct, Guid? applicationId = null)
    {
        var now = clock.GetUtcNow();
        // The tenant's token policy comes along (left join): the token endpoint needs it for the lifetimes anyway (P12-08).
        var row = await (from s in db.Sessions.IgnoreQueryFilters()
                         join u in db.Users.IgnoreQueryFilters() on s.UserId equals u.Id
                         join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                         join p in db.TokenPolicies.IgnoreQueryFilters().Where(x => x.DeletedAt == null) on t.Id equals p.TenantId into policies
                         from p in policies.DefaultIfEmpty()
                         where s.Id == sessionId && s.UserId == userId
                         select new { Session = s, User = u, TenantStatus = t.Status, Access = p == null ? null : p.AccessTokenMinutes,
                             Refresh = p == null ? null : p.RefreshTokenDays,
                             Blocked = applicationId != null && db.BlockedApplications.IgnoreQueryFilters()
                                 .Any(b => b.TenantId == u.TenantId && b.ApplicationId == applicationId && b.DeletedAt == null) })
            .AsNoTracking().FirstOrDefaultAsync(ct);
        if (row is null)
        {
            return null;
        }

        var (s0, u0) = (row.Session, row.User);
        var valid = s0.RevokedAt is null && s0.DeletedAt is null && s0.ExpiresAt > now && u0.DeletedAt is null && u0.Status == UserStatus.Active &&
                    row.TenantStatus is TenantStatus.Active or TenantStatus.Trial &&
                    await StillHoldsAsync(userId, sessionId, s0.ParentSessionId, s0.SupportGrantId, u0.AccountType, u0, s0.LastSeenAt, now, ct);
        return valid ? new LoadedSession(s0, u0, row.Access, row.Refresh) { AppBlocked = row.Blocked } : null;
    }

    /// <summary>The checks beyond the session row itself: parent session, support grant, guest access; touches the session.</summary>
    private async Task<bool> StillHoldsAsync(Guid userId, Guid sessionId, Guid? parentSessionId, Guid? supportGrantId, AccountType accountType, User? loaded,
        DateTimeOffset lastSeenAt, DateTimeOffset now, CancellationToken ct)
    {
        // Contract 1.19: no session of a resource account holds.
        var valid = accountType != AccountType.Resource && (accountType != AccountType.Partner || parentSessionId is not null);
        // A guest session lives as long as the home session it came from, and only while guest access holds (docs/00 D21).
        if (valid && parentSessionId is { } parentId)
        {
            // A support session opens no guest sessions elsewhere (docs/00 D41): the other tenant granted nothing.
            valid = await db.Sessions.IgnoreQueryFilters().AsNoTracking()
                .AnyAsync(p => p.Id == parentId && p.RevokedAt == null && p.DeletedAt == null && p.ExpiresAt > now && p.SupportGrantId == null, ct);
        }

        // A support session holds only while its grant and its operator do (docs/00 D41, BUG-069): an operator who is disabled, deleted
        // or loses the platform permission loses the sessions opened for them at once; a purged grant ends them too.
        if (valid && supportGrantId is { } grantId)
        {
            valid = await SupportGrantHoldsAsync(grantId, now, ct);
        }

        if (valid && accountType == AccountType.Partner)
        {
            // Contract 1.87 (D170): the relationship, both organisations and the person at home, asked every time.
            valid = await Access.PartnerAccess.CheckAsync(db, userId, now, ct) is null;
        }

        if (valid && accountType == AccountType.Guest)
        {
            var guest = loaded ?? await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == userId, ct);
            valid = await guests.CheckAsync(guest, ct) is null;
        }

        if (valid && now - lastSeenAt > TouchEvery)
        {
            // A support session ends when its grant says (docs/00 D41): it never slides.
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sessionId)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.LastSeenAt, now)
                    .SetProperty(x => x.ExpiresAt, x => x.SupportGrantId == null ? now + DefaultLifetime : x.ExpiresAt), ct);
        }

        return valid;
    }

    /// <summary>
    /// Ends one session (sign-out) and queues back-channel logout for the applications that used it. Revocation by an
    /// administrator goes through IDirectoryWriter (it also raises an event).
    /// </summary>
    public async Task EndAsync(Guid sessionId, string reason, CancellationToken ct)
    {
        await using var tx = db.Database.CurrentTransaction is null ? await db.Database.BeginTransactionAsync(ct) : null;
        var n = await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sessionId && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, clock.GetUtcNow()).SetProperty(x => x.RevokeReason, reason), ct);
        if (n > 0)
        {
            await backchannel.EnqueueAsync([sessionId], ct);
            // Signing out at home also ends the guest sessions opened from it (docs/00 D21).
            var children = await db.Sessions.IgnoreQueryFilters().Where(s => s.ParentSessionId == sessionId && s.RevokedAt == null).Select(s => s.Id).ToListAsync(ct);
            if (children.Count > 0)
            {
                await db.Sessions.IgnoreQueryFilters().Where(s => children.Contains(s.Id))
                    .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, clock.GetUtcNow()).SetProperty(x => x.RevokeReason, reason), ct);
                await backchannel.EnqueueAsync(children, ct);
            }
        }

        if (tx is not null)
        {
            await tx.CommitAsync(ct);
        }
    }
}
