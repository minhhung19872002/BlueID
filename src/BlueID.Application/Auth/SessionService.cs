using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

/// <summary>SupportGrantId: the session is a platform operator's support session (docs/00 D41), read from the row, never from the cookie.</summary>
public sealed record SessionCheck(bool IsValid, Guid TenantId, Guid UserId, Guid SessionId, Guid? SupportGrantId = null);

/// <summary>Browser sessions of BlueID (auth.sessions). Every request with a session cookie is checked here.</summary>
public sealed class SessionService(BlueIdDbContext db, OAuth.BackchannelLogoutQueue backchannel, Guests.GuestAccess guests, TimeProvider clock)
{
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromDays(14);
    private static readonly TimeSpan TouchEvery = TimeSpan.FromMinutes(5);

    public async Task<Session> CreateAsync(User user, IReadOnlyList<string> amr, string? ip, string? userAgent, CancellationToken ct, Guid? parentSessionId = null)
    {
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
        };
        db.Sessions.Add(s);
        await db.SaveChangesAsync(ct);
        return s;
    }

    /// <summary>
    /// Session not revoked or expired, user active, tenant active, security stamp unchanged. Same rule for every way
    /// in (lesson 8). Platform-level query: runs before the tenant of the request is known.
    /// </summary>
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
        // A guest session lives as long as the home session it came from, and only while guest access holds (docs/00 D21).
        if (valid && row!.ParentSessionId is { } parentId)
        {
            // A support session opens no guest sessions elsewhere (docs/00 D41): the other tenant granted nothing.
            valid = await db.Sessions.IgnoreQueryFilters().AsNoTracking()
                .AnyAsync(p => p.Id == parentId && p.RevokedAt == null && p.DeletedAt == null && p.ExpiresAt > now && p.SupportGrantId == null, ct);
        }

        if (valid && row!.AccountType == AccountType.Guest)
        {
            var guest = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == userId, ct);
            valid = await guests.CheckAsync(guest, ct) is null;
        }

        if (valid && now - row!.LastSeenAt > TouchEvery)
        {
            // A support session ends when its grant says (docs/00 D41): it never slides.
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == sessionId)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.LastSeenAt, now)
                    .SetProperty(x => x.ExpiresAt, x => x.SupportGrantId == null ? now + DefaultLifetime : x.ExpiresAt), ct);
        }

        return new SessionCheck(valid, row?.TenantId ?? Guid.Empty, userId, sessionId, row?.SupportGrantId);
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
