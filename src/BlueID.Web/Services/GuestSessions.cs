using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Services;

/// <summary>The browser's current BlueID session and, for a guest session, the home session it came from.</summary>
public sealed record CurrentSessions(Session Session, User User, Session BaseSession, User BaseUser);

/// <summary>Opens guest sessions (docs/00 D21) and finds who is signed in.</summary>
public sealed class GuestSessions(BlueIdDbContext db, SignInService signIn)
{
    public async Task<CurrentSessions?> CurrentAsync(HttpContext http, CancellationToken ct)
    {
        var cookie = await http.AuthenticateAsync(SessionCookie.Scheme);
        if (!cookie.Succeeded || !Guid.TryParse(cookie.Principal!.FindFirstValue(BidClaims.Session), out var sid))
        {
            return null;
        }

        var session = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(s => s.Id == sid, ct);
        var user = session is null ? null : await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == session.UserId, ct);
        if (session is null || user is null)
        {
            return null;
        }

        if (session.ParentSessionId is not { } parentId)
        {
            return new CurrentSessions(session, user, session, user);
        }

        var parent = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(s => s.Id == parentId, ct);
        var baseUser = parent is null ? null : await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == parent.UserId, ct);
        return parent is null || baseUser is null ? null : new CurrentSessions(session, user, parent, baseUser);
    }

    /// <summary>Signs the browser in as <paramref name="guest"/> (all checks of SignInService.CompleteAsync apply); null when refused.</summary>
    public async Task<Session?> OpenAsync(HttpContext http, User guest, IReadOnlyList<string> amr, Guid? parentSessionId, CancellationToken ct)
    {
        // docs/00 D41: a support grant covers one person of one tenant; it opens nothing in the person's other organisations.
        if (parentSessionId is { } parent && await db.Sessions.IgnoreQueryFilters().AnyAsync(s => s.Id == parent && s.SupportGrantId != null, ct))
        {
            return null;
        }

        var session = await signIn.CompleteAsync(guest, amr, http.Connection.RemoteIpAddress?.ToString(), http.Request.Headers.UserAgent.ToString(), null,
            amr.Contains("mfa"), false, null, ct, parentSessionId);
        if (session is not null && parentSessionId is { } home)
        {
            // BUG-109: no credentials were asked for — the person authenticated when the home session began. That time is the guest
            // session's (auth_time, max_age, prompt=login), so switching away and back never counts as signing in again.
            var authenticatedAt = await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == home).Select(s => s.CreatedAt).FirstAsync(ct);
            await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == session.Id).ExecuteUpdateAsync(u => u.SetProperty(s => s.CreatedAt, authenticatedAt), ct);
            session.CreatedAt = authenticatedAt;
        }

        if (session is not null)
        {
            await http.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(guest, session),
                new AuthenticationProperties { IsPersistent = session.Persistent, IssuedUtc = DateTimeOffset.UtcNow });
        }

        return session;
    }

    /// <summary>Back to the home session a guest session came from (it is still the same browser sign-in).</summary>
    public Task ResumeAsync(HttpContext http, CurrentSessions current) =>
        http.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(current.BaseUser, current.BaseSession),
            new AuthenticationProperties { IsPersistent = current.BaseSession.Persistent, IssuedUtc = DateTimeOffset.UtcNow });
}
