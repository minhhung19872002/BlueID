using System.Security.Claims;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Web;

/// <summary>
/// The other accounts signed in on this browser (PROMPT 3 "trang chọn tài khoản khi trình duyệt có nhiều phiên", docs/00 D33).
/// The session cookie holds the active session; this protected cookie lists up to <see cref="Max"/> other sessions (user, session,
/// security stamp). Nothing here grants anything by itself: an entry is used only after the session validates again exactly as
/// the session cookie does (live session, active user and tenant, same stamp). Guest sessions tied to one another (home and its
/// guest sessions, docs/00 D21) are one person, not separate accounts, and are not listed.
/// </summary>
public static class BrowserAccounts
{
    public const int Max = 5;
    private const string Purpose = "blueid.browser-accounts.v1";

    public sealed record Entry(Guid UserId, Guid SessionId, string Stamp);

    public sealed class Options(bool plainHttpAllowed)
    {
        public string CookieName { get; } = plainHttpAllowed ? "bid_accounts" : "__Host-bid_accounts";
        public bool Secure { get; } = !plainHttpAllowed;
    }

    public static IReadOnlyList<Entry> Read(HttpContext http)
    {
        var o = http.RequestServices.GetRequiredService<Options>();
        if (!http.Request.Cookies.TryGetValue(o.CookieName, out var value) || string.IsNullOrEmpty(value))
        {
            return [];
        }

        try
        {
            var json = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose).Unprotect(value);
            return JsonSerializer.Deserialize<List<Entry>>(json) ?? [];
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or JsonException)
        {
            return [];
        }
    }

    public static void Write(HttpContext http, IReadOnlyList<Entry> entries)
    {
        var o = http.RequestServices.GetRequiredService<Options>();
        if (entries.Count == 0)
        {
            http.Response.Cookies.Delete(o.CookieName, new CookieOptions { Path = "/", Secure = o.Secure, HttpOnly = true, SameSite = SameSiteMode.Lax });
            return;
        }

        var value = http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose)
            .Protect(JsonSerializer.Serialize(entries.Take(Max).ToList()));
        http.Response.Cookies.Append(o.CookieName, value, new CookieOptions
        {
            Path = "/", Secure = o.Secure, HttpOnly = true, SameSite = SameSiteMode.Lax, MaxAge = SessionService.DefaultLifetime, IsEssential = true,
        });
    }

    /// <summary>Cookie event: a sign-in of another person keeps the session that was active as one of this browser's accounts.</summary>
    public static async Task OnSigningInAsync(HttpContext http, ClaimsPrincipal incoming)
    {
        if (!Guid.TryParse(incoming.FindFirstValue(BidClaims.Session), out var newSid) || !Guid.TryParse(incoming.FindFirstValue(BidClaims.Subject), out var newUid))
        {
            return;
        }

        var entries = Read(http).Where(e => e.SessionId != newSid && e.UserId != newUid).ToList();
        var current = await http.AuthenticateAsync(SessionCookie.Scheme);
        if (current.Succeeded && Guid.TryParse(current.Principal!.FindFirstValue(BidClaims.Session), out var oldSid) &&
            Guid.TryParse(current.Principal.FindFirstValue(BidClaims.Subject), out var oldUid) && oldUid != newUid && oldSid != newSid &&
            !await RelatedAsync(http, oldSid, newSid) && await PersistentAsync(http, oldSid))
        {
            entries.RemoveAll(e => e.UserId == oldUid);
            entries.Insert(0, new Entry(oldUid, oldSid, current.Principal.FindFirstValue(BidClaims.Stamp) ?? ""));
        }

        Write(http, entries);
    }

    /// <summary>
    /// docs/00 D84: a session the person chose not to keep after the browser closes is never listed — this cookie outlives the browser,
    /// and the picker would bring the session back without asking for anything.
    /// </summary>
    private static Task<bool> PersistentAsync(HttpContext http, Guid sessionId) =>
        http.RequestServices.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters()
            .AnyAsync(s => s.Id == sessionId && s.Persistent, http.RequestAborted);

    /// <summary>A guest session and the home session it hangs on (or two guest sessions of one home session).</summary>
    private static async Task<bool> RelatedAsync(HttpContext http, Guid a, Guid b)
    {
        var db = http.RequestServices.GetRequiredService<BlueIdDbContext>();
        var rows = await db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.Id == a || s.Id == b)
            .Select(s => new { s.Id, s.ParentSessionId }).ToListAsync(http.RequestAborted);
        var pa = rows.FirstOrDefault(r => r.Id == a)?.ParentSessionId;
        var pb = rows.FirstOrDefault(r => r.Id == b)?.ParentSessionId;
        return pa == b || pb == a || (pa is not null && pa == pb);
    }

    /// <summary>The entries whose session still validates (the others are dropped from the cookie).</summary>
    public static async Task<IReadOnlyList<Entry>> ValidAsync(HttpContext http, CancellationToken ct)
    {
        var sessions = http.RequestServices.GetRequiredService<SessionService>();
        var all = Read(http);
        var valid = new List<Entry>();
        foreach (var e in all)
        {
            if ((await sessions.ValidateAsync(e.UserId, e.SessionId, e.Stamp, ct)).IsValid)
            {
                valid.Add(e);
            }
        }

        if (valid.Count != all.Count)
        {
            Write(http, valid);
        }

        return valid;
    }
}
