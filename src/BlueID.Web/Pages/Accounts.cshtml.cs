using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Choose an account (PROMPT 3, docs/00 D33): the active session and the other sessions this browser keeps
/// (<see cref="BrowserAccounts"/>), each shown only while it still validates; another account signs in through the normal
/// sign-in page. OIDC prompt=select_account comes here.
/// </summary>
public sealed class AccountsModel(BlueIdDbContext db) : PageModel
{
    public sealed record Account(Guid SessionId, string DisplayName, string UserPrincipalName, string Organisation, bool Active);

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public Guid Session { get; set; }

    public IReadOnlyList<Account> Accounts { get; private set; } = [];

    public string Back => SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl);

    public string AnotherAccountUrl => "/login?fresh=true&ReturnUrl=" + Uri.EscapeDataString(Back);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        Accounts = await ListAsync(ct);
        return Accounts.Count == 0 ? Redirect(AnotherAccountUrl) : Page();
    }

    /// <summary>Switch: only to a session this browser holds and that still validates.</summary>
    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (Guid.TryParse(User.FindFirstValue(BidClaims.Session), out var active) && active == Session)
        {
            return LocalRedirect(Back);
        }

        var entry = (await BrowserAccounts.ValidAsync(HttpContext, ct)).FirstOrDefault(e => e.SessionId == Session);
        if (entry is null)
        {
            Accounts = await ListAsync(ct);
            return Accounts.Count == 0 ? Redirect(AnotherAccountUrl) : Page();
        }

        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == entry.UserId, ct);
        var session = await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstAsync(s => s.Id == entry.SessionId, ct);
        await HttpContext.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(user, session),
            new AuthenticationProperties { IsPersistent = session.Persistent, IssuedUtc = DateTimeOffset.UtcNow });
        return LocalRedirect(Back);
    }

    private async Task<IReadOnlyList<Account>> ListAsync(CancellationToken ct)
    {
        var rows = new List<(Guid Session, Guid User, bool Active)>();
        if (User.Identity?.IsAuthenticated == true && Guid.TryParse(User.FindFirstValue(BidClaims.Session), out var sid) &&
            Guid.TryParse(User.FindFirstValue(BidClaims.Subject), out var uid))
        {
            rows.Add((sid, uid, true));
        }

        rows.AddRange((await BrowserAccounts.ValidAsync(HttpContext, ct)).Select(e => (e.SessionId, e.UserId, false)));
        var userIds = rows.Select(r => r.User).ToList();
        var people = await (from u in db.Users.IgnoreQueryFilters()
                            join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                            where userIds.Contains(u.Id)
                            select new { u.Id, u.DisplayName, u.UserPrincipalName, Organisation = t.Name }).AsNoTracking().ToListAsync(ct);
        return rows.Where(r => people.Any(p => p.Id == r.User)).Select(r =>
        {
            var p = people.First(x => x.Id == r.User);
            return new Account(r.Session, p.DisplayName, p.UserPrincipalName, p.Organisation, r.Active);
        }).ToList();
    }
}
