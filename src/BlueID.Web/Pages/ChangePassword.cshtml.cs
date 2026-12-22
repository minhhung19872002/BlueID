using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

namespace BlueID.Web.Pages;

/// <summary>
/// Password change, two ways in. Required after sign-in (seeded or reset accounts): a pending ticket from the sign-in page names the user
/// and the security stamp it was issued for. By choice (PROMPT 6.7 "thông tin bảo mật … mật khẩu", BUG-134): a signed-in person types their
/// current password first; people whose password lives elsewhere (their organisation's IdP, the pass-through agent) or who have none are
/// told so. Either way every session ends (PROMPT 6.2) and this browser gets a fresh one.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class ChangePasswordModel(PendingPasswordChange pending, IDirectoryWriter writer, SessionService sessions, BlueIdDbContext db,
    PasswordService passwords, PasswordResetService resets, SignInService signIn, Microsoft.Extensions.Localization.IStringLocalizer t) : PageModel
{
    /// <summary>From the short-lived cookie the sign-in set (BUG-115); never from the URL.</summary>
    private string? Token => Request.Cookies[PendingPasswordChange.CookieName(HttpContext)];

    [BindProperty]
    public string? CurrentPassword { get; set; }

    [BindProperty]
    public string? NewPassword { get; set; }

    [BindProperty]
    public string? ConfirmPassword { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary>A conditional access policy sent the person here because their account is at risk (docs/00 D119): only changes the text.</summary>
    [BindProperty(SupportsGet = true)]
    public bool Risk { get; set; }

    public string? ErrorText { get; private set; }

    /// <summary>The signed-in person changes their password by choice (no pending ticket).</summary>
    public bool ByChoice { get; private set; }

    /// <summary>By choice, but BlueID holds no password of theirs to change (it lives elsewhere, or they never had one).</summary>
    public bool NotHere { get; private set; }

    public string Back => SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl ?? "/portal/security");

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (pending.Read(Token) is not null)
        {
            return Page();
        }

        var me = await SignedInAsync(ct);
        if (me is null)
        {
            return RedirectToPage("/Login", new { ReturnUrl = Request.Path + Request.QueryString });
        }

        ByChoice = true;
        NotHere = await NotHereAsync(me, ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var ticket = pending.Read(Token);
        if (ticket is null)
        {
            return await ByChoiceAsync(ct);
        }

        if (string.IsNullOrEmpty(NewPassword) || NewPassword != ConfirmPassword)
        {
            ErrorText = t["change_password.error_mismatch"].Value;
            return Page();
        }

        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == ticket.UserId && u.DeletedAt == null, ct);
        if (user is null || user.SecurityStamp != ticket.Stamp || user.Status != Domain.UserStatus.Active)
        {
            return RedirectToPage("/Login");
        }

        try
        {
            var actor = new Actor(user.Id, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString());
            user = await writer.ChangePasswordAsync(ticket.TenantId, ticket.UserId, NewPassword, false, "required_change", actor, ct);
        }
        catch (ValidationFailedException ex)
        {
            ErrorText = t.ErrorText(ex);
            return Page();
        }

        PendingPasswordChange.Forget(HttpContext);
        var session = await sessions.CreateAsync(user, ticket.Amr ?? ["pwd"], HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), ct,
            persistent: StaySignedIn.Chosen(HttpContext));
        await HttpContext.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(user, session), new AuthenticationProperties { IsPersistent = session.Persistent });
        var back = ticket.ReturnUrl is { } r && Url.IsLocalUrl(r) ? r : "/portal/";
        return LocalRedirect(back);
    }

    private async Task<IActionResult> ByChoiceAsync(CancellationToken ct)
    {
        var me = await SignedInAsync(ct);
        if (me is null)
        {
            return RedirectToPage("/Login");
        }

        ByChoice = true;
        if (SessionCookie.SupportWriteRefused(HttpContext))
        {
            ErrorText = t["error.support_session_read_only"].Value;
            return Page();
        }

        if (NotHere = await NotHereAsync(me, ct))
        {
            return Page();
        }

        // The current password first: a browser left signed in must not be enough to take the account over.
        // BUG-143: counted like the sign-in page (and refused while the account is locked), so a session cannot grind the password.
        if (string.IsNullOrEmpty(CurrentPassword) || !await signIn.VerifyCurrentPasswordAsync(me, CurrentPassword, HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(), DeviceCookie.Ensure(HttpContext), ct))
        {
            ErrorText = t["change_password.error_current"].Value;
            return Page();
        }

        if (string.IsNullOrEmpty(NewPassword) || NewPassword != ConfirmPassword)
        {
            ErrorText = t["change_password.error_mismatch"].Value;
            return Page();
        }

        // The new session keeps how this one was proved (password, second factor), like the forced change keeps the sign-in's.
        var current = Guid.TryParse(User.FindFirstValue(BidClaims.Session), out var sid)
            ? await db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(x => x.Id == sid).Select(x => new { x.Amr, x.Persistent }).FirstOrDefaultAsync(ct)
            : null;
        var amr = current is not null ? System.Text.Json.JsonSerializer.Deserialize<string[]>(current.Amr) ?? [] : [];
        try
        {
            var actor = new Actor(me.Id, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString());
            me = await writer.ChangePasswordAsync(me.TenantId, me.Id, NewPassword, false, "self_service", actor, ct);
        }
        catch (ValidationFailedException ex)
        {
            ErrorText = t.ErrorText(ex);
            return Page();
        }

        // Every session ended with the change; this browser continues in a new one (the person just proved the password).
        var session = await sessions.CreateAsync(me, amr.Length > 0 ? amr : ["pwd"], HttpContext.Connection.RemoteIpAddress?.ToString(),
            Request.Headers.UserAgent.ToString(), ct, persistent: current?.Persistent ?? true);
        await HttpContext.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(me, session), new AuthenticationProperties { IsPersistent = session.Persistent });
        return LocalRedirect(Back);
    }

    private async Task<Domain.User?> SignedInAsync(CancellationToken ct) =>
        Guid.TryParse(User.FindFirstValue(BidClaims.Subject), out var id)
            ? await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == id && u.DeletedAt == null && u.Status == Domain.UserStatus.Active, ct)
            : null;

    private async Task<bool> NotHereAsync(Domain.User me, CancellationToken ct) =>
        me.AccountType != Domain.AccountType.Member || await resets.ManagedElsewhereAsync(me, ct) || await passwords.CurrentAsync(me.Id, ct) is null;
}
