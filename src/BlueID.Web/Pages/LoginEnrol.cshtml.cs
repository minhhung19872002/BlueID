using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Localization;

namespace BlueID.Web.Pages;

/// <summary>
/// Enrolment right after the password when the tenant requires a second factor and the person has none (PROMPT 6.1):
/// an authenticator app (QR code, works without JavaScript) or a passkey. The recovery codes are shown once; the
/// sign-in then finishes with the new factor counted.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class LoginEnrolModel(
    BlueIdDbContext db, PendingSignIn pending, MfaService mfa, WebAuthnService webauthn, SignInFinisher finisher, IStringLocalizer t) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "t")]
    public string? Token { get; set; }

    [BindProperty]
    public Guid MethodId { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    [BindProperty]
    public string? State { get; set; }

    [BindProperty]
    public string? Credential { get; set; }

    public PendingSignIn.Ticket? Ticket { get; private set; }
    public TotpEnrolment? Totp { get; private set; }
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }
    /// <summary>Ticket that finishes the sign-in once the codes are saved.</summary>
    public string? ContinueToken { get; private set; }
    public string? ErrorText { get; private set; }
    public bool PasskeyOnly => Ticket?.RequiredAcr == TokenClaims.AcrPhishingResistant;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null)
        {
            return RedirectToPage("/Login");
        }

        if (!PasskeyOnly)
        {
            Totp = await mfa.BeginTotpAsync(user, null, ct);
        }

        return Page();
    }

    public async Task<IActionResult> OnPostTotpAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null || PasskeyOnly)
        {
            return RedirectToPage("/Login");
        }

        try
        {
            var codes = await mfa.ConfirmTotpAsync(user, MethodId, Code ?? "", Actor(user), ct);
            return Done(user, codes, ["otp"]);
        }
        catch (AppException ex)
        {
            ErrorText = t.ErrorText(ex);
            Totp = await mfa.BeginTotpAsync(user, null, ct);
            return Page();
        }
    }

    public async Task<IActionResult> OnGetPasskeyOptionsAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null)
        {
            return NotFound();
        }

        var c = await webauthn.CreationOptionsAsync(user, ct);
        Response.Headers.CacheControl = "no-store";
        return new JsonResult(new { state = c.State, publicKey = c.PublicKey });
    }

    public async Task<IActionResult> OnPostPasskeyAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null)
        {
            return RedirectToPage("/Login");
        }

        try
        {
            var codes = await webauthn.RegisterAsync(user, State ?? "", Credential ?? "", null, Actor(user), ct);
            return Done(user, codes, ["hwk"]);
        }
        catch (Exception ex) when (ex is WebAuthnException or AppException)
        {
            ErrorText = ex is AppException a ? t.ErrorText(a) : t["login.error_passkey"].Value;
            if (!PasskeyOnly)
            {
                Totp = await mfa.BeginTotpAsync(user, null, ct);
            }

            return Page();
        }
    }

    /// <summary>Codes saved: finish the sign-in with the factor just enrolled.</summary>
    public async Task<IActionResult> OnPostContinueAsync([FromForm(Name = "c")] string? continueToken, CancellationToken ct)
    {
        var done = pending.Read(continueToken);
        if (done is not { Verified: true })
        {
            return RedirectToPage("/Login");
        }

        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == done.UserId && u.DeletedAt == null, ct);
        if (user is null || user.SecurityStamp != done.Stamp)
        {
            return RedirectToPage("/Login");
        }

        return await finisher.FinishAsync(new PageContextLike(HttpContext, Url.IsLocalUrl), user, done.Amr, done.MustChange, done.ReturnUrl, false, done.ClientId, ct,
            done.Upstream);
    }

    private IActionResult Done(User user, IReadOnlyList<string>? codes, string[] amr)
    {
        var verified = Ticket! with { Amr = SignInFinisher.Combine(Ticket.Amr, amr), Verified = true };
        ContinueToken = pending.Issue(verified);
        RecoveryCodes = codes ?? [];
        return Page();
    }

    private Actor Actor(User user) => new(user.Id, user.UserPrincipalName, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString());

    private async Task<User?> LoadAsync(CancellationToken ct)
    {
        Ticket = pending.Read(Token);
        // BUG-091: only a ticket issued for enrolment, and only for someone with no factor yet — checked at every handler, so a password
        // alone (a second-factor ticket, or a person who already has TOTP or a passkey) never adds the attacker's own factor.
        if (Ticket is null || Ticket.Verified || Ticket.Step != PendingSignIn.EnrolStep)
        {
            return null;
        }

        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == Ticket.UserId && u.DeletedAt == null, ct);
        if (user is null || user.SecurityStamp != Ticket.Stamp || user.Status != UserStatus.Active)
        {
            return null;
        }

        return (await mfa.FactorsAsync(user, ct)).Count > 0 ? null : user;
    }
}
