using BlueID.Application.Auth;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Second step after a correct password (PROMPT 6.1): authenticator app code, passkey or security key, code by mail
/// (when the tenant allows it, or as the extra challenge after mass guessing), recovery code. Reached only with a
/// pending sign-in ticket; every failure is one generic message and counts against the account (FactorLimiter).
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class LoginMfaModel(
    BlueIdDbContext db, PendingSignIn pending, MfaService mfa, WebAuthnService webauthn, PolicyReader policies, SignInService signIn,
    SignInFinisher finisher) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "t")]
    public string? Token { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    [BindProperty]
    public bool Remember { get; set; }

    [BindProperty]
    public string? State { get; set; }

    [BindProperty]
    public string? Credential { get; set; }

    public PendingSignIn.Ticket? Ticket { get; private set; }
    public IReadOnlyList<MfaMethod> Factors { get; private set; } = [];
    public bool HasTotp => Factors.Any(f => f.Type == MfaMethodType.Totp);
    public bool HasPasskey => Factors.Any(f => f.Type == MfaMethodType.Webauthn);
    public MfaMethod? EmailMethod => Factors.FirstOrDefault(f => f.Type == MfaMethodType.EmailOtp);
    public bool HasRecovery { get; private set; }
    public bool OfferRemember { get; private set; }
    public int RememberDays { get; private set; }
    public bool EmailSent { get; private set; }
    public bool PasskeyOnly => Ticket?.RequiredAcr == TokenClaims.AcrPhishingResistant;
    public string? ErrorKey { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct) => await LoadAsync(ct) is null ? RedirectToPage("/Login") : Page();

    public async Task<IActionResult> OnPostTotpAsync(CancellationToken ct) =>
        await VerifyAsync(user => mfa.VerifyTotpAsync(user, Code ?? "", ct), ct);

    public async Task<IActionResult> OnPostRecoveryAsync(CancellationToken ct) =>
        await VerifyAsync(user => mfa.UseRecoveryCodeAsync(user, Code ?? "", ct), ct);

    public async Task<IActionResult> OnPostEmailAsync(CancellationToken ct) =>
        await VerifyAsync(user => mfa.VerifyEmailCodeAsync(user, Ticket!.Extra ? null : EmailMethod?.Id, Code ?? "", ct), ct);

    public async Task<IActionResult> OnPostSendEmailAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null)
        {
            return RedirectToPage("/Login");
        }

        if (PasskeyOnly || (!Ticket!.Extra && EmailMethod is null))
        {
            return Page();
        }

        // Whether a code went out (or was held back by the resend limit) is not shown: the page asks for the code either way.
        await mfa.SendSignInCodeAsync(user, Ticket.Extra ? null : EmailMethod!.Id, ct);
        EmailSent = true;
        return Page();
    }

    public async Task<IActionResult> OnGetPasskeyOptionsAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null || !HasPasskey)
        {
            return NotFound();
        }

        var c = await webauthn.RequestOptionsAsync(user, ct);
        Response.Headers.CacheControl = "no-store";
        return new JsonResult(new { state = c.State, publicKey = c.PublicKey });
    }

    public async Task<IActionResult> OnPostPasskeyAsync(CancellationToken ct) =>
        await VerifyAsync(async user =>
        {
            try
            {
                return (await webauthn.AuthenticateAsync(State ?? "", Credential ?? "", user, ct)).Result;
            }
            catch (WebAuthnException ex)
            {
                return FactorResult.Fail("passkey_" + ex.Code);
            }
        }, ct);

    private async Task<IActionResult> VerifyAsync(Func<User, Task<FactorResult>> check, CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null)
        {
            return RedirectToPage("/Login");
        }

        var result = await check(user);
        Code = null;
        // A phishing-resistant sign-in was asked for: only a passkey / security key satisfies it.
        if (result.Ok && PasskeyOnly && !result.Amr.Contains("hwk"))
        {
            result = FactorResult.Fail("phr_required");
        }

        if (!result.Ok)
        {
            await signIn.LogFailureAsync(user.UserPrincipalName, user, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                result.FailureCode ?? "mfa_failed", ct);
            ErrorKey = result.FailureCode == "mfa_locked" ? "mfa.error_wait" : "mfa.error_invalid";
            EmailSent = Request.Query["handler"] == "Email";
            return Page();
        }

        var t = Ticket!;
        return await finisher.FinishAsync(new PageContextLike(HttpContext, Url.IsLocalUrl), user, SignInFinisher.Combine(t.Amr, result.Amr), t.MustChange,
            t.ReturnUrl, Remember && OfferRemember, t.ClientId, ct, t.Upstream);
    }

    private async Task<User?> LoadAsync(CancellationToken ct)
    {
        Ticket = pending.Read(Token);
        if (Ticket is null || Ticket.Verified)
        {
            return null;
        }

        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == Ticket.UserId && u.DeletedAt == null, ct);
        if (user is null || user.SecurityStamp != Ticket.Stamp || user.Status != UserStatus.Active)
        {
            return null;
        }

        Factors = Ticket.Extra ? [] : await mfa.FactorsAsync(user, ct);
        HasRecovery = !Ticket.Extra && await mfa.RecoveryCodesLeftAsync(user.Id, ct) > 0;
        RememberDays = (await policies.MfaAsync(user.TenantId, ct)).RememberDeviceDays;
        OfferRemember = !Ticket.Extra && Ticket.RequiredAcr is null && RememberDays > 0;
        return user;
    }
}
