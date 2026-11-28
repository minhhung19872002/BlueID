using System.Security.Cryptography;
using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Localization;

namespace BlueID.Web.Pages;

/// <summary>
/// The page the reset link opens (PROMPT 6.1). People with an authenticator app or passkey first pass it (or a
/// recovery code); the proof is a 10-minute signed ticket bound to this link. Then the new password, under the
/// tenant's policy. No session is created: the person signs in with the new password.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class ResetPasswordModel(
    PasswordResetService reset, MfaService mfa, WebAuthnService webauthn, SignInService signIn, IDataProtectionProvider protection, TimeProvider clock,
    IStringLocalizer t) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "token")]
    public string? ResetToken { get; set; }

    [BindProperty]
    public string? Proof { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    [BindProperty]
    public string? State { get; set; }

    [BindProperty]
    public string? Credential { get; set; }

    [BindProperty]
    public string? NewPassword { get; set; }

    [BindProperty]
    public string? ConfirmPassword { get; set; }

    public bool Invalid { get; private set; }
    public bool NeedsFactor { get; private set; }
    public bool HasTotp { get; private set; }
    public bool HasPasskey { get; private set; }
    public bool HasRecovery { get; private set; }
    public string? ErrorText { get; private set; }

    private ITimeLimitedDataProtector Protector => protection.CreateProtector("blueid.reset-proof").ToTimeLimitedDataProtector();

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        await LoadAsync(ct);
        return Page();
    }

    public Task<IActionResult> OnPostTotpAsync(CancellationToken ct) => VerifyAsync(u => mfa.VerifyTotpAsync(u, Code ?? "", ct), ct);

    public Task<IActionResult> OnPostRecoveryAsync(CancellationToken ct) => VerifyAsync(u => mfa.UseRecoveryCodeAsync(u, Code ?? "", ct), ct);

    public Task<IActionResult> OnPostPasskeyAsync(CancellationToken ct) => VerifyAsync(async u =>
    {
        try
        {
            return (await webauthn.AuthenticateAsync(State ?? "", Credential ?? "", u, ct)).Result;
        }
        catch (WebAuthnException ex)
        {
            return FactorResult.Fail("passkey_" + ex.Code);
        }
    }, ct);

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

    public async Task<IActionResult> OnPostPasswordAsync(CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null)
        {
            return Page();
        }

        if (NeedsFactor && !ProofValid(user))
        {
            return Page();
        }

        NeedsFactor = false;
        if (string.IsNullOrEmpty(NewPassword) || NewPassword != ConfirmPassword)
        {
            ErrorText = t["change_password.error_mismatch"].Value;
            return Page();
        }

        try
        {
            await reset.CompleteAsync(ResetToken!, user, NewPassword,
                new Actor(user.Id, user.UserPrincipalName, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString()), ct);
        }
        catch (AppException ex)
        {
            ErrorText = t.ErrorText(ex);
            if (ex.Code == "reset_link_invalid")
            {
                Invalid = true;
            }

            return Page();
        }

        return Redirect("/login?reset=true");
    }

    private async Task<IActionResult> VerifyAsync(Func<User, Task<FactorResult>> check, CancellationToken ct)
    {
        var user = await LoadAsync(ct);
        if (user is null || !NeedsFactor)
        {
            return Page();
        }

        var result = await check(user);
        Code = null;
        if (!result.Ok)
        {
            await signIn.LogFailureAsync(user.UserPrincipalName, user, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                "reset_" + (result.FailureCode ?? "mfa_failed"), ct);
            ErrorText = t[result.FailureCode == "mfa_locked" ? "mfa.error_wait" : "mfa.error_invalid"].Value;
            return Page();
        }

        Proof = Protector.Protect(Bind(user), clock.GetUtcNow().AddMinutes(10));
        NeedsFactor = false;
        return Page();
    }

    private bool ProofValid(User user)
    {
        if (string.IsNullOrEmpty(Proof))
        {
            return false;
        }

        try
        {
            return Protector.Unprotect(Proof, out var expires) == Bind(user) && expires > clock.GetUtcNow();
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>The proof names the user and this very link.</summary>
    private string Bind(User user) =>
        user.Id.ToString("N") + ":" + Convert.ToHexString(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(ResetToken ?? "")));

    private async Task<User?> LoadAsync(CancellationToken ct)
    {
        var user = await reset.InspectAsync(ResetToken, ct);
        if (user is null)
        {
            Invalid = true;
            return null;
        }

        NeedsFactor = await reset.NeedsSecondFactorAsync(user, ct) && !ProofValid(user);
        if (NeedsFactor)
        {
            var factors = await mfa.FactorsAsync(user, ct);
            HasTotp = factors.Any(f => f.Type == MfaMethodType.Totp);
            HasPasskey = factors.Any(f => f.Type == MfaMethodType.Webauthn);
            HasRecovery = await mfa.RecoveryCodesLeftAsync(user.Id, ct) > 0;
        }

        return user;
    }
}
