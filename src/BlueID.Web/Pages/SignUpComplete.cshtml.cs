using BlueID.Application.Auth;
using BlueID.Application.Common;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Localization;

namespace BlueID.Web.Pages;

/// <summary>
/// The page the sign-up link opens (contract 1.42, docs/00 D113): name and password under the organisation's policy. No session is
/// created: the person signs in with the new account, through every check a sign-in has.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class SignUpCompleteModel(SelfServiceSignUp signUp, IStringLocalizer t) : PageModel
{
    [BindProperty(SupportsGet = true, Name = "token")]
    public string? SignUpToken { get; set; }

    [BindProperty]
    public string? DisplayName { get; set; }

    [BindProperty]
    public string? NewPassword { get; set; }

    [BindProperty]
    public string? ConfirmPassword { get; set; }

    public bool Invalid { get; private set; }
    public string? Email { get; private set; }
    public string? TenantName { get; private set; }
    public string? ErrorText { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        await LoadAsync(ct);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!await LoadAsync(ct))
        {
            return Page();
        }

        if (string.IsNullOrEmpty(NewPassword) || NewPassword != ConfirmPassword)
        {
            ErrorText = t["change_password.error_mismatch"].Value;
            return Page();
        }

        try
        {
            await signUp.CompleteAsync(SignUpToken!, DisplayName ?? "", NewPassword, HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(), ct);
        }
        catch (AppException ex)
        {
            ErrorText = t.ErrorText(ex);
            Invalid = ex.Code == "signup_link_invalid";
            return Page();
        }

        return Redirect("/login?signedup=true&login_hint=" + Uri.EscapeDataString(Email!));
    }

    private async Task<bool> LoadAsync(CancellationToken ct)
    {
        var found = await signUp.InspectAsync(SignUpToken, ct);
        if (found is not { } f)
        {
            Invalid = true;
            return false;
        }

        Email = f.Request.Email;
        TenantName = f.Tenant.Name;
        return true;
    }
}
