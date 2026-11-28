using BlueID.Application.Auth;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace BlueID.Web.Pages;

/// <summary>
/// "Forgot password" (PROMPT 6.1): the same answer in the same time whether or not the account exists; the link
/// goes out only when it does (PasswordResetService).
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class ForgotPasswordModel(PasswordResetService reset) : PageModel
{
    [BindProperty]
    public string? UserName { get; set; }

    public bool Sent { get; private set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(UserName) && UserName.Length <= 320)
        {
            await reset.RequestAsync(UserName, ct);
        }

        Sent = true;
        return Page();
    }
}
