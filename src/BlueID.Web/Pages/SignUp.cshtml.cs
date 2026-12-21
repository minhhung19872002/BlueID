using System.Globalization;
using BlueID.Application.Auth;
using BlueID.Infrastructure.Localization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace BlueID.Web.Pages;

/// <summary>
/// Self-service sign-up, first step (contract 1.42, docs/00 D113): the same answer in the same time whatever the address; the link goes
/// out only when the address's organisation takes sign-ups and no account has it yet (SelfServiceSignUp).
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class SignUpModel(SelfServiceSignUp signUp) : PageModel
{
    [BindProperty]
    public string? Email { get; set; }

    public bool Sent { get; private set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(Email) && Email.Length <= 320)
        {
            // The mail is in the language the page is in: the person's own choice or English (D80).
            await signUp.RequestAsync(Email, JsonStringLocalizerFactory.Resolve(CultureInfo.CurrentUICulture), ct);
        }

        Sent = true;
        return Page();
    }
}
