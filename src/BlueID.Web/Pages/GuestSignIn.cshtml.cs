using BlueID.Application.Auth;
using BlueID.Application.Guests;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Web.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Guests without a BlueID account sign in with a code sent to the invited address (PROMPT 6.4). The page always says a
/// code was sent, invited or not, so it does not tell who was invited. One code proves the address for every
/// organisation that invited it; the person then picks one.
/// </summary>
[Microsoft.AspNetCore.RateLimiting.EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class GuestSignInModel(BlueIdDbContext db, Invitations invitations, GuestSessions guestSessions, GuestAccess access, PolicyReader policies,
    IDataProtectionProvider protection) : PageModel
{
    private ITimeLimitedDataProtector Proof => protection.CreateProtector("blueid.guest-signin").ToTimeLimitedDataProtector();

    [BindProperty(SupportsGet = true)]
    public string? Email { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    /// <summary>Signed proof that the address was verified (5 minutes), carried while choosing the organisation.</summary>
    [BindProperty]
    public string? Proven { get; set; }

    public bool CodeStep { get; private set; }
    public IReadOnlyList<(Guid TenantId, string Name)> Organisations { get; private set; } = [];
    public string? Message { get; private set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostEmailAsync(CancellationToken ct)
    {
        // BUG-116: the same answer, in the same time, whether the address was invited or not — the resend limit of a real guest included
        // (it used to surface as a 429 for invited addresses only).
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var guests = await invitations.CodeGuestsAsync(Email ?? "", ct);
        if (guests.Count > 0)
        {
            try
            {
                await invitations.SendCodeAsync(guests.OrderBy(g => g.CreatedAt).First(), ct);
            }
            catch (Application.Common.AppException e) when (e.Code == "rate_limited")
            {
                // The code already sent is still the one to type.
            }
        }

        var left = Application.Auth.SignInService.MinimumDuration - System.Diagnostics.Stopwatch.GetElapsedTime(started);
        if (left > TimeSpan.Zero)
        {
            await Task.Delay(left, CancellationToken.None);
        }

        CodeStep = true;
        return Page();
    }

    public async Task<IActionResult> OnPostVerifyAsync(CancellationToken ct)
    {
        var guests = await invitations.CodeGuestsAsync(Email ?? "", ct);
        if (guests.Count == 0 || !await invitations.VerifyCodeAsync(guests.OrderBy(g => g.CreatedAt).First(), Code, ct))
        {
            CodeStep = true;
            Message = "guest_signin.code_wrong";
            return Page();
        }

        Proven = Proof.Protect(guests[0].Mail!, TimeSpan.FromMinutes(5));
        return guests.Count == 1 ? await OpenAsync(guests[0], ct) : await ChooseAsync(guests, ct);
    }

    public async Task<IActionResult> OnPostChooseAsync(Guid tenant, CancellationToken ct)
    {
        string mail;
        try
        {
            mail = Proof.Unprotect(Proven ?? "");
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            Message = "guest_signin.expired";
            return Page();
        }

        var guest = (await invitations.CodeGuestsAsync(mail, ct)).FirstOrDefault(g => g.TenantId == tenant);
        return guest is null ? Page() : await OpenAsync(guest, ct);
    }

    private async Task<IActionResult> ChooseAsync(IReadOnlyList<User> guests, CancellationToken ct)
    {
        var ids = guests.Select(g => g.TenantId).ToList();
        Organisations = (await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => ids.Contains(t.Id)).OrderBy(t => t.Name).Select(t => new { t.Id, t.Name })
            .ToListAsync(ct)).Select(t => (t.Id, t.Name)).ToList();
        return Page();
    }

    private async Task<IActionResult> OpenAsync(User guest, CancellationToken ct)
    {
        if (await access.CheckAsync(guest, ct) is not null)
        {
            Message = "guest_signin.no_access";
            return Page();
        }

        // docs/00 D21: the code is the only factor of these guests; an organisation that requires MFA does not take them.
        if ((await policies.MfaAsync(guest.TenantId, ct)).Required)
        {
            Message = "invite.mfa_unavailable";
            return Page();
        }

        return await guestSessions.OpenAsync(HttpContext, guest, ["otp"], null, ct) is null
            ? Page()
            : LocalRedirect(SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl));
    }
}
