using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace BlueID.Web.Pages;

/// <summary>
/// Registration campaign (docs/00 D92, docs/13 row 4c): after a password sign-in, a member without a second factor is asked to add one
/// (portal security page) or to put it off for the tenant's number of days. Signed in already: nothing here changes the sign-in itself.
/// </summary>
public sealed class LoginNudgeModel(PolicyReader policies, IDirectoryWriter writer, TimeProvider clock) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public int Days { get; private set; }

    private string Back => SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (Signed() is not { } who)
        {
            return LocalRedirect(Back);
        }

        Days = (await policies.MfaAsync(who.Tenant, ct)).RegistrationNudgeDays;
        return Days == 0 ? LocalRedirect(Back) : Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        if (Signed() is not { } who || SessionCookie.SupportWriteRefused(HttpContext))
        {
            return LocalRedirect(Back);
        }

        var days = (await policies.MfaAsync(who.Tenant, ct)).RegistrationNudgeDays;
        if (days > 0)
        {
            await writer.SnoozeRegistrationNudgeAsync(who.Tenant, who.User, clock.GetUtcNow().AddDays(days), ct);
        }

        return LocalRedirect(Back);
    }

    private (Guid User, Guid Tenant)? Signed() =>
        User.Identity?.IsAuthenticated == true && Guid.TryParse(User.FindFirstValue(BidClaims.Subject), out var u) &&
        Guid.TryParse(User.FindFirstValue(BidClaims.Tenant), out var t)
            ? (u, t)
            : null;
}
