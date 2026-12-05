using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.Federation;
using BlueID.Application.Web;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace BlueID.Web.Pages;

/// <summary>
/// Sign-out ends the BlueID session row, not only the cookie. GET asks, POST (anti-forgery checked) does it. SAML applications and the
/// customer SAML IdP those sessions used are then logged out in turn (docs/00 D51) before the page says it is done.
/// </summary>
public sealed class LogoutModel(SessionService sessions, SamlSingleLogout slo, SamlLogoutChain chain) : PageModel
{
    public bool SignedIn => User.Identity?.IsAuthenticated == true;

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        var ended = new List<Guid>();
        if (Guid.TryParse(User.FindFirstValue(BidClaims.Session), out var sid))
        {
            ended.Add(sid);
        }

        // Signing out of BlueID signs out every account of this browser (docs/00 D33: shared computers).
        ended.AddRange(BrowserAccounts.Read(HttpContext).Select(a => a.SessionId));
        foreach (var id in ended)
        {
            await sessions.EndAsync(id, "signed_out", ct);
        }

        BrowserAccounts.Write(HttpContext, []);
        await HttpContext.SignOutAsync(SessionCookie.Scheme);
        // The same page, now saying it is done (and offering to sign in again) — after the SAML parties, if any.
        var steps = await slo.StepsAsync(ended, exceptApp: null, exceptProvider: null, ct);
        return steps.Count == 0
            ? RedirectToPage("/Logout")
            : chain.StartAfterFormPost(HttpContext, steps, new SamlLogoutEnd("redirect", Guid.Empty, Guid.Empty, null, null, "/logout"));
    }
}
