using System.Security.Claims;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Web.Controllers;

/// <summary>
/// Opens a platform operator's support session (docs/00 D41). The ticket comes from POST /admin/v1/platform/tenants/{id}/support-sessions,
/// works once, within two minutes, and only in the browser where the operator who asked for it is signed in. The operator's own
/// session stays in the browser's account list (/accounts) to switch back.
/// </summary>
[AllowAnonymous]
public sealed class SupportController(IDirectoryWriter writer) : Controller
{
    [HttpGet("~/support/start")]
    public async Task<IActionResult> Start(string? ticket, CancellationToken ct)
    {
        var signedIn = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        if (!signedIn.Succeeded || !Guid.TryParse(signedIn.Principal?.FindFirstValue(BidClaims.Subject), out var operatorId))
        {
            return Redirect("/login?ReturnUrl=" + Uri.EscapeDataString("/support/start?ticket=" + ticket));
        }

        try
        {
            var (grant, session, user) = await writer.OpenSupportSessionAsync(ticket ?? "", operatorId, HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(), ct);
            var principal = SessionCookie.Principal(user, session);
            ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(BidClaims.Support, grant.OperatorName));
            // Fixed end: the cookie cannot outlive the grant, nor slide.
            await HttpContext.SignInAsync(SessionCookie.Scheme, principal,
                new AuthenticationProperties { IsPersistent = false, ExpiresUtc = grant.EndsAt, AllowRefresh = false });
            return Redirect("/portal/");
        }
        catch (AppException e)
        {
            return StatusCode((int)e.Status,
                Infrastructure.Localization.JsonStringLocalizerFactory.Get("error." + e.Code, System.Globalization.CultureInfo.CurrentUICulture));
        }
    }
}
