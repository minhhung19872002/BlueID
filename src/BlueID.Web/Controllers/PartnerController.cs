using System.Globalization;
using System.Net;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Infrastructure.Localization;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Web.Controllers;

/// <summary>
/// Contract 1.87 (BlueAdmin B-58, docs/00 D170): a person of a partner enters a customer. The session there hangs on the home session (it ends with it)
/// and the browser is then in the customer; <c>/switch</c> or signing in again leads back.
/// </summary>
[AllowAnonymous]
public sealed class PartnerController(GuestSessions sessions, IDirectoryWriter writer, ReturnAddress back) : Controller
{
    [HttpGet("~/partner/{id:guid}/start")]
    public async Task<IActionResult> Start(Guid id, string? returnUrl, CancellationToken ct)
    {
        var here = $"/partner/{id:D}/start" + Request.QueryString;
        var current = await sessions.CurrentAsync(HttpContext, ct);
        if (current is null)
        {
            return Redirect("/login?acr=mfa&ReturnUrl=" + Uri.EscapeDataString(here));
        }

        if (current.BaseSession.SupportGrantId is not null)
        {
            // docs/00 D41: a support session opens nothing in another organisation.
            return Text(HttpStatusCode.Forbidden, "support_session_read_only");
        }

        var amr = TokenClaims.AmrOf(current.BaseSession);
        if (!amr.Contains("mfa"))
        {
            // The second factor is asked at home, by the home organisation's methods.
            await sessions.ResumeAsync(HttpContext, current);
            return Redirect("/login?acr=mfa&ReturnUrl=" + Uri.EscapeDataString(here));
        }

        try
        {
            var actor = new Actor(current.BaseUser.Id, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString());
            var account = await writer.EnterCustomerAsync(id, current.BaseUser.Id, actor, ct);
            return await sessions.OpenAsync(HttpContext, account, amr, current.BaseSession.Id, ct) is null
                ? Text(HttpStatusCode.Forbidden, "partner_entry_refused")
                : Redirect(await back.ResolveAsync(HttpContext, Url, returnUrl, ct));
        }
        catch (AppException e)
        {
            return Text(e.Status, e.Code);
        }
    }

    private ObjectResult Text(HttpStatusCode status, string code) =>
        StatusCode((int)status, JsonStringLocalizerFactory.Get("error." + code, CultureInfo.CurrentUICulture));
}
