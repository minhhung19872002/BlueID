using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.Web;
using BlueID.Infrastructure.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace BlueID.Web.Controllers;

/// <summary>
/// Contract 1.56 (docs/00 D134): the managed-device check between two steps of an authorize request. The certauth host sees the browser's certificate
/// and answers with a single-use code; the main host records it on the session and the request goes on, whatever the answer.
/// </summary>
[ApiController]
[ApiExplorerSettings(IgnoreApi = true)]
[AllowAnonymous]
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class DeviceCheckController(CertificateSignIn certificates, ManagedDevices devices, BidSettings settings) : ControllerBase
{
    /// <summary>On the certauth host only, through the proxy.</summary>
    [HttpGet("~/login/device")]
    public async Task<IActionResult> Check([FromQuery(Name = "t")] string? t, CancellationToken ct)
    {
        if (!certificates.FromCertAuthProxy(Request.Host.Value ?? "", Request.Headers[CertificateSignIn.SecretHeaderName].ToString()))
        {
            return NotFound();
        }

        Response.Headers.CacheControl = "no-store";
        if (certificates.ReadDeviceTicket(t) is not { } ticket)
        {
            return Redirect(settings.Issuer + "/");
        }

        var (managed, until, root) = await certificates.VerifyDeviceAsync(ticket.TenantId, Request.Headers[CertificateSignIn.HeaderName].ToString(), ct);
        var code = certificates.IssueDeviceCode(new CertificateSignIn.DeviceCode(ticket.SessionId, managed, until, root, ticket.ReturnUrl, Guid.NewGuid().ToString("N")));
        return Redirect($"{settings.Issuer}/login/device/complete?code={Uri.EscapeDataString(code)}");
    }

    [HttpGet("~/login/device/complete")]
    public async Task<IActionResult> Complete([FromQuery] string? code, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        Guid? session = cookie.Succeeded && Guid.TryParse(cookie.Principal!.FindFirstValue(BidClaims.Session), out var sid) ? sid : null;
        if (await certificates.RedeemDeviceAsync(code, session, ct) is not { } answer)
        {
            return Redirect("/");
        }

        await devices.RecordAsync(answer, ct);
        return LocalRedirect(answer.ReturnUrl);
    }
}
