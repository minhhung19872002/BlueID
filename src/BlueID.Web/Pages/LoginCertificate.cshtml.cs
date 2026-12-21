using System.Globalization;
using BlueID.Application.Auth;
using BlueID.Application.Web;
using BlueID.Infrastructure.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace BlueID.Web.Pages;

/// <summary>
/// The certauth host's only page (contract 1.42, docs/00 D117): the proxy asked the browser for a certificate and passes it in a header with its
/// shared secret. A good certificate for the ticket's person goes back to the main host with a single-use code; anything else shows why here.
/// Requests that did not come through the proxy's certauth site (wrong host or secret) do not exist.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class LoginCertificateModel(CertificateSignIn certificates, SignInService signIn, BidSettings settings) : PageModel
{
    public string Error { get; private set; } = "expired";
    public string BackUrl { get; private set; } = "/login";

    public async Task<IActionResult> OnGetAsync([FromQuery(Name = "t")] string? t, CancellationToken ct)
    {
        if (!certificates.FromCertAuthProxy(Request.Host.Value ?? "", Request.Headers[CertificateSignIn.SecretHeaderName].ToString()))
        {
            return NotFound();
        }

        Response.Headers.CacheControl = "no-store";
        BackUrl = settings.Issuer + "/login";
        var ticket = certificates.ReadTicket(t);
        if (ticket is null)
        {
            return Page();
        }

        // The main host's language choice does not travel as a cookie to this host; the page's own picker (ui_locales) still wins.
        if (!Request.Query.ContainsKey("ui_locales") && ticket.Language is "en" or "vi")
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(ticket.Language);
        }

        BackUrl = $"{settings.Issuer}/login?login_hint={Uri.EscapeDataString(ticket.UserName)}&ReturnUrl={Uri.EscapeDataString(ticket.ReturnUrl)}";
        var (user, multiFactor, error) = await certificates.VerifyAsync(ticket, Request.Headers[CertificateSignIn.HeaderName].ToString(), ct);
        if (user is null)
        {
            Error = error!["certificate_".Length..];
            await signIn.LogFailureAsync(ticket.UserName, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), error, ct);
            return Page();
        }

        var code = certificates.IssueCode(new CertificateSignIn.Code(user.Id, user.TenantId, ticket.ReturnUrl, ticket.Nonce, Guid.NewGuid().ToString("N"), multiFactor));
        return Redirect($"{settings.Issuer}/login/certificate/complete?code={Uri.EscapeDataString(code)}");
    }
}
