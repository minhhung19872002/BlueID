using BlueID.Application.Auth;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Pages;

/// <summary>
/// Back on the main host after the certificate was accepted (contract 1.42, docs/00 D117): the single-use code must belong to this browser (nonce
/// cookie). Then the sign-in continues like any other first step: second factor or enrolment when the tenant asks for it, conditional access and
/// the account checks in <see cref="SignInService.CompleteAsync"/>.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class LoginCertificateCompleteModel(CertificateSignIn certificates, SignInService signIn, PendingSignIn pendingSignIn, SignInFinisher finisher,
    BlueIdDbContext db) : PageModel
{
    public async Task<IActionResult> OnGetAsync([FromQuery(Name = "code")] string? code, CancellationToken ct)
    {
        Response.Headers.CacheControl = "no-store";
        var nonce = Request.Cookies[CertificateSignIn.NonceCookie];
        Response.Cookies.Delete(CertificateSignIn.NonceCookie, new CookieOptions { Path = "/login/certificate" });
        var c = await certificates.RedeemAsync(code, nonce, ct);
        if (c is null)
        {
            return Page();
        }

        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == c.UserId && u.TenantId == c.TenantId && u.DeletedAt == null, ct);
        // A federated domain signs in only at its IdP (BUG-083), whatever else the person holds.
        if (user is null || await signIn.IsFederatedDomainAsync(user, ct))
        {
            return Redirect("/login?failed=1");
        }

        // RFC 8176 swk: proof of possession of a software- or card-held key; the tenant decides whether it is two factors (smart card with PIN).
        string[] amr = c.MultiFactor ? ["swk", "mfa"] : ["swk"];
        var page = new PageContextLike(HttpContext, Url.IsLocalUrl);
        var back = SignInFinisher.SafeReturnUrl(page, c.ReturnUrl);
        var (next, extra) = await signIn.SecondStepAfterFederationAsync(user, amr, DeviceCookie.Ensure(HttpContext), HttpContext.Connection.RemoteIpAddress?.ToString(), ct);
        if (next != SignInNext.Done)
        {
            var ticket = pendingSignIn.Issue(new PendingSignIn.Ticket(user.Id, user.TenantId, user.SecurityStamp, back, false, amr, null, extra, false,
                Step: next == SignInNext.Enrol ? PendingSignIn.EnrolStep : PendingSignIn.MfaStep));
            return RedirectToPage(next == SignInNext.Enrol ? "/LoginEnrol" : "/LoginMfa", new { t = ticket });
        }

        return await finisher.FinishAsync(page, user, amr, false, back, false, null, ct);
    }
}
