using BlueID.Application.Auth;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Infrastructure.Text;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace BlueID.Web.Pages;

/// <summary>
/// Two-step sign-in (PROMPT 6.1): the name first (home realm discovery for federated domains comes in Phase 9), then
/// the password — or a passkey without either. Whether the account exists is never shown: the second step always
/// appears, failure is one message. After the password, the second factor or the enrolment the tenant requires.
/// </summary>
[EnableRateLimiting(WebRateLimits.SignIn)]
public sealed class LoginModel(SignInService signIn, WebAuthnService webauthn, PendingPasswordChange pending, PendingSignIn pendingSignIn,
    SignInFinisher finisher, BlueID.Web.Services.BrandingLookup branding, BlueID.Application.Federation.FederatedSignIn federation,
    CertificateSignIn certificates) : PageModel
{
    /// <summary>PROMPT 6.8: once the organisation is known (name typed, or login_hint), the page wears its branding.</summary>
    public override async Task OnPageHandlerExecutionAsync(Microsoft.AspNetCore.Mvc.Filters.PageHandlerExecutingContext context,
        Microsoft.AspNetCore.Mvc.Filters.PageHandlerExecutionDelegate next)
    {
        var executed = await next();
        if (executed.Result is PageResult)
        {
            ViewData[BlueID.Web.Services.BrandView.ViewDataKey] = await branding.ForNameAsync(UserName ?? LoginHint, HttpContext.RequestAborted);
        }
    }

    [BindProperty]
    public string? UserName { get; set; }

    [BindProperty]
    public string? Password { get; set; }

    /// <summary>"Stay signed in" on the password step (docs/00 D84); the form sends false when the box is cleared.</summary>
    [BindProperty]
    public bool StaySignedIn { get; set; } = true;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary>Assurance the application asked for (acr_values, passed on by the authorize endpoint): mfa or phr.</summary>
    [BindProperty(SupportsGet = true, Name = "acr")]
    public string? Acr { get; set; }

    /// <summary>A signed-in person asked to prove themselves again (sensitive account changes in the portal).</summary>
    [BindProperty(SupportsGet = true, Name = "fresh")]
    public bool Fresh { get; set; }

    [BindProperty]
    public string? State { get; set; }

    [BindProperty]
    public string? Credential { get; set; }

    public bool PasswordStep { get; private set; }
    public string? ErrorKey { get; private set; }
    public string? NoticeKey { get; private set; }

    /// <summary>OIDC login_hint passed on by the authorize endpoint: pre-fills the name (it is only a hint).</summary>
    [BindProperty(SupportsGet = true, Name = "login_hint")]
    public string? LoginHint { get; set; }

    public string? RequiredAcr => Acr switch
    {
        "mfa" => TokenClaims.AcrMultiFactor,
        "phr" => TokenClaims.AcrPhishingResistant,
        _ => null,
    };

    public IActionResult OnGet([FromQuery] bool reset = false, [FromQuery] bool failed = false, [FromQuery] bool blocked = false,
        [FromQuery(Name = "federation_failed")] bool federationFailed = false, [FromQuery] bool signedup = false)
    {
        // A signed-in user coming back from /connect/authorize (prompt=login, max_age, acr) or asked to sign in again
        // must sign in again; others go on.
        if (User.Identity?.IsAuthenticated == true && !Fresh && !(ReturnUrl?.StartsWith("/connect/authorize", StringComparison.Ordinal) ?? false))
        {
            return LocalRedirect(SafeReturnUrl());
        }

        NoticeKey = reset ? "reset.done" : signedup ? "signup.done" : null;
        ErrorKey = blocked ? "login.error_blocked_by_policy" : federationFailed ? "login.error_federation" : failed ? "login.error_invalid" : null;
        UserName ??= LoginHint is { Length: <= 320 } h && Identifiers.TryNormalizeAddress(h, out var hint) ? hint : null;
        return Page();
    }

    /// <summary>Set when the name's domain signs in at the organisation's IdP (home realm discovery).</summary>
    public string? FederationUrl { get; private set; }

    public string? FederationName { get; private set; }

    public async Task<IActionResult> OnPostNameAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(UserName) || !Identifiers.TryNormalizeAddress(UserName, out var upn))
        {
            ErrorKey = "login.error_name_format";
            return Page();
        }

        // Home realm discovery (PROMPT 6.9): a domain sent to the organisation's own IdP signs in there.
        if (await federation.ForNameAsync(upn, ct) is { } provider)
        {
            FederationUrl = $"/federation/{provider.Id}/start?ReturnUrl={Uri.EscapeDataString(SafeReturnUrl())}&login_hint={Uri.EscapeDataString(upn)}";
            FederationName = provider.Name;
            ViewData["Refresh"] = FederationUrl;
            return Page();
        }

        UserName = upn;
        PasswordStep = true;
        CertificateOffered = await certificates.OfferedForNameAsync(upn, ct) is not null;
        return Page();
    }

    /// <summary>Contract 1.42 (docs/00 D117): the name's organisation lets people sign in with a certificate.</summary>
    public bool CertificateOffered { get; private set; }

    /// <summary>
    /// "Sign in with a certificate": a nonce cookie on this host, a ticket naming the person, then the certauth host, where the browser offers its
    /// certificate. A link (GET), so the cross-origin redirect is not one that follows a form post (BUG-122).
    /// </summary>
    public async Task<IActionResult> OnGetCertificateAsync([FromQuery(Name = "user")] string? user, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(user) || user.Length > 320 || !Identifiers.TryNormalizeAddress(user, out var upn) ||
            await certificates.OfferedForNameAsync(upn, ct) is not { } tenant)
        {
            return Redirect("/login?failed=1");
        }

        var nonce = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
        Response.Cookies.Append(CertificateSignIn.NonceCookie, nonce, new CookieOptions
        {
            HttpOnly = true, Secure = Request.IsHttps, SameSite = SameSiteMode.Lax, Path = "/login/certificate", MaxAge = CertificateSignIn.TicketLifetime,
        });
        var ticket = certificates.IssueTicket(new CertificateSignIn.Ticket(upn, tenant, SafeReturnUrl(), nonce,
            System.Globalization.CultureInfo.CurrentUICulture.Name));
        return Redirect(certificates.StartUrl(ticket));
    }

    public async Task<IActionResult> OnPostPasswordAsync(CancellationToken ct)
    {
        PasswordStep = true;
        if (string.IsNullOrWhiteSpace(UserName) || string.IsNullOrEmpty(Password))
        {
            ErrorKey = "login.error_invalid";
            return Page();
        }

        BlueID.Web.StaySignedIn.Remember(HttpContext, StaySignedIn);
        var outcome = await signIn.PasswordSignInAsync(new SignInRequest(UserName, Password,
            HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
            DeviceHash: DeviceCookie.Ensure(HttpContext), RequiredAcr: RequiredAcr, Persistent: StaySignedIn), ct);
        Password = null;
        if (outcome.Status != SignInStatus.Success)
        {
            // A conditional access block is said as such (the password was right); everything else stays generic.
            ErrorKey = signIn.LastRefusal == "blocked_by_policy" ? "login.error_blocked_by_policy" : "login.error_invalid";
            return Page();
        }

        var user = outcome.User!;
        if (outcome.Next != SignInNext.Done)
        {
            var ticket = pendingSignIn.Issue(new PendingSignIn.Ticket(user.Id, user.TenantId, user.SecurityStamp, SafeReturnUrl(), outcome.MustChangePassword,
                ["pwd"], RequiredAcr, outcome.ExtraChallenge, false,
                Step: outcome.Next == SignInNext.Enrol ? PendingSignIn.EnrolStep : PendingSignIn.MfaStep));
            return RedirectToPage(outcome.Next == SignInNext.Enrol ? "/LoginEnrol" : "/LoginMfa", new { t = ticket });
        }

        if (outcome.MustChangePassword)
        {
            // No session cookie until the password is changed.
            var token = pending.Issue(new PendingPasswordChange.Ticket(user.Id, user.TenantId, user.SecurityStamp, SafeReturnUrl(), ["pwd"]));
            TempData.Clear();
            return PendingPasswordChange.Hand(HttpContext, token);
        }

        await HttpContext.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(user, outcome.Session!, !signIn.PasswordChangeRequired),
            new AuthenticationProperties { IsPersistent = outcome.Session!.Persistent, IssuedUtc = DateTimeOffset.UtcNow });
        if (signIn.PasswordChangeRequired)
        {
            // docs/00 D119: a risky person changes the password first.
            return LocalRedirect(SignInFinisher.ChangePasswordUrl(SafeReturnUrl()));
        }

        // docs/00 D92: the tenant's registration campaign asks people without a second factor to add one (they may put it off).
        return outcome.RegistrationNudge
            ? RedirectToPage("/LoginNudge", new { ReturnUrl = SafeReturnUrl() })
            : LocalRedirect(SafeReturnUrl());
    }

    /// <summary>Options for a passkey sign-in (discoverable credential, user verification required).</summary>
    public async Task<IActionResult> OnGetPasskeyOptionsAsync(CancellationToken ct)
    {
        var c = await webauthn.RequestOptionsAsync(null, ct);
        Response.Headers.CacheControl = "no-store";
        return new JsonResult(new { state = c.State, publicKey = c.PublicKey });
    }

    public async Task<IActionResult> OnPostPasskeyAsync(CancellationToken ct)
    {
        try
        {
            var (user, result) = await webauthn.AuthenticateAsync(State ?? "", Credential ?? "", null, ct);
            // A federated domain signs in only at its IdP (BUG-083): a passkey enrolled before (or besides) federation does not bypass it.
            if (await signIn.IsFederatedDomainAsync(user, ct))
            {
                throw new WebAuthnException("federated_domain");
            }

            var amr = SignInFinisher.Combine(result.Amr, []);
            return await finisher.FinishAsync(new PageContextLike(HttpContext, Url.IsLocalUrl), user, amr, false, ReturnUrl, false, null, ct);
        }
        catch (WebAuthnException ex)
        {
            await signIn.LogFailureAsync("", null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), "passkey_" + ex.Code, ct);
            ErrorKey = "login.error_passkey";
            return Page();
        }
    }

    private string SafeReturnUrl() => SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), ReturnUrl);
}
