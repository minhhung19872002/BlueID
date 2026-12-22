using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Web;

/// <summary>
/// A long-lived random cookie naming this browser (400 days, HttpOnly). Only its SHA-256 is stored (auth.known_devices):
/// it tells a familiar browser from a new one (security notice, account-wide lockout) and carries "remember this device".
/// </summary>
public static class DeviceCookie
{
    public static string Name(bool plainHttp) => plainHttp ? "bid_device" : "__Host-bid_device";

    public static byte[] Ensure(HttpContext http)
    {
        var env = http.RequestServices.GetRequiredService<IWebHostEnvironment>();
        var plain = env.IsDevelopment() || env.IsEnvironment("Testing");
        var name = Name(plain);
        var value = http.Request.Cookies[name];
        if (value is not { Length: 43 })
        {
            value = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
            http.Response.Cookies.Append(name, value, new CookieOptions
            {
                HttpOnly = true,
                Secure = !plain || http.Request.IsHttps,
                SameSite = SameSiteMode.Lax,
                Path = "/",
                MaxAge = TimeSpan.FromDays(400),
                IsEssential = true,
            });
        }

        return SignInService.DeviceHash(value);
    }
}

/// <summary>
/// "Stay signed in" (docs/00 D84) between the password page and the end of the sign-in (second factor, enrolment, forced password
/// change): a browser-session cookie that exists only when the person said no. Nothing is granted by it; it can only make the
/// session cookie shorter-lived.
/// </summary>
public static class StaySignedIn
{
    public static string Name(bool plainHttp) => plainHttp ? "bid_kmsi" : "__Host-bid_kmsi";

    private static (string Name, bool Secure) Cookie(HttpContext http)
    {
        var env = http.RequestServices.GetRequiredService<IWebHostEnvironment>();
        var plain = env.IsDevelopment() || env.IsEnvironment("Testing");
        return (Name(plain), !plain || http.Request.IsHttps);
    }

    /// <summary>Records the answer of the password page.</summary>
    public static void Remember(HttpContext http, bool stay)
    {
        var (name, secure) = Cookie(http);
        var options = new CookieOptions { HttpOnly = true, Secure = secure, SameSite = SameSiteMode.Lax, Path = "/", IsEssential = true };
        if (stay)
        {
            http.Response.Cookies.Delete(name, options);
        }
        else
        {
            http.Response.Cookies.Append(name, "0", options);
        }
    }

    /// <summary>False when the person asked not to stay signed in on this browser.</summary>
    public static bool Chosen(HttpContext http) => http.Request.Cookies[Cookie(http).Name] != "0";
}

/// <summary>
/// The state between a correct first step (password) and a finished sign-in: who, what has been proven so far (amr),
/// what is still owed, where to go afterwards. Signed and encrypted (Data Protection), 10 minutes, bound to the
/// security stamp: a password change or account lock in the meantime voids it.
/// </summary>
public sealed class PendingSignIn(IDataProtectionProvider provider, TimeProvider clock)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    private readonly ITimeLimitedDataProtector protector = provider.CreateProtector("blueid.pending-sign-in").ToTimeLimitedDataProtector();

    /// <param name="Verified">The second factor (or enrolment) is done; only completion is left.</param>
    /// <param name="Extra">The owed factor is the e-mail extra challenge (no factor of their own, suspicious IP).</param>
    public sealed record Ticket(
        Guid UserId, Guid TenantId, string Stamp, string? ReturnUrl, bool MustChange, string[] Amr, string? RequiredAcr, bool Extra, bool Verified,
        string? ClientId = null, string Step = PendingSignIn.MfaStep, BlueID.Application.Federation.UpstreamSamlLogin? Upstream = null);

    /// <summary>The step a ticket was issued for (BUG-091): a second-factor ticket never opens enrolment.</summary>
    public const string MfaStep = "mfa";

    public const string EnrolStep = "enrol";

    public string Issue(Ticket t) => protector.Protect(JsonSerializer.Serialize(t), clock.GetUtcNow() + Lifetime);

    public Ticket? Read(string? token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 8192)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<Ticket>(protector.Unprotect(token, out var expires)) is { } t && expires > clock.GetUtcNow() ? t : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }
    }
}

/// <summary>Turns a finished sign-in into a session cookie (or the required password change) and a redirect.</summary>
public sealed class SignInFinisher(SignInService signIn, PendingPasswordChange pendingChange, BlueID.Application.Federation.SamlSingleLogout slo)
{
    public static string[] Combine(IEnumerable<string> first, IEnumerable<string> second) => AmrRules.Combine(first, second);

    /// <param name="upstream">A sign-in through a customer's SAML IdP: kept with the new session for Single Logout (docs/00 D51).</param>
    public async Task<IActionResult> FinishAsync(PageContextLike page, User user, string[] amr, bool mustChange, string? returnUrl, bool remember, string? clientId,
        CancellationToken ct, BlueID.Application.Federation.UpstreamSamlLogin? upstream = null)
    {
        var http = page.Http;
        var session = await signIn.CompleteAsync(user, amr, http.Connection.RemoteIpAddress?.ToString(), http.Request.Headers.UserAgent.ToString(),
            DeviceCookie.Ensure(http), amr.Contains("mfa"), remember, clientId, ct, persistent: StaySignedIn.Chosen(http));
        if (session is null)
        {
            return new RedirectResult(signIn.LastRefusal == "blocked_by_policy" ? "/login?blocked=1" : "/login?failed=1");
        }

        if (upstream is not null)
        {
            await slo.RecordUpstreamAsync(user.TenantId, session.Id, upstream, ct);
        }

        var back = SafeReturnUrl(page, returnUrl);
        if (mustChange)
        {
            var token = pendingChange.Issue(new PendingPasswordChange.Ticket(user.Id, user.TenantId, user.SecurityStamp, back, amr));
            return PendingPasswordChange.Hand(http, token);
        }

        await http.SignInAsync(SessionCookie.Scheme, SessionCookie.Principal(user, session, !signIn.PasswordChangeRequired),
            new AuthenticationProperties { IsPersistent = session.Persistent, IssuedUtc = DateTimeOffset.UtcNow });
        // docs/00 D119: a risky person goes to the password page first; until then the session opens nothing the policy covers.
        return new LocalRedirectResult(signIn.PasswordChangeRequired ? ChangePasswordUrl(back) : back);
    }

    public static string ChangePasswordUrl(string back) => "/password/change?risk=true&ReturnUrl=" + Uri.EscapeDataString(back);

    /// <summary>Only local paths: an open redirect from the sign-in pages would be a phishing tool (PROMPT 7).</summary>
    public static string SafeReturnUrl(PageContextLike page, string? returnUrl) =>
        !string.IsNullOrEmpty(returnUrl) && page.IsLocalUrl(returnUrl) && !returnUrl.StartsWith("/login", StringComparison.OrdinalIgnoreCase) ? returnUrl : "/portal/";
}

/// <summary>What the finisher needs from a page (keeps it testable and page-agnostic).</summary>
public sealed record PageContextLike(HttpContext Http, Func<string, bool> IsLocalUrl);
