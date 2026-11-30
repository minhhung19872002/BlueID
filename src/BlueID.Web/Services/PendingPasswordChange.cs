using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Web;

/// <summary>
/// After a correct password that must be changed, the browser gets no session cookie: only this short-lived, signed
/// and encrypted token (Data Protection, 10 minutes) that allows exactly one password change for that user.
/// </summary>
public sealed class PendingPasswordChange(IDataProtectionProvider provider, TimeProvider clock)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    private readonly ITimeLimitedDataProtector protector = provider.CreateProtector("blueid.pending-password-change").ToTimeLimitedDataProtector();

    /// <param name="Amr">What the person proved before the change (carried into the new session).</param>
    public sealed record Ticket(Guid UserId, Guid TenantId, string Stamp, string? ReturnUrl, string[]? Amr = null);

    public string Issue(Ticket t) => protector.Protect(JsonSerializer.Serialize(t), clock.GetUtcNow() + Lifetime);

    public Ticket? Read(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<Ticket>(protector.Unprotect(token, out var expires)) is { } t && expires > clock.GetUtcNow() ? t : null;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    /// <summary>
    /// BUG-115: the ticket travels in a short-lived cookie, never in the URL — a URL stays in the browser's history, where the next person
    /// at a shared computer would find it and set the password.
    /// </summary>
    public static string CookieName(HttpContext http) =>
        http.RequestServices.GetRequiredService<IWebHostEnvironment>() is { } env && (env.IsDevelopment() || env.IsEnvironment("Testing")) && !http.Request.IsHttps
            ? "bid_pwchange"
            : "__Host-bid_pwchange";

    public static IActionResult Hand(HttpContext http, string token)
    {
        http.Response.Cookies.Append(CookieName(http), token, new CookieOptions
        {
            HttpOnly = true, Secure = http.Request.IsHttps || CookieName(http).StartsWith("__Host-", StringComparison.Ordinal), SameSite = SameSiteMode.Strict,
            Path = "/", MaxAge = Lifetime, IsEssential = true,
        });
        return new RedirectToPageResult("/ChangePassword");
    }

    public static void Forget(HttpContext http) => http.Response.Cookies.Delete(CookieName(http), new CookieOptions
    {
        Path = "/", Secure = http.Request.IsHttps || CookieName(http).StartsWith("__Host-", StringComparison.Ordinal), SameSite = SameSiteMode.Strict,
    });
}

