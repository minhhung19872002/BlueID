using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Federation;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Web.Services;

/// <summary>
/// The browser walk of a SAML Single Logout (docs/00 D51, HTTP-Redirect binding): BlueID sends a signed LogoutRequest to each party
/// still owed one, waits for its LogoutResponse (InResponseTo must match the request it sent), then the next, and finally answers the
/// party that asked (LogoutResponse) or goes to the given page. The remaining steps live in a protected, 10-minute cookie of this
/// browser; a response that does not match it continues nothing. A party that never answers leaves the person there — the
/// sessions were already ended before the walk began, so nothing stays signed in at BlueID.
/// </summary>
public sealed class SamlLogoutChain(SamlSingleLogout slo, IDataProtectionProvider protection, TimeProvider clock, ILogger<SamlLogoutChain> log)
{
    public const string CookieName = "bid_slo";

    /// <summary>Where a walk prepared by a form POST starts (a meta-refresh navigation, BUG-122: form-action would stop a redirect out).</summary>
    public const string NextPath = "/saml-logout/next";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private sealed record State(List<SamlLogoutStep> Steps, SamlLogoutEnd End, string? Pending, bool Partial);

    private ITimeLimitedDataProtector Protector => protection.CreateProtector("blueid.saml-logout").ToTimeLimitedDataProtector();

    /// <summary>Starts the walk (or ends at once when no party is owed a request).</summary>
    public Task<IActionResult> StartAsync(HttpContext http, List<SamlLogoutStep> steps, SamlLogoutEnd end, CancellationToken ct) =>
        NextAsync(http, new State(steps, end, null, false), ct);

    /// <summary>
    /// The same, from a BlueID page's form POST: Chrome applies the page's <c>form-action 'self'</c> to the redirects that follow a form, so
    /// the walk is stored and started by a meta-refresh navigation to <see cref="NextPath"/> instead.
    /// </summary>
    public IActionResult StartAfterFormPost(HttpContext http, List<SamlLogoutStep> steps, SamlLogoutEnd end)
    {
        Write(http, new State(steps, end, null, false));
        return ProtocolContinuationFilter.Continue(NextPath);
    }

    /// <summary>Starts a walk stored by <see cref="StartAfterFormPost"/> (nothing else: one waiting for a response goes nowhere).</summary>
    public async Task<IActionResult> ContinueStoredAsync(HttpContext http, CancellationToken ct)
    {
        if (Read(http) is not { Pending: null } state)
        {
            Clear(http);
            return new RedirectResult("/logout");
        }

        return await NextAsync(http, state, ct);
    }

    /// <summary>A LogoutResponse arrived: continue when it answers the request this browser is waiting for.</summary>
    public async Task<IActionResult> ResumeAsync(HttpContext http, SamlLogoutMessage response, CancellationToken ct)
    {
        var state = Read(http);
        if (state?.Pending is not { } pending || response.InResponseTo is not { } answered ||
            !CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(pending), System.Text.Encoding.UTF8.GetBytes(answered)))
        {
            Clear(http);
            return new RedirectResult("/logout");
        }

        if (!response.Success)
        {
            log.LogWarning("SAML logout at {Issuer} did not succeed", response.Issuer);
        }

        return await NextAsync(http, state with { Pending = null, Partial = state.Partial || !response.Success }, ct);
    }

    private async Task<IActionResult> NextAsync(HttpContext http, State state, CancellationToken ct)
    {
        while (state.Steps.Count > 0)
        {
            var step = state.Steps[0];
            state = state with { Steps = state.Steps[1..] };
            if (await slo.RequestAsync(step, ct) is { } request)
            {
                Write(http, state with { Pending = request.RequestId });
                return new RedirectResult(request.Url);
            }
        }

        Clear(http);
        if (state.End.Kind == "redirect")
        {
            return new RedirectResult(state.End.Url ?? "/logout");
        }

        var url = await slo.ResponseAsync(state.End, state.Partial ? SamlLogout.PartialLogout : SamlLogout.Success, ct);
        return new RedirectResult(url ?? "/logout");
    }

    private void Write(HttpContext http, State state) =>
        // LogoutResponses may come back by a cross-site POST: SameSite=None (hence Secure) so the browser sends the cookie.
        http.Response.Cookies.Append(CookieName, Protector.Protect(JsonSerializer.Serialize(state), clock.GetUtcNow() + Lifetime), new CookieOptions
        {
            HttpOnly = true,
            Secure = http.Request.IsHttps,
            SameSite = http.Request.IsHttps ? SameSiteMode.None : SameSiteMode.Lax,
            Path = "/",
            MaxAge = Lifetime,
        });

    private State? Read(HttpContext http)
    {
        if (http.Request.Cookies[CookieName] is not { Length: > 0 and < 16384 } raw)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<State>(Protector.Unprotect(raw));
        }
        catch (Exception e) when (e is CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static void Clear(HttpContext http) => http.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/" });
}
