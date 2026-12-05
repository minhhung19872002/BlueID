using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Apps;
using BlueID.Application.Auth;
using BlueID.Application.Federation;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Web.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Web.Controllers;

/// <summary>
/// Sign-in through a customer's identity provider (PROMPT 6.9, docs/00 D24). The request state (provider, return URL,
/// PKCE verifier, nonce, SAML request ID) lives in a protected, short-lived cookie of this browser; the IdP only carries a
/// random handle back (OIDC state, SAML RelayState), which must match it — a response started in another browser is refused.
/// SAML extras (docs/00 D51): AuthnRequests signed with BlueID's SP key when the provider wants them, encrypted assertions decrypted with
/// it, and Single Logout both ways at /federation/saml/slo.
/// </summary>
[AllowAnonymous]
[IgnoreAntiforgeryToken]
public sealed class FederationController(
    FederatedSignIn federation, OidcFederation oidc, SignInService signIn, SignInFinisher finisher, PendingSignIn pendingSignIn, BidSettings settings,
    BlueIdDbContext db, IDataProtectionProvider protection, SamlSingleLogout slo, SamlCertificates certificates, SamlLogoutChain chain, SessionService sessions,
    TimeProvider clock, ILogger<FederationController> log) : Controller
{
    public const string CookieName = "bid_fed";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private sealed record State(Guid ProviderId, string Handle, string? ReturnUrl, string? Verifier, string? Nonce, string? RequestId);

    private ITimeLimitedDataProtector Protector => protection.CreateProtector("blueid.federation").ToTimeLimitedDataProtector();

    private string Issuer => settings.Issuer.TrimEnd('/');

    public string SpEntityId => SamlEndpoints.SpEntityId(Issuer);

    private string AcsUrl => SamlEndpoints.SpAcsUrl(Issuer);

    private string SloUrl => SamlEndpoints.SpSloUrl(Issuer);

    private string OidcCallback => Issuer + "/federation/oidc/callback";

    [HttpGet("~/federation/{id:guid}/start")]
    public async Task<IActionResult> Start(Guid id, [FromQuery(Name = "ReturnUrl")] string? returnUrl, [FromQuery(Name = "login_hint")] string? loginHint,
        CancellationToken ct)
    {
        var provider = await federation.ProviderAsync(id, ct);
        if (provider is null)
        {
            return Redirect("/login?federation_failed=1");
        }

        var handle = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        try
        {
            if (provider.Type == IdentityProviderType.Oidc)
            {
                var s = federation.Oidc(provider);
                var meta = await oidc.MetadataAsync(s.Authority, ct);
                var (verifier, challenge) = OidcFederation.Pkce();
                var nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
                Remember(new State(provider.Id, handle, returnUrl, verifier, nonce, null));
                return Redirect(OidcFederation.AuthorizeUrl(meta, s.ClientId, OidcCallback, s.Scopes ?? "openid profile email", handle, nonce, challenge, loginHint));
            }

            var saml = FederatedSignIn.Saml(provider);
            using var key = saml.SignAuthnRequests ? await slo.SpKeyAsync(ct) : null;
            var (url, requestId) = SamlMessages.AuthnRequest(saml.SsoUrl, SpEntityId, AcsUrl, handle, clock.GetUtcNow(), key);
            Remember(new State(provider.Id, handle, returnUrl, null, null, requestId));
            return Redirect(url);
        }
        catch (FederationException e)
        {
            log.LogWarning("Federation start with {Provider} failed: {Code}", provider.Id, e.Code);
            return Redirect("/login?federation_failed=1");
        }
    }

    [HttpGet("~/federation/oidc/callback")]
    public async Task<IActionResult> OidcCallbackAsync([FromQuery] string? code, [FromQuery] string? state, [FromQuery] string? error, CancellationToken ct)
    {
        var s = Recall(state);
        var provider = s is null ? null : await federation.ProviderAsync(s.ProviderId, ct);
        if (s is null || provider is null || provider.Type != IdentityProviderType.Oidc || error is not null || string.IsNullOrEmpty(code))
        {
            return await FailAsync(provider, error is null ? "federation_state_invalid" : "oidc_error_" + error, ct);
        }

        try
        {
            var cfg = federation.Oidc(provider);
            var meta = await oidc.MetadataAsync(cfg.Authority, ct);
            var who = await oidc.RedeemAsync(meta, cfg.ClientId, cfg.ClientSecret ?? "", OidcCallback, code, s.Verifier!, s.Nonce!, ct);
            var identity = new ExternalIdentity(who.Subject, name => who.Claims.TryGetValue(name, out var v) ? v : null, FederatedSignIn.OidcMfa(who.Amr));
            return await CompleteAsync(provider, identity, s.ReturnUrl, ct);
        }
        catch (FederationException e)
        {
            return await FailAsync(provider, e.Code, ct);
        }
        catch (BlueID.Application.Common.AppException e)
        {
            // The directory refused the link or the JIT account (a parallel first sign-in, a confusable name…).
            return await FailAsync(provider, e.Code, ct);
        }
    }

    [HttpPost("~/federation/saml/acs")]
    public async Task<IActionResult> Acs([FromForm(Name = "SAMLResponse")] string? response, [FromForm(Name = "RelayState")] string? relayState, CancellationToken ct)
    {
        var s = Recall(relayState);
        var provider = s is null ? null : await federation.ProviderAsync(s.ProviderId, ct);
        if (s is null || provider is null || provider.Type != IdentityProviderType.Saml || string.IsNullOrEmpty(response))
        {
            return await FailAsync(provider, "federation_state_invalid", ct);
        }

        try
        {
            var cfg = FederatedSignIn.Saml(provider);
            var keys = await slo.SpDecryptionKeysAsync(ct);
            SamlAssertion assertion;
            try
            {
                assertion = SamlResponseValidator.Validate(response, new SamlExpectation(cfg.EntityId, FederatedSignIn.Certificates(cfg), SpEntityId, AcsUrl,
                    s.RequestId, clock.GetUtcNow(), keys));
            }
            finally
            {
                foreach (var k in keys)
                {
                    k.Dispose();
                }
            }

            // One assertion, one sign-in: a captured POST cannot be replayed while it is still valid.
            var key = provider.Id.ToString("N") + ":" + assertion.Id;
            if (await db.Database.ExecuteSqlAsync($"""
                    INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('saml', {key}, {assertion.NotOnOrAfter.AddMinutes(5)})
                    ON CONFLICT (kind, value) DO NOTHING
                    """, ct) != 1)
            {
                throw new SamlException("saml_replay");
            }

            var identity = new ExternalIdentity(assertion.NameId, name => assertion.Attributes.TryGetValue(name, out var v) && v.Count > 0 ? v[0] : null,
                FederatedSignIn.SamlMfa(assertion.AuthnContextClassRef));
            return await CompleteAsync(provider, identity, s.ReturnUrl, ct, new UpstreamSamlLogin(provider.Id, assertion.NameId, assertion.NameIdFormat,
                assertion.NameQualifier, assertion.SpNameQualifier, assertion.SessionIndex));
        }
        catch (SamlException e)
        {
            return await FailAsync(provider, e.Code, ct);
        }
        catch (FederationException e)
        {
            return await FailAsync(provider, e.Code, ct);
        }
        catch (BlueID.Application.Common.AppException e)
        {
            // The directory refused the link or the JIT account (a parallel first sign-in, a confusable name…).
            return await FailAsync(provider, e.Code, ct);
        }
    }

    [HttpGet("~/federation/saml/metadata")]
    public async Task<IActionResult> Metadata(CancellationToken ct) =>
        Content(SamlMessages.SpMetadata(SpEntityId, AcsUrl, SloUrl, await certificates.ServiceProviderAsync(ct)), "application/samlmetadata+xml");

    /// <summary>
    /// Single Logout with customers' IdPs (docs/00 D51). A LogoutRequest from an IdP (always signed with one of its certificates) ends the
    /// BlueID sessions that came from it for that NameID (narrowed by SessionIndex), then BlueID logs out of the SAML applications those
    /// sessions used and answers the IdP last. A LogoutResponse continues a logout this browser is walking.
    /// </summary>
    [HttpGet("~/federation/saml/slo")]
    public Task<IActionResult> SloRedirect([FromQuery(Name = "SAMLRequest")] string? request, [FromQuery(Name = "SAMLResponse")] string? response,
        [FromQuery(Name = "RelayState")] string? relayState, CancellationToken ct) =>
        SloAsync(SamlBinding.ReadRedirect(request ?? response), request is not null ? "SAMLRequest" : "SAMLResponse", relayState, redirect: true, ct);

    [HttpPost("~/federation/saml/slo")]
    public Task<IActionResult> SloPost([FromForm(Name = "SAMLRequest")] string? request, [FromForm(Name = "SAMLResponse")] string? response,
        [FromForm(Name = "RelayState")] string? relayState, CancellationToken ct) =>
        SloAsync(SamlBinding.ReadPost(request ?? response), request is not null ? "SAMLRequest" : "SAMLResponse", relayState, redirect: false, ct);

    private async Task<IActionResult> SloAsync(System.Xml.XmlDocument? doc, string parameter, string? relayState, bool redirect, CancellationToken ct)
    {
        var message = doc is null ? null : SamlLogout.Parse(doc);
        if (message is null || message.IsRequest != (parameter == "SAMLRequest") || relayState is { Length: > 1024 })
        {
            return Redirect("/logout");
        }

        // The message names no tenant: every provider with this entityID is a candidate; its signature picks the one that sent it.
        IdentityProvider? provider = null;
        var signed = false;
        try
        {
            SamlLogout.CheckReceived(message, SloUrl, clock.GetUtcNow());
            foreach (var (p, _, certs) in await slo.ProvidersByIssuerAsync(message.Issuer, ct))
            {
                try
                {
                    signed = redirect ? SamlBinding.VerifyRedirect(Request.QueryString.Value, parameter, certs) : SamlBinding.VerifyPost(doc!, certs);
                    provider = p;
                    if (signed)
                    {
                        break;
                    }
                }
                catch (SamlException) when (provider is null)
                {
                    // Not this provider's key: try the next candidate.
                }
            }
        }
        catch (SamlException e)
        {
            log.LogWarning("SAML logout message from {Issuer} refused: {Code}", message.Issuer, e.Code);
            return Redirect("/logout");
        }

        if (provider is null)
        {
            log.LogWarning("SAML logout message from unknown or wrongly signed issuer {Issuer}", message.Issuer);
            return Redirect("/logout");
        }

        if (!message.IsRequest)
        {
            return await chain.ResumeAsync(HttpContext, message, ct);
        }

        // An IdP always has its signing certificates here: an unsigned LogoutRequest could be anyone's.
        if (!signed)
        {
            log.LogWarning("Unsigned SAML LogoutRequest from {Issuer} refused", message.Issuer);
            return Redirect("/logout");
        }

        var key = provider.Id.ToString("N") + ":" + message.Id;
        if (await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('saml-logout', {key}, {clock.GetUtcNow().AddMinutes(15)})
                ON CONFLICT (kind, value) DO NOTHING
                """, ct) != 1)
        {
            return Redirect("/logout");
        }

        var ended = await slo.SessionsOfUpstreamAsync(provider.Id, message.NameId!, message.SessionIndexes, ct);
        var steps = await slo.StepsAsync(ended, exceptApp: null, exceptProvider: provider.Id, ct);
        foreach (var id in ended)
        {
            await sessions.EndAsync(id, "saml_logout", ct);
        }

        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        if (cookie.Succeeded && Guid.TryParse(cookie.Principal!.FindFirstValue(BidClaims.Session), out var current) && ended.Contains(current))
        {
            await HttpContext.SignOutAsync(SessionCookie.Scheme);
        }

        var accounts = BrowserAccounts.Read(HttpContext);
        if (accounts.Any(a => ended.Contains(a.SessionId)))
        {
            BrowserAccounts.Write(HttpContext, accounts.Where(a => !ended.Contains(a.SessionId)).ToList());
        }

        log.LogInformation("SAML logout asked by IdP {Provider}: {Count} session(s) ended", provider.Id, ended.Count);
        return await chain.StartAsync(HttpContext, steps, new SamlLogoutEnd("upstream", provider.TenantId, provider.Id, message.Id, relayState, null), ct);
    }

    /// <summary>Starts a SAML logout walk a BlueID page prepared (SamlLogoutChain.StartAfterFormPost).</summary>
    [HttpGet(SamlLogoutChain.NextPath)]
    public Task<IActionResult> LogoutNext(CancellationToken ct) => chain.ContinueStoredAsync(HttpContext, ct);

    private async Task<IActionResult> CompleteAsync(IdentityProvider provider, ExternalIdentity identity, string? returnUrl, CancellationToken ct,
        UpstreamSamlLogin? upstream = null)
    {
        Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/federation" });
        var user = await federation.ResolveAsync(provider, identity, ct);
        var amr = FederatedSignIn.Amr(provider, identity.MfaAtIdp);
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var back = SignInFinisher.SafeReturnUrl(new PageContextLike(HttpContext, Url.IsLocalUrl), returnUrl);
        var (next, extra) = await signIn.SecondStepAfterFederationAsync(user, amr, DeviceCookie.Ensure(HttpContext), ip, ct);
        if (next != SignInNext.Done)
        {
            var ticket = pendingSignIn.Issue(new PendingSignIn.Ticket(user.Id, user.TenantId, user.SecurityStamp, back, false, amr, null, extra, false,
                Step: next == SignInNext.Enrol ? PendingSignIn.EnrolStep : PendingSignIn.MfaStep, Upstream: upstream));
            return RedirectToPage(next == SignInNext.Enrol ? "/LoginEnrol" : "/LoginMfa", new { t = ticket });
        }

        return await finisher.FinishAsync(new PageContextLike(HttpContext, Url.IsLocalUrl), user, amr, false, back, false, null, ct, upstream);
    }

    private async Task<IActionResult> FailAsync(IdentityProvider? provider, string code, CancellationToken ct)
    {
        Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/federation" });
        log.LogWarning("Federated sign-in through {Provider} refused: {Code}", provider?.Id, code);
        await signIn.LogFailureAsync("federation:" + (provider?.Name ?? "?"), null, HttpContext.Connection.RemoteIpAddress?.ToString(),
            Request.Headers.UserAgent.ToString(), code, ct);
        return Redirect("/login?federation_failed=1");
    }

    private void Remember(State s) =>
        // SAML answers come back by a cross-site POST: the cookie must be SameSite=None (hence Secure) for the browser to send it.
        Response.Cookies.Append(CookieName, Protector.Protect(JsonSerializer.Serialize(s), clock.GetUtcNow() + Lifetime), new CookieOptions
        {
            HttpOnly = true,
            Secure = Request.IsHttps,
            SameSite = Request.IsHttps ? SameSiteMode.None : SameSiteMode.Lax,
            Path = "/federation",
            MaxAge = Lifetime,
        });

    private State? Recall(string? handle)
    {
        if (string.IsNullOrEmpty(handle) || Request.Cookies[CookieName] is not { } raw)
        {
            return null;
        }

        try
        {
            var s = JsonSerializer.Deserialize<State>(Protector.Unprotect(raw));
            return s is not null && CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(s.Handle), System.Text.Encoding.ASCII.GetBytes(handle))
                ? s : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
