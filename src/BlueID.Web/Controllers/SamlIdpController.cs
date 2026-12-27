using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using BlueID.Application.Access;
using BlueID.Application.Apps;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Application.Features.Apps;
using BlueID.Application.OAuth;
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
/// BlueID as the SAML 2.0 IdP of a tenant's third-party applications (PROMPT 6.11, docs/00 D26): metadata, SSO with the
/// HTTP-Redirect and HTTP-POST bindings (SP-initiated), IdP-initiated start, Response by the HTTP-POST binding. Every
/// sign-in passes the same gates as OIDC: a valid session of this tenant, conditional access for the application, and the
/// application's assignment rule. Single Logout and signed requests (docs/00 D51): an application with a signing certificate must sign
/// its AuthnRequests and LogoutRequests; one without cannot ask for logout; assertions to an application with an encryption certificate
/// are encrypted to it.
/// </summary>
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("saml/{tenantId:guid}")]
public sealed class SamlIdpController(
    BlueIdDbContext db, SamlCertificates certificates, AppAccess appAccess, ConditionalAccess access, SignInService signIn, SessionService sessions,
    GroupGraph graph, BidSettings settings, IDataProtectionProvider protection, SamlSingleLogout slo, SamlLogoutChain chain, TimeProvider clock,
    ILogger<SamlIdpController> log) : Controller
{
    private sealed record Pending(Guid AppId, string? RequestId, string? AcsUrl, string? RelayState, long? ForceAfterTicks);

    private ITimeLimitedDataProtector Protector => protection.CreateProtector("blueid.saml-idp").ToTimeLimitedDataProtector();

    private string Issuer => settings.Issuer.TrimEnd('/');

    [HttpGet("metadata")]
    public async Task<IActionResult> Metadata(Guid tenantId, CancellationToken ct)
    {
        if (!await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == tenantId && t.DeletedAt == null, ct))
        {
            return NotFound();
        }

        var certs = await certificates.PublishedAsync(tenantId, ct);
        return Content(SamlIdpMessages.Metadata(SamlEndpoints.IdpEntityId(Issuer, tenantId), SamlEndpoints.IdpSsoUrl(Issuer, tenantId), certs,
            SamlEndpoints.IdpSloUrl(Issuer, tenantId)), "application/samlmetadata+xml");
    }

    [HttpGet("sso")]
    public Task<IActionResult> SsoRedirect(Guid tenantId, [FromQuery(Name = "SAMLRequest")] string? request, [FromQuery(Name = "RelayState")] string? relayState,
        CancellationToken ct) => StartAsync(tenantId, SamlIdpMessages.ParseAuthnRequest(request, deflated: true), relayState, redirect: true, ct);

    [HttpPost("sso")]
    public Task<IActionResult> SsoPost(Guid tenantId, [FromForm(Name = "SAMLRequest")] string? request, [FromForm(Name = "RelayState")] string? relayState,
        CancellationToken ct) => StartAsync(tenantId, SamlIdpMessages.ParseAuthnRequest(request, deflated: false), relayState, redirect: false, ct);

    /// <summary>IdP-initiated: from the person's application list (no request, no InResponseTo).</summary>
    [HttpGet("apps/{appId:guid}/start")]
    public async Task<IActionResult> IdpInitiated(Guid tenantId, Guid appId, CancellationToken ct)
    {
        var app = await AppAsync(tenantId, appId, ct);
        return app is null ? Error("saml_application_unknown") : await ContinueWithAsync(tenantId, app, new Pending(app.Id, null, null, null, null), ct);
    }

    [HttpGet("continue")]
    public async Task<IActionResult> Continue(Guid tenantId, [FromQuery] string? p, CancellationToken ct)
    {
        Pending? pending;
        try
        {
            pending = p is null ? null : JsonSerializer.Deserialize<Pending>(Protector.Unprotect(p));
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            pending = null;
        }

        var app = pending is null ? null : await AppAsync(tenantId, pending.AppId, ct);
        return pending is null || app is null ? Error("saml_request_expired") : await ContinueWithAsync(tenantId, app, pending, ct);
    }

    private async Task<IActionResult> StartAsync(Guid tenantId, SamlAuthnRequest? request, string? relayState, bool redirect, CancellationToken ct)
    {
        if (request is null || relayState is { Length: > 1024 })
        {
            return Error("saml_request_invalid");
        }

        var app = await db.SamlApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.TenantId == tenantId && a.EntityId == request.Issuer && a.Enabled && a.DeletedAt == null, ct);
        if (app is null)
        {
            return Error("saml_application_unknown");
        }

        // The answer only ever goes to the registered address (an AuthnRequest naming another one is refused, not followed).
        if (request.AcsUrl is not null && request.AcsUrl != app.AcsUrl)
        {
            log.LogWarning("SAML request of {EntityId} named an unregistered ACS URL", app.EntityId);
            return Error("saml_acs_mismatch");
        }

        // An application that registered a signing certificate signs every request (an unsigned one could be anyone's).
        if (app.SigningCertificate is { } signing && SignedBy(signing, redirect, "SAMLRequest", request.Document) is { } refused)
        {
            log.LogWarning("SAML request of {EntityId} refused: {Code}", app.EntityId, refused);
            return Error("saml_request_unsigned");
        }

        return await ContinueWithAsync(tenantId, app,
            new Pending(app.Id, request.Id, app.AcsUrl, relayState, request.ForceAuthn ? clock.GetUtcNow().UtcTicks : null), ct);
    }

    private async Task<IActionResult> ContinueWithAsync(Guid tenantId, SamlApplication app, Pending pending, CancellationToken ct)
    {
        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        var session = cookie.Succeeded && Guid.TryParse(cookie.Principal!.FindFirstValue(BidClaims.Session), out var sid)
            ? await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(s => s.Id == sid, ct)
            : null;
        var user = session is null ? null : await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == session.UserId, ct);
        var valid = session is not null && user is not null && (await sessions.ValidateAsync(user.Id, session.Id, user.SecurityStamp, ct)).IsValid;
        // ForceAuthn: only a session created after the request counts (like prompt=login, BUG-009).
        var fresh = pending.ForceAfterTicks is not { } after || (session is not null && session.CreatedAt.UtcTicks >= after);
        string? acr = null;
        if (valid && fresh)
        {
            if (user!.TenantId != tenantId)
            {
                return Error("saml_wrong_organisation");
            }

            // docs/00 D41 (BUG-074): an assertion cannot say that a platform operator acts, and the application's own session would
            // outlive the grant — a support session signs in to no SAML application.
            // Contract 1.87 (D170): nor does a partner's account, which opens the admin center only.
            if (session!.SupportGrantId is not null || user.AccountType == AccountType.Partner)
            {
                return Error("saml_support_session");
            }

            var decision = await access.EvaluateAsync(new AccessContext(user, app.EntityId, HttpContext.Connection.RemoteIpAddress?.ToString(), ClientTypes.Browser,
                TokenClaims.AmrOf(session!), session!.CreatedAt), ct);
            if (decision.Block)
            {
                await signIn.LogPolicyBlockAsync(user, app.EntityId, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                    decision, ct);
                return Error("access_denied");
            }

            acr = decision.RequiredAcr;
            if (acr is null && !decision.ReauthenticationRequired && (decision.PasswordChangeRequired || decision.PendingTerms.Count > 0))
            {
                // docs/00 D119, D96: the password changed, or the terms accepted, with this session; then the same SAML request continues.
                var back = $"/saml/{tenantId}/continue?p=" + Uri.EscapeDataString(Protector.Protect(JsonSerializer.Serialize(pending), clock.GetUtcNow().AddMinutes(10)));
                if (decision.PasswordChangeRequired)
                {
                    return Redirect("/password/change?risk=true&ReturnUrl=" + Uri.EscapeDataString(back));
                }

                return Redirect("/terms?id=" + decision.PendingTerms[0].ToString("D") + "&ReturnUrl=" + Uri.EscapeDataString(back));
            }

            if (acr is null && !decision.ReauthenticationRequired)
            {
                if (!await appAccess.AllowedAsync(app.Id, app.AssignmentRequired, user.Id, ct))
                {
                    return Error("saml_not_assigned");
                }

                return await RespondAsync(tenantId, app, pending, user, session, ct);
            }
        }

        var resume = $"/saml/{tenantId}/continue?p=" + Uri.EscapeDataString(Protector.Protect(JsonSerializer.Serialize(pending), clock.GetUtcNow().AddMinutes(10)));
        // A signed-in user who must sign in again (ForceAuthn, sign-in frequency, step-up) gets the form, not a bounce back (BUG-075).
        var login = (valid ? "/login?fresh=true&ReturnUrl=" : "/login?ReturnUrl=") + Uri.EscapeDataString(resume);
        if (acr is not null)
        {
            login += "&acr=" + acr;
        }

        return Redirect(login);
    }

    private async Task<IActionResult> RespondAsync(Guid tenantId, SamlApplication app, Pending pending, User user, Session session, CancellationToken ct)
    {
        var groups = app.Attributes.Contains("\"groups\"", StringComparison.Ordinal)
            ? await db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == tenantId && g.DeletedAt == null)
                .Join(await graph.GroupsOfUserAsync(user.Id, ct), g => g.Id, id => id, (g, _) => g.DisplayName).ToListAsync(ct)
            : [];
        var amr = TokenClaims.AmrOf(session);
        using var encryptFor = app.EncryptionCertificate is { } enc
            ? System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(enc))
            : null;
        var response = SamlIdpMessages.Response(new SamlIdpMessages.ResponseInput(SamlEndpoints.IdpEntityId(Issuer, tenantId), app, app.AcsUrl,
            pending.RequestId, user, session.Id, session.CreatedAt, amr.Contains("mfa"), SamlIdpMessages.Attributes(user, groups, app.Attributes), clock.GetUtcNow()),
            await certificates.ActiveAsync(tenantId, ct), encryptFor);
        // Remembered for Single Logout: what this application was told (NameID) for this session.
        var (nameId, format) = SamlIdpMessages.NameIdOf(app, user);
        await slo.RecordAppAsync(tenantId, session.Id, app.Id, nameId, format, ct);
        log.LogInformation("SAML sign-in of {User} to {EntityId}", user.Id, app.EntityId);
        await signIn.LogTokenIssuedAsync(user, tenantId, app.EntityId, null, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
            SignInKind.NonInteractive, ct);

        // Auto-submitting form to the registered ACS; form-action widened to that origin for this response only (BUG-024).
        var html = HtmlEncoder.Default;
        var page = new StringBuilder("<!doctype html><html><head><meta charset=\"utf-8\"><title>BlueID</title><script src=\"/js/form-post.js\" defer></script></head><body>");
        page.Append("<form method=\"post\" id=\"form-post\" action=\"").Append(html.Encode(app.AcsUrl)).Append("\">");
        page.Append("<input type=\"hidden\" name=\"SAMLResponse\" value=\"").Append(html.Encode(response)).Append("\">");
        if (pending.RelayState is { } rs)
        {
            page.Append("<input type=\"hidden\" name=\"RelayState\" value=\"").Append(html.Encode(rs)).Append("\">");
        }

        page.Append("<noscript><button type=\"submit\">Continue</button></noscript></form></body></html>");
        HttpContext.Items[SecurityHeadersMiddleware.FormActionKey] = new Uri(app.AcsUrl).GetLeftPart(UriPartial.Authority);
        Response.Headers.CacheControl = "no-store";
        return Content(page.ToString(), "text/html; charset=utf-8");
    }

    /// <summary>
    /// Single Logout (docs/00 D51), HTTP-Redirect or HTTP-POST. A LogoutRequest from an application (signed with its registered
    /// certificate, never unsigned) ends the BlueID sessions it names, then BlueID sends LogoutRequests to the other parties of those
    /// sessions and answers the application last. A LogoutResponse continues a logout this browser is walking.
    /// </summary>
    [HttpGet("slo")]
    public Task<IActionResult> SloRedirect(Guid tenantId, [FromQuery(Name = "SAMLRequest")] string? request, [FromQuery(Name = "SAMLResponse")] string? response,
        [FromQuery(Name = "RelayState")] string? relayState, CancellationToken ct) =>
        SloAsync(tenantId, SamlBinding.ReadRedirect(request ?? response), request is not null ? "SAMLRequest" : "SAMLResponse", relayState, redirect: true, ct);

    [HttpPost("slo")]
    public Task<IActionResult> SloPost(Guid tenantId, [FromForm(Name = "SAMLRequest")] string? request, [FromForm(Name = "SAMLResponse")] string? response,
        [FromForm(Name = "RelayState")] string? relayState, CancellationToken ct) =>
        SloAsync(tenantId, SamlBinding.ReadPost(request ?? response), request is not null ? "SAMLRequest" : "SAMLResponse", relayState, redirect: false, ct);

    private async Task<IActionResult> SloAsync(Guid tenantId, System.Xml.XmlDocument? doc, string parameter, string? relayState, bool redirect, CancellationToken ct)
    {
        var message = doc is null ? null : SamlLogout.Parse(doc);
        if (message is null || message.IsRequest != (parameter == "SAMLRequest") || relayState is { Length: > 1024 })
        {
            return Error("saml_request_invalid");
        }

        var app = await db.SamlApplications.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(a => a.TenantId == tenantId && a.EntityId == message.Issuer && a.Enabled && a.DeletedAt == null, ct);
        if (app is null)
        {
            return Error("saml_application_unknown");
        }

        try
        {
            SamlLogout.CheckReceived(message, SamlEndpoints.IdpSloUrl(Issuer, tenantId), clock.GetUtcNow());
        }
        catch (SamlException e)
        {
            log.LogWarning("SAML logout message of {EntityId} refused: {Code}", app.EntityId, e.Code);
            return Error("saml_logout_refused");
        }

        if (!message.IsRequest)
        {
            // A response is checked when the application signs (it need not); it can only move this browser's own walk on.
            if (app.SigningCertificate is { } c && SignedBy(c, redirect, parameter, doc) is { } why && why != "unsigned")
            {
                log.LogWarning("SAML LogoutResponse of {EntityId} refused: {Code}", app.EntityId, why);
                return Error("saml_logout_refused");
            }

            return await chain.ResumeAsync(HttpContext, message, ct);
        }

        if (app.SigningCertificate is not { } signing || SignedBy(signing, redirect, parameter, doc) is { } refused)
        {
            log.LogWarning("SAML LogoutRequest of {EntityId} refused: {Code}", app.EntityId,
                app.SigningCertificate is null ? "no_signing_certificate" : SignedBy(app.SigningCertificate, redirect, parameter, doc));
            return Error("saml_logout_refused");
        }

        // A captured request is used once.
        var key = app.Id.ToString("N") + ":" + message.Id;
        if (await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('saml-logout', {key}, {clock.GetUtcNow().AddMinutes(15)})
                ON CONFLICT (kind, value) DO NOTHING
                """, ct) != 1)
        {
            return Error("saml_logout_refused");
        }

        var ended = await slo.SessionsOfAppAsync(app.Id, message.NameId!, message.SessionIndexes, ct);
        var steps = await slo.StepsAsync(ended, exceptApp: app.Id, exceptProvider: null, ct);
        await EndSessionsAsync(ended, ct);
        log.LogInformation("SAML logout asked by {EntityId}: {Count} session(s) ended", app.EntityId, ended.Count);
        return await chain.StartAsync(HttpContext, steps, new SamlLogoutEnd("app", tenantId, app.Id, message.Id, relayState, null), ct);
    }

    /// <summary>Ends sessions (back-channel logout and guest sessions follow, as for any sign-out) and this browser's cookie if it held one.</summary>
    private async Task EndSessionsAsync(IReadOnlyCollection<Guid> ended, CancellationToken ct)
    {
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
    }

    /// <summary>Null when the message is signed by this certificate (the binding's own way); otherwise why not ("unsigned" or a refusal code).</summary>
    private string? SignedBy(string certificate, bool redirect, string parameter, System.Xml.XmlDocument? doc)
    {
        using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificate));
        try
        {
            var signed = redirect ? SamlBinding.VerifyRedirect(Request.QueryString.Value, parameter, [cert]) : doc is not null && SamlBinding.VerifyPost(doc, [cert]);
            return signed ? null : "unsigned";
        }
        catch (SamlException e)
        {
            return e.Code;
        }
    }

    private async Task<SamlApplication?> AppAsync(Guid tenantId, Guid appId, CancellationToken ct) =>
        await db.SamlApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.Id == appId && a.TenantId == tenantId && a.Enabled && a.DeletedAt == null, ct);

    private RedirectResult Error(string code) => Redirect("/oauth-error?error=" + code);
}
