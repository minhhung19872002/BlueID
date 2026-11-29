using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using BlueID.Application.Access;
using BlueID.Application.Apps;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Features.Apps;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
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
/// application's assignment rule.
/// </summary>
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("saml/{tenantId:guid}")]
public sealed class SamlIdpController(
    BlueIdDbContext db, SamlCertificates certificates, AppAccess appAccess, ConditionalAccess access, SignInService signIn, SessionService sessions,
    GroupGraph graph, BidSettings settings, IDataProtectionProvider protection, TimeProvider clock, ILogger<SamlIdpController> log) : Controller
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
        return Content(SamlIdpMessages.Metadata(EnterpriseAppHandlers.IdpEntityId(Issuer, tenantId), $"{Issuer}/saml/{tenantId}/sso", certs),
            "application/samlmetadata+xml");
    }

    [HttpGet("sso")]
    public Task<IActionResult> SsoRedirect(Guid tenantId, [FromQuery(Name = "SAMLRequest")] string? request, [FromQuery(Name = "RelayState")] string? relayState,
        CancellationToken ct) => StartAsync(tenantId, SamlIdpMessages.ParseAuthnRequest(request, deflated: true), relayState, ct);

    [HttpPost("sso")]
    public Task<IActionResult> SsoPost(Guid tenantId, [FromForm(Name = "SAMLRequest")] string? request, [FromForm(Name = "RelayState")] string? relayState,
        CancellationToken ct) => StartAsync(tenantId, SamlIdpMessages.ParseAuthnRequest(request, deflated: false), relayState, ct);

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

    private async Task<IActionResult> StartAsync(Guid tenantId, SamlAuthnRequest? request, string? relayState, CancellationToken ct)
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
            if (session!.SupportGrantId is not null)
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
        var response = SamlIdpMessages.Response(new SamlIdpMessages.ResponseInput(EnterpriseAppHandlers.IdpEntityId(Issuer, tenantId), app, app.AcsUrl,
            pending.RequestId, user, session.Id, session.CreatedAt, amr.Contains("mfa"), SamlIdpMessages.Attributes(user, groups, app.Attributes), clock.GetUtcNow()),
            await certificates.ActiveAsync(tenantId, ct));
        log.LogInformation("SAML sign-in of {User} to {EntityId}", user.Id, app.EntityId);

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

    private async Task<SamlApplication?> AppAsync(Guid tenantId, Guid appId, CancellationToken ct) =>
        await db.SamlApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.Id == appId && a.TenantId == tenantId && a.Enabled && a.DeletedAt == null, ct);

    private RedirectResult Error(string code) => Redirect("/oauth-error?error=" + code);
}
