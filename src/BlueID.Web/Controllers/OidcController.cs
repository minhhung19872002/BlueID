using System.Security.Claims;
using BlueID.Application.Auth;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.Web.Controllers;

/// <summary>
/// OIDC / OAuth endpoints in OpenIddict pass-through mode: OpenIddict validates the protocol (client, redirect URI, PKCE,
/// grant permissions); this controller decides who the user is, what the token says and whether it may be issued.
/// Public by nature: each action validates its own request (lesson 3).
/// </summary>
[IgnoreAntiforgeryToken]
public sealed class OidcController(
    BlueIdDbContext db,
    TokenLifetimes lifetimes,
    IOpenIddictTokenManager tokenManager,
    IOpenIddictAuthorizationManager authorizationManager,
    SessionService sessions,
    BackchannelLogoutQueue backchannel,
    DirectoryClaims directoryClaims,
    OptionalClaims optionalClaims,
    ManagedDevices managedDevices,
    ExchangeRules exchangeRules,
    OAuthTargets targets,
    Application.Access.ConditionalAccess access,
    Application.Auth.SignInService signIn,
    Application.Apps.AppAccess appAccess,
    ClientLookup clientLookup,
    Microsoft.AspNetCore.DataProtection.IDataProtectionProvider protection,
    TimeProvider clock) : Controller
{
    private Microsoft.AspNetCore.DataProtection.ITimeLimitedDataProtector Reauth =>
        Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.ToTimeLimitedDataProtector(protection.CreateProtector("blueid.reauth"));

    private const string ReauthMarker = "bid_reauth";
    public const string DeniedMarker = "bid_denied";
    public static readonly TimeSpan MaxRefreshAge = TimeSpan.FromDays(90);

    [AllowAnonymous]
    [HttpGet("~/connect/authorize")]
    [HttpPost("~/connect/authorize")]
    public async Task<IActionResult> Authorize(CancellationToken ct)
    {
        var request = HttpContext.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Not an OpenID Connect request.");
        if (request.Request is not null)
        {
            // OIDC Core 6.1: request objects are not supported; the client gets request_not_supported (BUG-014), delivered
            // the way it asked. Only response_mode is read from the (unverified) object, and only to choose between the two
            // supported modes; the redirect URI is the one OpenIddict validated from the outer parameters.
            if (request.ResponseMode is null && RequestObjectResponseMode(request.Request) is { } mode)
            {
                request.ResponseMode = mode;
            }

            return Fail(Errors.RequestNotSupported, "Request objects are not supported.");
        }

        var app = await db.ClientApplications.IgnoreQueryFilters().FirstOrDefaultAsync(a => a.ClientId == request.ClientId && a.DeletedAt == null, ct);
        if (app is null || !app.Enabled)
        {
            return Fail(Errors.UnauthorizedClient, "The application is disabled.");
        }

        var (resource, targetError) = await ValidateTargetAsync(request.GetScopes(), request.GetResources(), ct);
        if (targetError is not null)
        {
            return targetError;
        }

        // Who is signed in: the BlueID session cookie (validated against auth.sessions on every request).
        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        var session = cookie.Succeeded && Guid.TryParse(cookie.Principal!.FindFirstValue(BidClaims.Session), out var sid)
            ? await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(s => s.Id == sid, ct)
            : null;
        // The marker is signed and carries the moment BlueID sent the browser to sign in: it only counts for a session
        // created after that moment, so neither copying nor forging it skips prompt=login / max_age (BUG-009).
        var reauthenticated = session is not null && ReauthTime(Request.Query[ReauthMarker].ToString()) is { } askedAt && session.CreatedAt >= askedAt;
        if (Request.Query.ContainsKey(DeniedMarker) && session is not null)
        {
            return Fail(Errors.AccessDenied, "The user declined.");
        }
        var tooOld = session is not null && request.MaxAge is { } maxAge && clock.GetUtcNow() - session.CreatedAt > TimeSpan.FromSeconds(maxAge) && !reauthenticated;
        var forceLogin = request.HasPromptValue(PromptValues.Login) && !reauthenticated;
        // acr_values (docs/05 5.3): a session below the requested level signs in again with that level. Once the person
        // has signed in again the token carries the acr actually reached; the application decides (no loop).
        var requestedAcr = RequestedAcr(request);
        var acrShort = session is not null && requestedAcr is not null && !reauthenticated && !TokenClaims.Satisfies(TokenClaims.AmrOf(session), requestedAcr);
        // Re-challenge (docs/05 7.6): claims={"access_token":{"nbf":{"essential":true,"value":"<toe>"}}} — a session from
        // before the revocation signs in again.
        var (claimsNbf, clientCapable) = ClaimsRequest(request);
        var beforeRevocation = session is not null && claimsNbf is { } nbf && session.CreatedAt.ToUnixTimeSeconds() < nbf && !reauthenticated;
        // Conditional access (PROMPT 6.6, docs/00 D23): with the session's methods, for this application, from this address.
        string? policyAcr = null;
        var policyReauth = false;
        IReadOnlyList<Guid> pendingTerms = [];
        var changePassword = false;
        if (session is not null)
        {
            var sessionUser = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == session.UserId, ct);
            var decision = await access.EvaluateAsync(new Application.Access.AccessContext(sessionUser, app.ClientId, HttpContext.Connection.RemoteIpAddress?.ToString(),
                ClientTypeOf(app, request), TokenClaims.AmrOf(session), session.CreatedAt), ct);
            // A session in another organisation can ask more than the home sign-in gave: once more at home, with that level, then no more.
            var homeMayGiveMore = !decision.Block && session.ParentSessionId is { } home && decision.RequiredAcr is { } more && !TokenClaims.Satisfies(
                TokenClaims.AmrOf(await db.Sessions.IgnoreQueryFilters().AsNoTracking().FirstAsync(s => s.Id == home, ct)),
                more == "phr" ? TokenClaims.AcrPhishingResistant : TokenClaims.AcrMultiFactor);
            if (decision.Block || (reauthenticated && !decision.SatisfiedExceptTerms && !homeMayGiveMore))
            {
                // Blocked, or still short of the policy after signing in again: refused, no loop.
                await signIn.LogPolicyBlockAsync(sessionUser, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(),
                    Request.Headers.UserAgent.ToString(), decision, ct);
                return Fail(Errors.AccessDenied, "Access is blocked by a conditional access policy of the organisation.");
            }

            policyAcr = decision.RequiredAcr;
            policyReauth = decision.ReauthenticationRequired;
            pendingTerms = decision.PendingTerms;
            changePassword = decision.PasswordChangeRequired;
        }

        // OIDC Core 3.1.2.1 prompt=select_account (docs/00 D33): the account picker first, once; it comes back with the marker.
        if (request.HasPromptValue(SelectAccount) && !Request.Query.ContainsKey(SelectedMarker))
        {
            return Redirect("/accounts?ReturnUrl=" + Uri.EscapeDataString(AuthorizeUrlWithout(SelectAccount) + "&" + SelectedMarker + "=1"));
        }

        if (session is null || forceLogin || tooOld || acrShort || beforeRevocation || policyAcr is not null || policyReauth)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Fail(Errors.LoginRequired, "The user is not signed in.");
            }

            return Redirect(LoginUrl(request, policyAcr));
        }

        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == session.UserId, ct);
        // bid_tenant (docs/05 4, 1.5): the organisation the application wants the person in. Another one than the session's
        // goes through /switch, which opens the person's guest session there (or says why not).
        if ((string?)request.GetParameter(TenantParameter) is { Length: > 0 } wanted && await TenantOfAsync(wanted, ct) is { } wantedTenant &&
            wantedTenant != user.TenantId)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Fail(Errors.InteractionRequired, "The person must switch organisation.");
            }

            return Redirect("/switch?tenant=" + wantedTenant.ToString("D") + "&ReturnUrl=" + Uri.EscapeDataString(AuthorizeUrlWithout(PromptValues.Login)));
        }

        if (!await AvailableToTenantAsync(app, user.TenantId, ct))
        {
            return Fail(Errors.AccessDenied, "The application is not available to this organisation.");
        }

        // Contract 1.87 (B-58, docs/00 D170): a partner's account opens the admin center, nothing else.
        if (!await Application.Access.PartnerAccess.MayOpenAsync(db, user, app, AdminCenterResource, ct))
        {
            return Fail(Errors.AccessDenied, Application.Access.PartnerAccess.RefusedDescription);
        }

        // Contract 1.34 (B-29): an application the organisation blocked lets no one in, consent or not (prompt=none alike).
        if (await BlockedApps.IsBlockedAsync(db, app.Id, user.TenantId, ct))
        {
            await signIn.LogAppBlockedAsync(user, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), ct);
            return Fail(Errors.AccessDenied, BlockedApps.Description);
        }

        // Assignment (PROMPT 6.11): an application that requires it only lets in people assigned to it, directly or by group.
        if (app.AssignmentRequired && !await appAccess.AllowedAsync(app.Id, true, user.Id, ct))
        {
            return Fail(Errors.AccessDenied, "The person is not assigned to this application.");
        }

        // docs/00 D119: a risky person changes the password first (with this session), then the request continues.
        if (changePassword)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Fail(Errors.InteractionRequired, "The person must change their password.");
            }

            return Redirect("/password/change?risk=true&ReturnUrl=" + Uri.EscapeDataString(AuthorizeUrlWithout(PromptValues.Login)));
        }

        // docs/00 D96: terms of use a policy requires are accepted on /terms with this session, then the request continues.
        if (pendingTerms.Count > 0)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Fail(Errors.InteractionRequired, "The person must accept the organisation's terms of use.");
            }

            return Redirect("/terms?id=" + pendingTerms[0].ToString("D") + "&ReturnUrl=" + Uri.EscapeDataString(AuthorizeUrlWithout(PromptValues.Login)));
        }

        // Contract 1.56 (docs/00 D134): once per session the browser is asked whether it runs on a device of the organisation. The certificate picker is a
        // page of its own, so never with prompt=none: the token then says nothing.
        if (!request.HasPromptValue(PromptValues.None) && await managedDevices.CheckUrlAsync(session, AuthorizeUrlWithout(PromptValues.Login), ct) is { } deviceCheck)
        {
            return Redirect(deviceCheck);
        }

        var scopes = request.GetScopes().ToList();
        if (!app.FirstParty)
        {
            // BUG-103: scopes needing an administrator's consent are granted by that consent only; asking for one without it is refused,
            // never offered to the person on the consent page.
            var adminOnly = await AdminConsentScopes.OfAsync(db, scopes, ct);
            if (adminOnly.Count > 0 && !adminOnly.IsSubsetOf(await AdminConsentScopes.GrantedByAdminAsync(db, app.Id, user.TenantId, ct)))
            {
                // Contract 1.33 (B-28): the person may ask the administrators on the consent page (request mode); never without a page.
                return request.HasPromptValue(PromptValues.None)
                    ? Fail(Errors.AccessDenied, "An administrator of the organisation must approve this application for these permissions.")
                    : Redirect(ConsentUrl(request));
            }

            var granted = await GrantedScopesAsync(app, user, ct);
            // PROMPT 6.5: a tenant can keep people from consenting themselves; then only an administrator's consent lets the app in.
            // docs/00 D97: or only low-risk permissions of verified publishers.
            var usersMayConsent = await UserConsent.MayConsentAsync(db, user.TenantId, app, scopes, ct);
            var needsConsent = !scopes.All(granted.Contains) || (usersMayConsent && request.HasPromptValue(PromptValues.Consent) && !Request.Query.ContainsKey(ConsentedMarker));
            if (needsConsent)
            {
                if (request.HasPromptValue(PromptValues.None))
                {
                    return Fail(Errors.ConsentRequired, "The user has not consented.");
                }

                // Contract 1.33 (B-28): when the tenant keeps people from consenting, the same page lets them ask an administrator instead.
                return Redirect(ConsentUrl(request));
            }
        }

        await backchannel.RecordClientAsync(session.Id, user.TenantId, user.Id, app.ClientId, ct);
        var principal = TokenClaims.ForUser(user, new TokenClaims.SessionFacts(session.Id, session.CreatedAt, TokenClaims.AmrOf(session)), scopes, resource,
            await directoryClaims.ForUserAsync(user, resource, ct), clientCapable);
        await optionalClaims.ApplyAsync(principal, app, user, scopes, ct);
        principal.SetClaim(TokenClaims.ClientType, ClientTypeOf(app, request));
        await managedDevices.ApplyAsync(principal, session, ct);
        await SupportActorAsync(principal, session, ct);
        if (session.SupportGrantId is null)
        {
            // Contract 1.58 (docs/00 D136): who uses which application. The sign-in page's own row names none (one session opens many applications).
            await signIn.LogTokenIssuedAsync(user, user.TenantId, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(), SignInKind.NonInteractive, ct);
        }

        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    /// Whether people of a tenant may use an application (PROMPT 6.5): its own tenant's; a first-party product of the platform; or another
    /// publisher's multi-tenant application the tenant added (apps.tenant_links).
    /// </summary>
    private async Task<bool> AvailableToTenantAsync(ClientApplication app, Guid tenantId, CancellationToken ct) =>
        app.TenantId == tenantId || (app.MultiTenant && (app.FirstParty ||
            await db.TenantAppLinks.IgnoreQueryFilters().AnyAsync(l => l.TenantId == tenantId && l.ApplicationId == app.Id && l.DeletedAt == null, ct)));

    /// <summary>
    /// A support session (docs/00 D41, docs/05 5.3): the tokens say who really acts — <c>act</c> (RFC 8693 4.1) with the platform
    /// operator's id and <c>bid_support = true</c>, in the access and ID tokens; <c>amr</c> is ["support"].
    /// </summary>
    private async Task SupportActorAsync(System.Security.Claims.ClaimsPrincipal principal, Session session, CancellationToken ct)
    {
        if (session.SupportGrantId is not { } grantId)
        {
            return;
        }

        var operatorId = await db.SupportGrants.IgnoreQueryFilters().Where(g => g.Id == grantId).Select(g => g.OperatorId).FirstAsync(ct);
        principal.SetClaim(TokenClaims.Actor, System.Text.Json.JsonSerializer.SerializeToElement(new Dictionary<string, object>
        {
            ["sub"] = operatorId.ToString("D"),
            ["bid_support"] = true,
        }));
        principal.SetDestinations(c => c.Type == TokenClaims.Actor ? [Destinations.AccessToken, Destinations.IdentityToken] : c.GetDestinations());
    }

    [AllowAnonymous]
    [HttpPost("~/connect/token")]
    public async Task<IActionResult> Token(CancellationToken ct)
    {
        var request = HttpContext.GetOpenIddictServerRequest() ?? throw new InvalidOperationException("Not an OpenID Connect request.");
        var app = await clientLookup.ByClientIdAsync(request.ClientId, ct);
        if (app is null || !app.Enabled)
        {
            return Fail(Errors.UnauthorizedClient, "The application is disabled.");
        }

        // A client assertion is accepted once (docs/05 4): its jti is recorded until it expires.
        if (!string.IsNullOrEmpty(request.ClientAssertion))
        {
            var assertion = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(request.ClientAssertion);
            if (string.IsNullOrEmpty(assertion.Id) || !await UseOnceAsync("assertion", app.ClientId + ":" + assertion.Id, assertion.ValidTo, ct))
            {
                return Fail(Errors.InvalidClient, "The client assertion was already used.");
            }
        }

        // Device codes (RFC 8628) carry the principal /device signed in: the same checks as a code redemption.
        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType() || request.IsDeviceCodeGrantType())
        {
            var stored = (await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
            // Exactly one exchange per refresh token even under truly parallel requests: the database decides; the losers
            // are a reuse and the whole chain (authorization) is revoked (PROMPT 3).
            if (request.IsRefreshTokenGrantType() && stored?.GetTokenId() is { } tokenId &&
                !await UseOnceAsync("refresh", tokenId, clock.GetUtcNow().AddDays(15), ct))
            {
                if (stored.GetAuthorizationId() is { } authorizationId)
                {
                    await tokenManager.RevokeByAuthorizationIdAsync(authorizationId, ct);
                    if (await authorizationManager.FindByIdAsync(authorizationId, ct) is { } authorization)
                    {
                        await authorizationManager.TryRevokeAsync(authorization, ct);
                    }
                }

                await RefreshReuseEvents.EndSessionAsync(db, HttpContext.RequestServices.GetRequiredService<Application.Directory.IDirectoryWriter>(),
                    stored.GetClaim(TokenClaims.Session), stored.GetClaim(Claims.Subject), ct);
                return Fail(Errors.InvalidGrant, "The refresh token was already used.");
            }

            // The refresh token was reserved above; if no tokens come out of this request (refused, or an error), the reservation is
            // released, so a later honest retry is not taken for a reuse that ends the session (BUG-104).
            var reserved = request.IsRefreshTokenGrantType() ? stored?.GetTokenId() : null;
            var issued = false;
            try
            {

                if (stored is null || !Guid.TryParse(stored.GetClaim(Claims.Subject), out var userId) || !Guid.TryParse(stored.GetClaim(TokenClaims.Session), out var sessionId))
                {
                    return Fail(Errors.InvalidGrant, "The grant is incomplete.");
                }

                // Every code redemption and refresh asks again: the session must still be live, the user and tenant active
                // (the same rule as the browser, lesson 8).
                // One round trip for session, person and tenant (P12-08).
                if (await sessions.LoadValidAsync(userId, sessionId, ct, app.Id) is not { } loaded)
                {
                    return Fail(Errors.InvalidGrant, "The session is no longer valid.");
                }

                var (session, user, tenantAccess, tenantRefresh) = loaded;

                // docs/05 5.4: refresh tokens slide 14 days but never outlive 90 days from the sign-in.
                if (request.IsRefreshTokenGrantType() && clock.GetUtcNow() - session.CreatedAt > MaxRefreshAge)
                {
                    return Fail(Errors.InvalidGrant, "Sign in again.");
                }

                var resource = stored.GetResources().FirstOrDefault();
                var grantScopes = stored.GetScopes();
                IReadOnlyList<string> scopes = grantScopes;
                AdminCenterRefresh.Grant? keptGrant = null;
                if (request.IsRefreshTokenGrantType())
                {
                    // docs/05 3.2, 3.5 (BUG-126): a refresh gives a token for the resource of its sign-in. Asking for another resource (or a scope
                    // the sign-in did not grant) is only for the admin center, into a Blue product's *.admin scope; anything else is refused —
                    // never a token for the old resource in answer to a request for a new one.
                    var askedResources = request.GetResources();
                    var askedScopes = request.GetScopes();
                    if ((askedResources.Length > 0 && !(askedResources.Length == 1 && askedResources[0] == resource)) ||
                        askedScopes.Any(s => !grantScopes.Contains(s, StringComparer.Ordinal)))
                    {
                        if (await AdminCenterTargetAsync(app, grantScopes, askedResources, askedScopes, ct) is not { } target)
                        {
                            return Fail(Errors.InvalidTarget,
                                "A refresh token gives tokens for the resource it was issued for; authorize for another resource (prompt=none with a live session).");
                        }

                        keptGrant = new AdminCenterRefresh.Grant([.. grantScopes], resource);
                        (resource, scopes) = target;
                    }
                }

                // Conditional access again at every refresh and device code (docs/00 D23): a policy switched on, a new block, a
                // sign-in frequency, all reach applications within one access token lifetime. No interaction here: sign in again.
                if (!request.IsAuthorizationCodeGrantType())
                {
                    var clientType = request.IsDeviceCodeGrantType() ? Application.Access.ClientTypes.MobileDesktop
                        : stored.GetClaim(TokenClaims.ClientType) ?? Application.Access.ClientTypes.Browser;
                    var decision = await access.EvaluateAsync(new Application.Access.AccessContext(user, app.ClientId, HttpContext.Connection.RemoteIpAddress?.ToString(),
                        clientType, TokenClaims.AmrOf(session), session.CreatedAt), ct, riskWithoutPolicies: false);
                    if (!decision.Satisfied)
                    {
                        await signIn.LogPolicyBlockAsync(user, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(),
                            Request.Headers.UserAgent.ToString(), decision, ct, request.IsRefreshTokenGrantType() ? SignInKind.NonInteractive : SignInKind.Interactive);
                        return Fail(Errors.InvalidGrant, "A conditional access policy of the organisation requires signing in again.");
                    }
                }

                // Removed by the person's organisation since the tokens were issued (PROMPT 6.5): no new tokens.
                if (!await AvailableToTenantAsync(app, user.TenantId, ct))
                {
                    return Fail(Errors.InvalidGrant, "The organisation no longer uses this application.");
                }

                // Contract 1.34 (B-29): blocked since the code or the tokens were issued: no new tokens (read with the session, P12-08).
                if (loaded.AppBlocked)
                {
                    await signIn.LogAppBlockedAsync(user, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), ct,
                        request.IsRefreshTokenGrantType() ? SignInKind.NonInteractive : SignInKind.Interactive);
                    return Fail(Errors.AccessDenied, BlockedApps.Description);
                }

                // Unassigned since the tokens were issued (PROMPT 6.11): no new tokens.
                if (app.AssignmentRequired && !await appAccess.AllowedAsync(app.Id, true, user.Id, ct))
                {
                    return Fail(Errors.InvalidGrant, "The person is no longer assigned to this application.");
                }

                // Roles, licences and groups are read again at every refresh: a change reaches the next access token.
                var facts = await directoryClaims.ForUserAsync(user, resource, ct);
                var principal = TokenClaims.ForUser(user, new TokenClaims.SessionFacts(session.Id, session.CreatedAt, TokenClaims.AmrOf(session)), scopes, resource,
                    facts, TokenClaims.HasValue(stored, TokenClaims.ClientCapabilities, "cp1"));
                await optionalClaims.ApplyAsync(principal, app, user, scopes, ct);
                if (keptGrant is not null)
                {
                    HttpContext.Features.Get<OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreFeature>()!.Transaction!.Properties[AdminCenterRefresh.KeptGrant] = keptGrant;
                }

                if (stored.GetClaim(TokenClaims.ClientType) is { } kept)
                {
                    principal.SetClaim(TokenClaims.ClientType, kept);
                }

                if (stored.GetClaim(ManagedDevices.SameDevice) is not null)
                {
                    await managedDevices.ApplyAsync(principal, session, ct);
                }

                await SupportActorAsync(principal, session, ct);

                // docs/05 5.4: lifetimes of the tenant and the resource (the 90-day cap from the sign-in is checked above).
                // From what the session and the resource reads already brought (P12-08): the same rule as TokenLifetimes.ForAsync.
                var life = TokenLifetimes.From(tenantAccess, tenantRefresh, facts.LifetimeOverrides, publicClient: app.Kind == ApplicationKind.Public);
                principal.SetAccessTokenLifetime(life.Access).SetRefreshTokenLifetime(life.Refresh);
                if (!request.IsAuthorizationCodeGrantType())
                {
                    // docs/00 D90 (docs/13 row 13b): refreshes are sign-ins without the person; a device's sign-in shows here (D136). The code redemption
                    // was logged at authorize.
                    await signIn.LogTokenIssuedAsync(user, user.TenantId, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(),
                        Request.Headers.UserAgent.ToString(), SignInKind.NonInteractive, ct);
                }

                issued = true;
                return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            }
            finally
            {
                if (!issued && reserved is not null)
                {
                    await db.Database.ExecuteSqlAsync($"DELETE FROM auth.used_tokens WHERE kind = 'refresh' AND value = {reserved}", CancellationToken.None);
                }
            }
        }

        if (request.IsClientCredentialsGrantType())
        {
            if (app.Kind != ApplicationKind.Confidential)
            {
                return Fail(Errors.UnauthorizedClient, "Only confidential applications act as themselves.");
            }

            // An application of a suspended tenant gets no tokens of its own either (docs/05 7.2 tenant.suspended).
            if (!await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == app.TenantId && t.DeletedAt == null &&
                    (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial), ct))
            {
                return Fail(Errors.UnauthorizedClient, "The organisation of this application is suspended.");
            }

            var scopes = request.GetScopes().ToList();
            var (resource, targetError) = await ValidateTargetAsync(scopes, request.GetResources(), ct);
            if (targetError is not null)
            {
                return targetError;
            }

            if (resource is null || scopes.Any(s => ApplicationRegistry.OidcScopes.Contains(s, StringComparer.Ordinal)))
            {
                return Fail(Errors.InvalidTarget, "Client credentials need a resource and only that resource's scopes.");
            }

            // Contract 1.36 (BlueChat R7, docs/00 D76): an organisation's own application (not a Blue product's) acts as itself in its own
            // organisation only, for a resource whose application roles that organisation assigned it; the token carries those roles, no scope.
            IReadOnlyList<string>? tenantAppRoles = null;
            if (app.ResourceId is null && !app.FirstParty)
            {
                if (request.GetParameter("tenant") is not null)
                {
                    return Fail(Errors.InvalidRequest, "An organisation's application acts only in its own organisation.");
                }

                if (scopes.Count > 0)
                {
                    return Fail(Errors.InvalidScope, "An organisation's application acting as itself gets application roles, not scopes: ask without scope.");
                }

                tenantAppRoles = await directoryClaims.RolesForApplicationAsync(app, resource, ct, app.TenantId);
                if (tenantAppRoles.Count == 0)
                {
                    return Fail(Errors.UnauthorizedClient, "The organisation assigned this application no application role of this resource.");
                }
            }

            // Contract 1.19 (R5): a platform product reads the directory of a tenant it serves (active, live subscription of one of its
            // SKUs) — tenant=<tid>, directory resource, read and delta only. The token carries that tid; /directory/v1 checks again.
            Guid? served = null;
            IReadOnlyList<string> servedRoles = [];
            if (request.GetParameter("tenant")?.ToString() is { Length: > 0 } tenantParam)
            {
                var bid = HttpContext.RequestServices.GetRequiredService<BlueID.Infrastructure.Configuration.BidSettings>();
                var adminCenter = await AdminCenter.IsApplicationAsync(db, app, bid.AdminCenterResource, ct);
                var directoryResource = bid.Issuer + Application.Seeding.OAuthSeeder.DirectoryResourceSuffix;
                var directoryRead = resource == directoryResource && scopes.Count > 0 && scopes.All(s => s is "directory.read.all" or "directory.delta" ||
                    (adminCenter && s == AdminCenter.OwnerClaimsScope));
                // Contract 1.23 (B-06 b): the admin center's own token for a Blue product's resource, for one tenant — no scope, the app
                // role AdminCenter.Read (the product decides what it lets the admin center read). Its application may name only the Blue
                // products' resources besides its own and the directory (seeded resource permissions, checked by OpenIddict before here).
                var productRead = adminCenter && scopes.Count == 0 && resource != directoryResource && resource != bid.AdminCenterResource;
                if (!directoryRead && !productRead)
                {
                    return Fail(Errors.InvalidRequest, adminCenter
                        ? "tenant is for the directory resource with directory.read.all, directory.delta and directory.groups.owner_claims, or a Blue product's resource without scopes."
                        : "tenant is only for the directory resource with directory.read.all and directory.delta.");
                }

                if (!Guid.TryParse(tenantParam, out var tid) || !await ProductTenants.ServesAsync(db, app, tid, clock.GetUtcNow(), bid.AdminCenterResource, ct))
                {
                    return Fail(Errors.UnauthorizedClient, "The product does not serve this organisation (no live subscription of its product).");
                }

                served = tid;
                servedRoles = productRead ? [AdminCenter.ReadRole] : [];
            }

            // Contract 1.34 (B-29): an application blocked by the organisation it would act in gets no token of its own there either.
            if (await BlockedApps.IsBlockedAsync(db, app.Id, served ?? app.TenantId, ct))
            {
                return Fail(Errors.AccessDenied, BlockedApps.Description);
            }

            var appPrincipal = TokenClaims.ForApplication(app, scopes, resource,
                tenantAppRoles ?? (served is null ? await directoryClaims.RolesForApplicationAsync(app, resource, ct) : servedRoles),
                served);
            appPrincipal.SetAccessTokenLifetime((await lifetimes.ForAsync(served ?? app.TenantId, resource, ct)).Access);
            // docs/00 D90: an application acting as itself shows in the sign-in logs of the organisation it acts in.
            await signIn.LogTokenIssuedAsync(null, served ?? app.TenantId, app.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(),
                Request.Headers.UserAgent.ToString(), SignInKind.Application, ct);
            return SignIn(appPrincipal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsTokenExchangeGrantType())
        {
            return await ExchangeAsync(request, app, ct);
        }

        return Fail(Errors.UnsupportedGrantType, "The grant type is not supported.");
    }

    /// <summary>
    /// Token Exchange (RFC 8693, docs/05 9): product A, authenticated as its own application, trades a user's access token
    /// issued for A for one for product B, along an exchange rule. Same user, tenant, session and amr; act names A; the
    /// lifetime never passes the original's; a revoked user or session gets nothing.
    /// </summary>
    private async Task<IActionResult> ExchangeAsync(OpenIddictRequest request, ClientApplication app, CancellationToken ct)
    {
        if (app.Kind != ApplicationKind.Confidential || app.ResourceId is not { } fromResourceId)
        {
            return Fail(Errors.UnauthorizedClient, "Only a product's own application exchanges tokens.");
        }

        if (request.SubjectTokenType != TokenTypeIdentifiers.AccessToken || !string.IsNullOrEmpty(request.ActorToken))
        {
            return Fail(Errors.InvalidRequest, "Exchange a user's access token (no actor token).");
        }

        var subject = (await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        var source = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().FirstAsync(r => r.Id == fromResourceId, ct);
        if (subject is null || !subject.GetAudiences().Contains(source.Identifier, StringComparer.Ordinal) || subject.GetClaim(TokenClaims.IdentityType) != "user" ||
            !Guid.TryParse(subject.GetClaim(Claims.Subject), out var userId) || !Guid.TryParse(subject.GetClaim(TokenClaims.Session), out var sessionId))
        {
            return Fail(Errors.InvalidGrant, "The subject token is not a user's access token for this product.");
        }

        var scopes = request.GetScopes().ToList();
        if (scopes.Any(s => ApplicationRegistry.OidcScopes.Contains(s, StringComparer.Ordinal)))
        {
            return Fail(Errors.InvalidScope, "Only the target resource's scopes can be exchanged.");
        }

        // Contract 1.26 (BlueChat R2, docs/00 D62): a tab API (api://…) that pre-authorized this product.
        if (request.GetResources() is [var asked] && TabApis.IsTabResource(asked))
        {
            return await TabExchangeAsync(app, fromResourceId, subject, userId, sessionId, scopes, asked, ct);
        }

        var (target, targetError) = await ValidateTargetAsync(scopes, request.GetResources(), ct);
        if (targetError is not null)
        {
            return targetError;
        }

        var targetId = target is null ? (Guid?)null
            : await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == target && r.DeletedAt == null).Select(r => (Guid?)r.Id).FirstOrDefaultAsync(ct);
        var allowed = new HashSet<string>(targetId is { } tid ? await exchangeRules.AllowedAsync(fromResourceId, tid, ct) : [], StringComparer.Ordinal);
        // Contract 1.26 (BlueChat R1, docs/00 D61): every Blue product invites guests for its person without a platform rule — the scope
        // carries only what the organisation's guest invitation policy already lets that person do.
        if (app.FirstParty && target == HttpContext.RequestServices.GetRequiredService<BlueID.Infrastructure.Configuration.BidSettings>().Issuer +
            Application.Seeding.OAuthSeeder.DirectoryResourceSuffix)
        {
            allowed.Add(GuestsInviteScope);
        }

        // Contract 1.38 (BlueAdmin B-31, docs/00 D79): every Blue product shows its member the organisation's custom launcher tiles.
        if (AdminCenter.LauncherAllowed(app, target, HttpContext.RequestServices.GetRequiredService<BlueID.Infrastructure.Configuration.BidSettings>()))
        {
            allowed.Add(AdminCenter.LauncherScope);
        }

        if (target is not null)
        {
            allowed.UnionWith(await AdminCenter.ExchangeScopesAsync(db, app, subject.GetClaim(Claims.ClientId) ?? subject.GetPresenters().FirstOrDefault(), target,
                HttpContext.RequestServices.GetRequiredService<BlueID.Infrastructure.Configuration.BidSettings>(), ct));
        }

        if (allowed.Count == 0)
        {
            return Fail(Errors.InvalidTarget, "No exchange rule allows this product to call that resource.");
        }

        if (scopes.Count == 0)
        {
            scopes = [.. allowed];
        }
        else if (scopes.Any(s => !allowed.Contains(s)))
        {
            return Fail(Errors.InvalidScope, "The exchange rule does not allow these scopes.");
        }

        // The same checks as every redemption: live session, active user and tenant (lesson 8).
        if (await sessions.LoadValidAsync(userId, sessionId, ct) is not { } loaded)
        {
            return Fail(Errors.InvalidGrant, "The user's session is no longer valid.");
        }

        var (session, user, _, _) = loaded;

        if (!await Application.Access.PartnerAccess.MayOpenAsync(db, user, app, AdminCenterResource, ct))
        {
            return Fail(Errors.InvalidGrant, Application.Access.PartnerAccess.RefusedDescription);
        }

        // Contract 1.38 (B-31): the launcher tiles are the organisation's own; its guests have none.
        if (user.AccountType is AccountType.Guest or AccountType.Partner && scopes.Contains(AdminCenter.LauncherScope, StringComparer.Ordinal))
        {
            return Fail(Errors.InvalidGrant, "Guests have no app launcher of the organisation.");
        }

        // Contract 1.34 (B-29): the calling application blocked by the person's organisation exchanges nothing for them.
        if (await BlockedApps.IsBlockedAsync(db, app.Id, user.TenantId, ct))
        {
            await signIn.LogAppBlockedAsync(user, app.ClientId, target, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), ct);
            return Fail(Errors.AccessDenied, BlockedApps.Description);
        }

        // Conditional access (BUG-089), as at refresh: for the calling product and for the product's own applications whose token is asked
        // for — a policy on BlueChat is not stepped around by asking BlueMail to exchange. No interaction here: sign in again.
        var targetClients = await (from a in db.ClientApplications.IgnoreQueryFilters()
                                   join r in db.ApiResources.IgnoreQueryFilters() on a.ResourceId equals r.Id
                                   where r.Identifier == target && a.DeletedAt == null && r.DeletedAt == null
                                   select a.ClientId).ToListAsync(ct);
        foreach (var clientId in targetClients.Prepend(app.ClientId).Distinct(StringComparer.Ordinal))
        {
            var decision = await access.EvaluateAsync(new Application.Access.AccessContext(user, clientId, HttpContext.Connection.RemoteIpAddress?.ToString(),
                subject.GetClaim(TokenClaims.ClientType) ?? Application.Access.ClientTypes.Browser, TokenClaims.AmrOf(session), session.CreatedAt), ct,
                riskWithoutPolicies: false);
            if (!decision.Satisfied)
            {
                await signIn.LogPolicyBlockAsync(user, clientId, target, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                    decision, ct);
                return Fail(Errors.InvalidGrant, "A conditional access policy of the organisation requires signing in again.");
            }
        }

        var expires = subject.GetExpirationDate() ?? DateTimeOffset.MinValue;
        // Never beyond the subject token or 15 minutes (docs/05 9), shorter still when the tenant or the target resource says so (5.4).
        var lifetime = new[] { expires - clock.GetUtcNow(), TimeSpan.FromMinutes(15), (await lifetimes.ForAsync(user.TenantId, target, ct)).Access }.Min();
        if (lifetime <= TimeSpan.Zero)
        {
            return Fail(Errors.InvalidGrant, "The subject token has expired.");
        }

        var principal = TokenClaims.ForUser(user, new TokenClaims.SessionFacts(session.Id, session.CreatedAt, TokenClaims.AmrOf(session)), scopes, target,
            await directoryClaims.ForUserAsync(user, target, ct));
        ManagedDevices.Copy(subject, principal);
        return await ExchangedAsync(principal, app, session, lifetime, ct);
    }

    private const string GuestsInviteScope = "directory.guests.invite";

    /// <summary>The exchanged token: act names the calling product (and a support session's operator before it), access token only.</summary>
    private async Task<IActionResult> ExchangedAsync(System.Security.Claims.ClaimsPrincipal principal, ClientApplication app, Session session, TimeSpan lifetime,
        CancellationToken ct)
    {
        var actor = new Dictionary<string, object>
        {
            ["sub"] = app.Id.ToString("D"),
            ["client_id"] = app.ClientId,
        };
        if (session.SupportGrantId is { } supportGrant)
        {
            // The user's session is a support session (docs/00 D41): the operator stays visible as the prior actor (RFC 8693 4.1).
            var operatorId = await db.SupportGrants.IgnoreQueryFilters().Where(g => g.Id == supportGrant).Select(g => g.OperatorId).FirstAsync(ct);
            actor["act"] = new Dictionary<string, object> { ["sub"] = operatorId.ToString("D"), ["bid_support"] = true };
        }

        principal.SetClaim(TokenClaims.Actor, System.Text.Json.JsonSerializer.SerializeToElement(actor));
        // ForUser assigned destinations before act existed.
        principal.SetDestinations(c => c.Type == TokenClaims.Actor ? [Destinations.AccessToken] : c.GetDestinations());
        principal.SetAccessTokenLifetime(lifetime);
        return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    /// Contract 1.26 (BlueChat R2, docs/00 D62): a Blue product's application trades its person's token for one of a tab API — an application
    /// of the person's organisation (or one it added) that exposes <c>api://{clientId}</c> and pre-authorized the product. No consent asked
    /// (the organisation's administrator declared it), same session, user and amr, act = the product, access token only, at most 15 minutes and
    /// never beyond the subject token. Every check of a sign-in to that application applies: available to the organisation, assignment,
    /// conditional access (for it and for the product).
    /// </summary>
    private async Task<IActionResult> TabExchangeAsync(ClientApplication app, Guid fromResourceId, System.Security.Claims.ClaimsPrincipal subject, Guid userId,
        Guid sessionId, IReadOnlyList<string> scopes, string resource, CancellationToken ct)
    {
        if (scopes.Count > 0)
        {
            return Fail(Errors.InvalidScope, "A tab API has one scope, access_as_user: send no scope.");
        }

        if (await TabApis.FindAsync(db, resource, ct) is not { } tab || !TabApis.PreAuthorized(tab).Contains(fromResourceId))
        {
            return Fail(Errors.InvalidTarget, "No application exposes this API for this product (pre-authorization).");
        }

        if (await sessions.LoadValidAsync(userId, sessionId, ct) is not { } loaded)
        {
            return Fail(Errors.InvalidGrant, "The user's session is no longer valid.");
        }

        var (session, user, _, _) = loaded;
        // A tab API belongs to an application of the organisation, not to the admin center.
        if (user.AccountType == AccountType.Partner || !await AvailableToTenantAsync(tab, user.TenantId, ct))
        {
            return Fail(Errors.InvalidGrant, "The person's organisation does not use this application.");
        }

        // Contract 1.34 (B-29): no token for the API of an application the person's organisation blocked.
        if (await BlockedApps.IsBlockedAsync(db, tab.Id, user.TenantId, ct))
        {
            await signIn.LogAppBlockedAsync(user, tab.ClientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(), ct);
            return Fail(Errors.AccessDenied, BlockedApps.Description);
        }

        if (tab.AssignmentRequired && !await appAccess.AllowedAsync(tab.Id, true, user.Id, ct))
        {
            return Fail(Errors.InvalidGrant, "The person is not assigned to this application.");
        }

        foreach (var clientId in new[] { app.ClientId, tab.ClientId })
        {
            var decision = await access.EvaluateAsync(new Application.Access.AccessContext(user, clientId, HttpContext.Connection.RemoteIpAddress?.ToString(),
                subject.GetClaim(TokenClaims.ClientType) ?? Application.Access.ClientTypes.Browser, TokenClaims.AmrOf(session), session.CreatedAt), ct,
                riskWithoutPolicies: false);
            if (!decision.Satisfied)
            {
                await signIn.LogPolicyBlockAsync(user, clientId, resource, HttpContext.Connection.RemoteIpAddress?.ToString(), Request.Headers.UserAgent.ToString(),
                    decision, ct);
                return Fail(Errors.InvalidGrant, "A conditional access policy of the organisation requires signing in again.");
            }
        }

        var expires = subject.GetExpirationDate() ?? DateTimeOffset.MinValue;
        var lifetime = new[] { expires - clock.GetUtcNow(), TimeSpan.FromMinutes(15), (await lifetimes.ForAsync(user.TenantId, null, ct)).Access }.Min();
        if (lifetime <= TimeSpan.Zero)
        {
            return Fail(Errors.InvalidGrant, "The subject token has expired.");
        }

        // Contract 1.42 (docs/00 D112): the roles the organisation gave the person (or their groups) on its own API.
        var apiRoles = await TabApis.RolesForUserAsync(db, HttpContext.RequestServices.GetRequiredService<Application.Directory.GroupGraph>(), tab, user, ct);
        var principal = TokenClaims.ForUser(user, new TokenClaims.SessionFacts(session.Id, session.CreatedAt, TokenClaims.AmrOf(session)), [TabApis.Scope], resource,
            (await directoryClaims.ForUserAsync(user, null, ct)) with { Roles = apiRoles });
        ManagedDevices.Copy(subject, principal);
        return await ExchangedAsync(principal, app, session, lifetime, ct);
    }

    [HttpGet("~/connect/userinfo")]
    [HttpPost("~/connect/userinfo")]
    [Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
    public async Task<IActionResult> UserInfo(CancellationToken ct)
    {
        var token = User;
        if (!Guid.TryParse(token.GetClaim(Claims.Subject), out var userId) || !Guid.TryParse(token.GetClaim(TokenClaims.Session), out var sessionId))
        {
            return Challenge(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null || !(await sessions.ValidateAsync(userId, sessionId, user.SecurityStamp, ct)).IsValid)
        {
            return Challenge(new AuthenticationProperties(new Dictionary<string, string?>
            {
                [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidToken,
                [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The session is no longer valid.",
            }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        var scopes = token.GetScopes().ToHashSet(StringComparer.Ordinal);
        var claims = new Dictionary<string, object>(StringComparer.Ordinal) { [Claims.Subject] = user.Id.ToString("D"), [TokenClaims.Tenant] = user.TenantId.ToString("D") };
        if (scopes.Contains(Scopes.Profile))
        {
            claims[Claims.Name] = user.DisplayName;
            claims[Claims.PreferredUsername] = user.UserPrincipalName;
            AddIf(claims, Claims.GivenName, user.GivenName);
            AddIf(claims, Claims.FamilyName, user.FamilyName);
            claims[Claims.UpdatedAt] = user.UpdatedAt.ToUnixTimeSeconds();
        }

        if (scopes.Contains(Scopes.Profile) || scopes.Contains("bid.locale"))
        {
            AddIf(claims, Claims.Locale, user.Locale);
            AddIf(claims, Claims.Zoneinfo, user.TimeZone);
            AddIf(claims, TokenClaims.HourCycle, user.HourCycle);
        }

        if (scopes.Contains(Scopes.Email) && user.Mail is not null)
        {
            claims[Claims.Email] = user.Mail;
            claims[Claims.EmailVerified] = true;
        }

        return Ok(claims);
    }

    [AllowAnonymous]
    [HttpGet("~/connect/logout")]
    [HttpPost("~/connect/logout")]
    public async Task<IActionResult> Logout(CancellationToken ct)
    {

        // OpenIddict has checked post_logout_redirect_uri (exact match against some client). Only a valid id_token_hint
        // tells which client asks; without one (missing, modified, expired) the person stays on BlueID's signed-out page
        // and is never sent to a URI an attacker chose (BUG-016).
        var request = HttpContext.GetOpenIddictServerRequest();
        var hint = (await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        // BUG-107: a request without a valid id_token_hint may come from any site (a top-level GET carries the Lax cookie): it ends
        // nothing; the BlueID page asks the person, who signs out there (anti-forgery checked POST).
        if (hint?.GetClaim(Claims.Subject) is not { } hinted)
        {
            return Redirect("/logout");
        }

        var cookie = await HttpContext.AuthenticateAsync(SessionCookie.Scheme);
        // BUG-119: someone else's id_token (the attacker's own) asks nothing of this person: the page asks them instead.
        if (cookie.Succeeded && cookie.Principal!.FindFirstValue(BidClaims.Subject) != hinted &&
            !BrowserAccounts.Read(HttpContext).Any(a => a.UserId.ToString("D") == hinted))
        {
            return Redirect("/logout");
        }

        var ended = new List<Guid>();
        if (cookie.Succeeded && Guid.TryParse(cookie.Principal!.FindFirstValue(BidClaims.Session), out var sid))
        {
            ended.Add(sid);
        }

        ended.AddRange(BrowserAccounts.Read(HttpContext).Select(a => a.SessionId));
        foreach (var id in ended)
        {
            await sessions.EndAsync(id, "signed_out", ct);
        }

        BrowserAccounts.Write(HttpContext, []);
        await HttpContext.SignOutAsync(SessionCookie.Scheme);
        // Without a hint OpenIddict still hands back an empty principal: only a subject counts.
        var back = hint?.GetClaim(Claims.Subject) is null || string.IsNullOrEmpty(request?.PostLogoutRedirectUri) ? null : request.PostLogoutRedirectUri;
        // SAML applications and the customer SAML IdP of these sessions are logged out first (docs/00 D51); the walk then ends where OpenIddict
        // would have sent the person: the post_logout_redirect_uri it already checked, with the client's state.
        var samlLogout = HttpContext.RequestServices.GetRequiredService<Application.Federation.SamlSingleLogout>();
        var steps = await samlLogout.StepsAsync(ended, exceptApp: null, exceptProvider: null, ct);
        if (steps.Count > 0)
        {
            var end = back is null ? "/logout"
                : string.IsNullOrEmpty(request!.State) ? back
                : back + (back.Contains('?', StringComparison.Ordinal) ? "&" : "?") + "state=" + Uri.EscapeDataString(request.State);
            return await HttpContext.RequestServices.GetRequiredService<Services.SamlLogoutChain>().StartAsync(HttpContext, steps,
                new Application.Federation.SamlLogoutEnd("redirect", Guid.Empty, Guid.Empty, null, null, end), ct);
        }

        if (back is null)
        {
            return Redirect("/logout");
        }

        return SignOut(new AuthenticationProperties { RedirectUri = "/logout" }, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    /// <summary>
    /// <summary>
    /// Contract 1.23 (B-04, BUG-126): the admin center's refresh into one Blue product's resource — only when its sign-in holds admin.read or
    /// admin.readwrite; the token gets the sign-in's OIDC scopes and that product's admin scope, nothing else. Null: not such a request.
    /// </summary>
    private async Task<(string Resource, IReadOnlyList<string> Scopes)?> AdminCenterTargetAsync(ClientApplication app, IReadOnlyCollection<string> grantScopes,
        IReadOnlyList<string> askedResources, IReadOnlyList<string> askedScopes, CancellationToken ct)
    {
        var bid = HttpContext.RequestServices.GetRequiredService<BlueID.Infrastructure.Configuration.BidSettings>();
        if (askedResources.Count != 1 || !grantScopes.Any(s => AdminCenter.DirectoryScopes.Contains(s, StringComparer.Ordinal)) ||
            !await AdminCenter.IsApplicationAsync(db, app, bid.AdminCenterResource, ct))
        {
            return null;
        }

        var config = HttpContext.RequestServices.GetRequiredService<IConfiguration>();
        var target = askedResources[0];
        var adminScope = AdminCenter.ProductScopes.Where(p => config[p.Key] is { Length: > 0 } id && id == target).Select(p => p.Value).FirstOrDefault();
        if (adminScope is null || askedScopes.Any(s => s != adminScope && !grantScopes.Contains(s, StringComparer.Ordinal)) ||
            askedScopes.Any(s => s != adminScope && !ApplicationRegistry.OidcScopes.Contains(s, StringComparer.Ordinal)))
        {
            return null;
        }

        return (target, [.. grantScopes.Where(s => ApplicationRegistry.OidcScopes.Contains(s, StringComparer.Ordinal)), adminScope]);
    }

    /// docs/05 3.2: at most one resource; scopes other than OIDC ones all belong to it; resource scopes without a resource
    /// are refused (invalid_target), scopes of another resource too (invalid_scope).
    /// </summary>
    private async Task<(string? Resource, IActionResult? Error)> ValidateTargetAsync(IEnumerable<string> scopes, IEnumerable<string> resources, CancellationToken ct)
    {
        var (resource, error) = await targets.ValidateAsync(scopes, resources, ct);
        return error is null ? (resource, null) : (null, Fail(error.Error, error.Description));
    }

    private async Task<bool> UseOnceAsync(string kind, string value, DateTimeOffset expiresAt, CancellationToken ct) =>
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ({kind}, {value}, {expiresAt})
            ON CONFLICT (kind, value) DO NOTHING
            """, ct) == 1;

    private async Task<HashSet<string>> GrantedScopesAsync(ClientApplication app, User user, CancellationToken ct)
    {
        var rows = await db.Consents.IgnoreQueryFilters()
            .Where(c => c.ApplicationId == app.Id && c.TenantId == user.TenantId && c.RevokedAt == null && c.DeletedAt == null && (c.UserId == null || c.UserId == user.Id))
            .Select(c => c.Scopes).ToListAsync(ct);
        return rows.SelectMany(s => System.Text.Json.JsonSerializer.Deserialize<string[]>(s) ?? []).ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>docs/00 D23: public clients redirecting outside http(s) (native apps, loopback) count as mobile/desktop.</summary>
    private static string ClientTypeOf(ClientApplication app, OpenIddictRequest request) =>
        app.Kind == ApplicationKind.Public && (request.RedirectUri is not { } r || !r.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                                               Application.OAuth.LoopbackRedirects.IsLoopback(r, out _))
            ? Application.Access.ClientTypes.MobileDesktop
            : Application.Access.ClientTypes.Browser;

    private string? AdminCenterResource =>
        HttpContext.RequestServices.GetRequiredService<BlueID.Infrastructure.Configuration.BidSettings>().AdminCenterResource;

    private string LoginUrl(OpenIddictRequest request, string? policyAcr = null)
    {
        var marker = Reauth.Protect(clock.GetUtcNow().UtcTicks.ToString(System.Globalization.CultureInfo.InvariantCulture), clock.GetUtcNow().AddMinutes(10));
        var back = AuthorizeUrlWithout(PromptValues.Login, ReauthMarker) + "&" + ReauthMarker + "=" + Uri.EscapeDataString(marker);
        var url = "/login?ReturnUrl=" + Uri.EscapeDataString(back);
        if (!string.IsNullOrEmpty(request.LoginHint))
        {
            url += "&login_hint=" + Uri.EscapeDataString(request.LoginHint);
        }

        if (!string.IsNullOrEmpty(request.UiLocales))
        {
            url += "&ui_locales=" + Uri.EscapeDataString(request.UiLocales.Split(' ')[0]);
        }

        var asked = RequestedAcr(request) is { } acr ? (acr == TokenClaims.AcrPhishingResistant ? "phr" : acr == TokenClaims.AcrMultiFactor ? "mfa" : null) : null;
        if (Application.Auth.SignInService.Stronger(asked, policyAcr) is { } level)
        {
            url += "&acr=" + level;
        }

        return url;
    }

    /// <summary>
    /// The parts of the OIDC "claims" request parameter BlueID honours (docs/05 5.3, 7.6): access_token.nbf (re-challenge
    /// after a revocation) and access_token.xms_cc containing "cp1" (the client handles re-challenges). Anything else is
    /// ignored, as OIDC Core 5.5 allows; malformed JSON is ignored too.
    /// </summary>
    private static (long? Nbf, bool Cp1) ClaimsRequest(OpenIddictRequest request)
    {
        var raw = (string?)request.GetParameter(Parameters.Claims);
        if (string.IsNullOrEmpty(raw) || raw.Length > 4096)
        {
            return (null, false);
        }

        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(raw);
            if (!doc.RootElement.TryGetProperty("access_token", out var at) || at.ValueKind != System.Text.Json.JsonValueKind.Object)
            {
                return (null, false);
            }

            long? nbf = null;
            if (at.TryGetProperty("nbf", out var n) && n.ValueKind == System.Text.Json.JsonValueKind.Object && n.TryGetProperty("value", out var v))
            {
                nbf = v.ValueKind == System.Text.Json.JsonValueKind.Number && v.TryGetInt64(out var i) ? i
                    : v.ValueKind == System.Text.Json.JsonValueKind.String && long.TryParse(v.GetString(), System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture, out var j) ? j : null;
            }

            var cp1 = at.TryGetProperty("xms_cc", out var cc) && cc.ValueKind == System.Text.Json.JsonValueKind.Object && cc.TryGetProperty("values", out var vals) &&
                      vals.ValueKind == System.Text.Json.JsonValueKind.Array && vals.EnumerateArray().Any(x => x.ValueKind == System.Text.Json.JsonValueKind.String && x.GetString() == "cp1");
            return (nbf, cp1);
        }
        catch (System.Text.Json.JsonException)
        {
            return (null, false);
        }
    }

    /// <summary>
    /// The level asked for: acr_values are "in order of preference" (OIDC Core 3.1.2.1), so the first BlueID value counts
    /// (unknown values are skipped). 1fa first = any session will do (null).
    /// </summary>
    private static string? RequestedAcr(OpenIddictRequest request)
    {
        var first = (request.AcrValues ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault(v => v is TokenClaims.AcrSingleFactor or TokenClaims.AcrMultiFactor or TokenClaims.AcrPhishingResistant);
        return first == TokenClaims.AcrSingleFactor ? null : first;
    }

    public const string TenantParameter = "bid_tenant";

    /// <summary>A tenant id, or one of its verified domains (null when unknown: the parameter is then only a hint and ignored).</summary>
    private async Task<Guid?> TenantOfAsync(string value, CancellationToken ct)
    {
        if (Guid.TryParse(value, out var id))
        {
            return await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == id && t.DeletedAt == null, ct) ? id : null;
        }

        return Infrastructure.Text.Identifiers.TryNormalizeDomain(value, out var domain)
            ? await db.Domains.IgnoreQueryFilters().Where(d => d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null).Select(d => (Guid?)d.TenantId).FirstOrDefaultAsync(ct)
            : null;
    }

    private const string SelectAccount = "select_account";
    private const string SelectedMarker = "bid_sa";
    private const string ConsentedMarker = "bid_ca";

    /// <summary>The consent page; a pushed request does not show its scopes in the URL, so they go along (the page records only what it shows).</summary>
    private string ConsentUrl(OpenIddictRequest request) =>
        "/consent?ReturnUrl=" + Uri.EscapeDataString(AuthorizeUrlWithout(PromptValues.Consent, ConsentedMarker) + "&" + ConsentedMarker + "=1") +
        (Request.Query.ContainsKey(Parameters.RequestUri) ? "&Scope=" + Uri.EscapeDataString(request.Scope ?? "") : "");

    /// <summary>
    /// The authorize request as a local URL without the given prompt value. What was already done (signed in again, account chosen, consent asked) stays in
    /// it: a pushed request (PAR) keeps its prompt and max_age for good, so without the markers the person would be asked for ever (BUG-218).
    /// </summary>
    private string AuthorizeUrlWithout(string prompt, string? marker = null)
    {
        var pairs = (Request.HasFormContentType ? Request.Form.Select(f => (f.Key, f.Value.ToString())) : Request.Query.Select(q => (q.Key, q.Value.ToString())))
            .Where(p => p.Key != DeniedMarker && p.Key != marker)
            .Select(p => p.Key == Parameters.Prompt ? (p.Key, string.Join(' ', p.Item2.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(v => v != prompt))) : p)
            .Where(p => !(p.Key == Parameters.Prompt && p.Item2.Length == 0))
            .Select(p => new KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues>(p.Key, p.Item2));
        return "/connect/authorize" + QueryString.Create(pairs);
    }

    private static string? RequestObjectResponseMode(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2 || parts[1].Length > 16_384)
        {
            return null;
        }

        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(parts[1]));
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty(Parameters.ResponseMode, out var m) && m.GetString() is ResponseModes.FormPost or ResponseModes.Query
                ? m.GetString()
                : null;
        }
        catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or ArgumentException)
        {
            return null;
        }
    }

    private DateTimeOffset? ReauthTime(string marker)
    {
        if (string.IsNullOrEmpty(marker))
        {
            return null;
        }

        try
        {
            return long.TryParse(Reauth.Unprotect(marker), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var ticks)
                ? new DateTimeOffset(ticks, TimeSpan.Zero)
                : null;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    private ForbidResult Fail(string error, string description) =>
        Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        }), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    private static void AddIf(Dictionary<string, object> claims, string name, string? value)
    {
        if (value is not null)
        {
            claims[name] = value;
        }
    }
}
