using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Server;
using Microsoft.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// docs/00 D16: OpenIddict accepts client_secret_post for every confidential client once the method is enabled. BlueID
/// accepts it only from applications registered with it (AllowClientSecretPost); every other application keeps
/// client_secret_basic or private_key_jwt. Applies to every endpoint that authenticates clients.
/// </summary>
public sealed class ClientSecretPostGuard(ClientLookup clients) : IOpenIddictServerHandler<ProcessAuthenticationContext>
{
    public async ValueTask HandleAsync(ProcessAuthenticationContext context)
    {
        var request = context.Request;
        if (request is null || string.IsNullOrEmpty(request.ClientSecret))
        {
            return;
        }

        var http = context.Transaction.GetHttpRequest();
        var viaHeader = http?.Headers.Authorization.ToString().StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) == true;
        if (viaHeader)
        {
            return;
        }

        var allowed = (await clients.ByClientIdAsync(request.ClientId, context.CancellationToken))?.AllowClientSecretPost == true;
        if (!allowed)
        {
            context.Reject(Errors.InvalidClient, "This application must authenticate with client_secret_basic or private_key_jwt.");
        }
    }
}

/// <summary>
/// PROMPT 6.5: client secrets have an end date. A secret presented after it (any endpoint, any method) is refused like a
/// wrong one; the administrator sees it coming in the reports and rotates it.
/// </summary>
public sealed class ClientSecretExpiry(ClientLookup clients, TimeProvider clock) : IOpenIddictServerHandler<ProcessAuthenticationContext>
{
    public async ValueTask HandleAsync(ProcessAuthenticationContext context)
    {
        if (context.Request is not { ClientSecret: { Length: > 0 } } request)
        {
            return;
        }

        var now = clock.GetUtcNow();
        if ((await clients.ByClientIdAsync(request.ClientId, context.CancellationToken))?.SecretExpiresAt is { } expires && expires <= now)
        {
            context.Reject(Errors.InvalidClient, "The client secret has expired.");
        }
    }
}

/// <summary>
/// docs/05 4 (BUG-106): a client assertion (private_key_jwt) is accepted once at every endpoint that authenticates clients — PAR, device
/// authorization, introspection, revocation — not only at the token endpoint (OidcController records it there, with the same key).
/// </summary>
public sealed class ClientAssertionOnce(BlueIdDbContext db) : IOpenIddictServerHandler<ProcessAuthenticationContext>
{
    public async ValueTask HandleAsync(ProcessAuthenticationContext context)
    {
        if (context.EndpointType == OpenIddictServerEndpointType.Token || context.Request is not { ClientAssertion: { Length: > 0 } assertion } request)
        {
            return;
        }

        Microsoft.IdentityModel.JsonWebTokens.JsonWebToken jwt;
        try
        {
            jwt = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(assertion);
        }
        catch (ArgumentException)
        {
            return; // malformed: OpenIddict refuses it
        }

        if (string.IsNullOrEmpty(jwt.Id))
        {
            context.Reject(Errors.InvalidClient, "The client assertion has no jti.");
            return;
        }

        var key = request.ClientId + ":" + jwt.Id;
        var expires = new DateTimeOffset(jwt.ValidTo == DateTime.MinValue ? DateTime.UtcNow.AddHours(1) : jwt.ValidTo, TimeSpan.Zero);
        if (await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('assertion', {key}, {expires})
                ON CONFLICT (kind, value) DO NOTHING
                """, context.CancellationToken) != 1)
        {
            context.Reject(Errors.InvalidClient, "The client assertion was already used.");
        }
    }
}

/// <summary>
/// BUG-108: introspection answers for the session behind a person's token, not only for the token: a session that ended, a person who
/// was disabled or deleted, a tenant that was suspended — the token is reported inactive (RFC 7662 active: false), as userinfo and every
/// refresh already treat it.
/// </summary>
public sealed class IntrospectionSessionCheck(Auth.SessionService sessions) : IOpenIddictServerHandler<ValidateIntrospectionRequestContext>
{
    public async ValueTask HandleAsync(ValidateIntrospectionRequestContext context)
    {
        if (context.GenericTokenPrincipal is not { } p ||
            !Guid.TryParse(p.FindFirst(Claims.Subject)?.Value, out var userId) || !Guid.TryParse(p.FindFirst(TokenClaims.Session)?.Value, out var sessionId))
        {
            return;
        }

        if (await sessions.LoadValidAsync(userId, sessionId, context.CancellationToken) is null)
        {
            context.Reject(Errors.InvalidToken, "The session behind this token has ended.");
        }
    }
}
