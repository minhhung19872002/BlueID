using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// A refresh token presented a second time (docs/05 4, docs/00 D15): OpenIddict refuses it and revokes the chain in its
/// own ValidateTokenEntry step; this handler runs just before and also ends the BlueID session that chain came from,
/// which raises user.sessions_revoked (reason refresh_token_reuse) to every product and back-channel logout. Parallel
/// reuse is caught in OidcController with the same effect. The request goes on to be refused as before.
/// </summary>
public sealed class RefreshReuseEvents(BlueIdDbContext db, IDirectoryWriter writer) : IOpenIddictServerHandler<ValidateTokenContext>
{
    public async ValueTask HandleAsync(ValidateTokenContext context)
    {
        if (context.EndpointType != OpenIddictServerEndpointType.Token || context.Request?.IsRefreshTokenGrantType() != true ||
            context.Principal is not { } principal || principal.GetTokenId() is not { } tokenId)
        {
            return;
        }

        if (!await db.UsedTokens.AsNoTracking().AnyAsync(u => u.Kind == "refresh" && u.Value == tokenId, context.CancellationToken))
        {
            return;
        }

        await EndSessionAsync(db, writer, principal.GetClaim(TokenClaims.Session), principal.GetClaim(OpenIddictConstants.Claims.Subject), context.CancellationToken);
    }

    /// <summary>Ends the session behind a reused refresh token (idempotent: an already ended session raises nothing).</summary>
    public static async Task EndSessionAsync(BlueIdDbContext db, IDirectoryWriter writer, string? sid, string? sub, CancellationToken ct)
    {
        if (!Guid.TryParse(sid, out var sessionId) || !Guid.TryParse(sub, out var userId))
        {
            return;
        }

        var tenantId = await db.Users.IgnoreQueryFilters().Where(u => u.Id == userId).Select(u => (Guid?)u.TenantId).FirstOrDefaultAsync(ct);
        if (tenantId is { } t)
        {
            await writer.RevokeSessionsAsync(t, userId, [sessionId], "refresh_token_reuse", Actor.System, ct);
        }
    }
}
