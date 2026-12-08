using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace BlueID.Application.OAuth;

/// <summary>
/// After a consent is withdrawn, the application's refresh tokens and authorizations for the people it covered stop at
/// once (a withdrawn consent that keeps working is not withdrawn: lesson 4). Access tokens end at their expiry (15 min);
/// products also hear app.consent_revoked.
/// </summary>
public sealed class ConsentTokens(BlueIdDbContext db, IOpenIddictApplicationManager apps, IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens)
{
    public Task RevokeAsync(Consent consent, CancellationToken ct) => RevokeAsync(consent.ApplicationId, consent.TenantId, consent.UserId, ct);

    /// <summary>
    /// Contract 1.34 (B-29): an application blocked in a tenant loses the refresh tokens and authorizations of everyone of that tenant at once
    /// (its access tokens end at their expiry); the consents themselves stay.
    /// </summary>
    public Task RevokeTenantAsync(Guid applicationId, Guid tenantId, CancellationToken ct) => RevokeAsync(applicationId, tenantId, null, ct);

    private async Task RevokeAsync(Guid applicationId, Guid tenantId, Guid? userId, CancellationToken ct)
    {
        var clientId = await db.ClientApplications.IgnoreQueryFilters().Where(a => a.Id == applicationId).Select(a => a.ClientId).FirstAsync(ct);
        if (await apps.FindByClientIdAsync(clientId, ct) is not { } app || await apps.GetIdAsync(app, ct) is not { } appId)
        {
            return;
        }

        var subjects = userId is { } one
            ? new HashSet<string>(StringComparer.Ordinal) { one.ToString("D") }
            : (await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenantId).Select(u => u.Id).ToListAsync(ct)).Select(id => id.ToString("D"))
                .ToHashSet(StringComparer.Ordinal);
        await foreach (var authorization in authorizations.FindByApplicationIdAsync(appId, ct))
        {
            if (await authorizations.GetSubjectAsync(authorization, ct) is { } subject && subjects.Contains(subject) &&
                await authorizations.GetIdAsync(authorization, ct) is { } authorizationId)
            {
                await tokens.RevokeByAuthorizationIdAsync(authorizationId, ct);
                await authorizations.TryRevokeAsync(authorization, ct);
            }
        }
    }
}
