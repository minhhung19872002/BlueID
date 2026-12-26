using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace BlueID.Application.OAuth;

/// <summary>
/// Feeds OpenIddict's signing and encryption credentials from the key ring. OpenIddict reads its options through
/// IOptionsMonitor, so when the key ring changes (rotation on any node) the options are rebuilt: new tokens are signed with
/// the new ACTIVE key and JWKS lists the new set, with no restart (lesson 5).
/// </summary>
public sealed class KeyRingServerOptions(KeyRing ring, MasterKey master)
    : IConfigureOptions<OpenIddictServerOptions>, IOptionsChangeTokenSource<OpenIddictServerOptions>
{
    public string Name => Options.DefaultName;

    public IChangeToken GetChangeToken() => ring.GetChangeToken();

    public void Configure(OpenIddictServerOptions options)
    {
        // ACTIVE first (it signs), then NEXT and RETIRING (published in JWKS, accepted when validating).
        foreach (var key in ring.Keys)
        {
            options.SigningCredentials.Add(new SigningCredentials(key.Key, key.Algorithm == "ES256" ? SecurityAlgorithms.EcdsaSha256 : SecurityAlgorithms.RsaSha256));
        }

        // Authorization codes, refresh tokens and other server-only tokens are encrypted with a key derived from the master key.
        options.EncryptionCredentials.Add(new EncryptingCredentials(
            new SymmetricSecurityKey(master.Derive("openiddict-encryption", 32)) { KeyId = "enc-1" },
            SecurityAlgorithms.Aes256KW, SecurityAlgorithms.Aes256CbcHmacSha512));
    }
}

/// <summary>Reloads the key ring on every node and runs the scheduled rotation (one node at a time, advisory lock).</summary>
public sealed class KeyRingRefresher(KeyRing ring, Microsoft.Extensions.DependencyInjection.IServiceScopeFactory scopes, ILogger<KeyRingRefresher> log)
    : BackgroundService
{
    /// <summary>
    /// Token rows are kept this long after they were created: longer than any token can live — a refresh token at most
    /// <see cref="TokenLifetimes.MaxRefreshDays"/> days (tenant policy, docs/05 5.4) and never beyond 90 days from the sign-in —
    /// so a redeemed refresh token is still there for reuse detection (whole chain revoked) until it has expired anyway (BUG-052).
    /// </summary>
    public static readonly TimeSpan TokenRowsKept = TimeSpan.FromDays(TokenLifetimes.MaxRefreshDays + 1);

    /// <summary>Ended (revoked or expired) browser sessions stay this long — visible in "my sessions" and to investigations — then go.</summary>
    public static readonly TimeSpan EndedSessionsKept = TimeSpan.FromDays(30);

    /// <summary>
    /// Change log and events (docs/00 D149): longer than a delta token lives (<see cref="Directory.DirectoryQueries.DeltaTokenLifetime"/>, plus as much
    /// again for a round in progress) and than an event can still be delivered or polled.
    /// </summary>
    public static readonly TimeSpan ChangesKept = Directory.DirectoryQueries.DeltaTokenLifetime * 2;

    /// <summary>Finished mail, and mailed links and sign-up requests after they expired: they hold addresses, also of people who never got an account.</summary>
    public static readonly TimeSpan MailKept = TimeSpan.FromDays(30);

    /// <summary>
    /// Hourly housekeeping (docs/00 D27): single-use records whose token has expired, token rows older than
    /// <see cref="TokenRowsKept"/> that are expired, redeemed, revoked or belong to an invalid authorization, and ad-hoc
    /// authorizations left without tokens (OpenIddict's own pruning; permanent authorizations — consents — stay). Without it
    /// oauth.tokens grows by two rows per refresh, forever.
    /// </summary>
    public static async Task HousekeepingAsync(IServiceProvider services, CancellationToken ct)
    {
        var db = services.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>();
        await db.UsedTokens.Where(u => u.ExpiresAt < DateTimeOffset.UtcNow).ExecuteDeleteAsync(ct);
        // Guessing counters idle for a day and not locking anything (BUG-119: unknown names create them too).
        var idle = DateTimeOffset.UtcNow.AddDays(-1);
        await db.Lockouts.IgnoreQueryFilters().Where(l => l.UpdatedAt < idle && (l.Until == null || l.Until < DateTimeOffset.UtcNow)).ExecuteDeleteAsync(ct);
        // Pass-through requests past their answer time (a node that stopped mid-wait): never leave an encrypted password behind (BUG-080).
        await db.PassThroughRequests.IgnoreQueryFilters().Where(r => r.ExpiresAt < DateTimeOffset.UtcNow && r.Ciphertext != null)
            .ExecuteUpdateAsync(r => r.SetProperty(x => x.State, Domain.PassThroughState.Failed).SetProperty(x => x.Ciphertext, (byte[]?)null), ct);
        var before = DateTimeOffset.UtcNow - TokenRowsKept;
        await services.GetRequiredService<OpenIddict.Abstractions.IOpenIddictTokenManager>().PruneAsync(before, ct);
        await services.GetRequiredService<OpenIddict.Abstractions.IOpenIddictAuthorizationManager>().PruneAsync(before, ct);
        // PROMPT (worker: "dọn phiên"): sessions that ended long ago, with the rows kept per session (clients that used it, finished
        // back-channel logout deliveries, SAML Single Logout records). Nothing can use them any more: SessionService refuses ended and
        // expired sessions.
        var sessionsBefore = DateTimeOffset.UtcNow - EndedSessionsKept;
        await db.Database.ExecuteSqlAsync($"""
            WITH gone AS (
                DELETE FROM auth.sessions WHERE revoked_at < {sessionsBefore} OR expires_at < {sessionsBefore} RETURNING id),
            clients AS (
                DELETE FROM auth.session_clients WHERE session_id IN (SELECT id FROM gone)),
            saml_apps AS (
                DELETE FROM apps.saml_sessions WHERE session_id IN (SELECT id FROM gone)),
            upstream AS (
                DELETE FROM auth.federated_sessions WHERE session_id IN (SELECT id FROM gone))
            DELETE FROM auth.logout_deliveries WHERE session_id IN (SELECT id FROM gone) AND status <> 'PENDING'
            """, ct);
        await ForgetOldRowsAsync(db, ct);
    }

    /// <summary>Rows nobody can use any more (BUG-180): without this they stay forever, with the personal data they hold.</summary>
    private static async Task ForgetOldRowsAsync(Infrastructure.Persistence.BlueIdDbContext db, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var changes = now - ChangesKept;
        await db.EventDeliveries.Where(d => d.CreatedAt < changes).ExecuteDeleteAsync(ct);
        // The latest tenant.suspended event says why a tenant is suspended (CancelTenantDeletionAsync): the few tenant events stay.
        await db.Outbox.IgnoreQueryFilters().Where(o => o.CreatedAt < changes && o.SubjectType != "tenant").ExecuteDeleteAsync(ct);
        await db.ChangeLog.IgnoreQueryFilters().Where(c => c.OccurredAt < changes).ExecuteDeleteAsync(ct);

        var mail = now - MailKept;
        // The last message sent tells the mail health page when mail last worked: it stays until a newer one is sent.
        var lastSent = await db.MailMessages.Where(m => m.Status == Domain.MailStatus.Sent || m.Status == Domain.MailStatus.Returned).MaxAsync(m => (long?)m.Id, ct) ?? 0;
        await db.MailMessages.Where(m => m.CreatedAt < mail && m.Status != Domain.MailStatus.Pending && m.Id != lastSent).ExecuteDeleteAsync(ct);
        await db.ExpiryNotices.IgnoreQueryFilters().Where(n => n.ExpiresAt < mail).ExecuteDeleteAsync(ct);
        await db.EmailTokens.IgnoreQueryFilters().Where(t => t.ExpiresAt < mail).ExecuteDeleteAsync(ct);
        await db.SignUpRequests.IgnoreQueryFilters().Where(r => r.ExpiresAt < mail).ExecuteDeleteAsync(ct);
        await db.PassThroughRequests.IgnoreQueryFilters().Where(r => r.ExpiresAt < now.AddDays(-1)).ExecuteDeleteAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(KeyRing.RefreshInterval);
        var lastRotationCheck = DateTimeOffset.MinValue;
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await ring.ReloadAsync(stoppingToken);
                if (DateTimeOffset.UtcNow - lastRotationCheck > TimeSpan.FromHours(1))
                {
                    lastRotationCheck = DateTimeOffset.UtcNow;
                    await ring.RotateAsync(stoppingToken);
                    await using var scope = scopes.CreateAsyncScope();
                    await HousekeepingAsync(scope.ServiceProvider, stoppingToken);
                    Monitoring.JobHealth.Ran("HOUSEKEEPING");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                // Keep the keys already loaded; the next tick tries again.
                Monitoring.JobHealth.Failed("HOUSEKEEPING", ex);
                log.LogError(ex, "Key ring refresh failed");
            }
        }
    }
}

/// <summary>
/// docs/00 D20: an application registered with ES256 gets its id tokens and access tokens signed by the active ES256
/// key; everything else stays RS256 (the first credential). Both keys are in JWKS.
/// </summary>
public sealed class PerClientSigning(KeyRing ring, ClientLookup clients) : OpenIddict.Server.IOpenIddictServerHandler<OpenIddict.Server.OpenIddictServerEvents.GenerateTokenContext>
{
    public static OpenIddict.Server.OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddict.Server.OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddict.Server.OpenIddictServerEvents.GenerateTokenContext>()
            .UseScopedHandler<PerClientSigning>()
            .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.Protection.AttachSecurityCredentials.Descriptor.Order + 1)
            .SetType(OpenIddict.Server.OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(OpenIddict.Server.OpenIddictServerEvents.GenerateTokenContext context)
    {
        if (context.TokenType is not (OpenIddict.Abstractions.OpenIddictConstants.TokenTypeIdentifiers.AccessToken or
                OpenIddict.Abstractions.OpenIddictConstants.TokenTypeIdentifiers.IdentityToken) || string.IsNullOrEmpty(context.ClientId))
        {
            return;
        }

        var alg = (await clients.ByClientIdAsync(context.ClientId, context.CancellationToken))?.TokenSigningAlgorithm;
        if (alg == "ES256")
        {
            context.SigningCredentials = new SigningCredentials(ring.ActiveOf("ES256").Key, SecurityAlgorithms.EcdsaSha256);
        }
    }
}
