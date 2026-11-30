using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Provisioning;

/// <summary>A password check handed to an agent (what the agent receives).</summary>
public sealed record PassThroughTask(Guid Id, string UserName, string? ExternalId, string Jwe);

/// <summary>
/// Pass-through authentication (PROMPT 6.10, docs/00 D25). BlueID never opens a connection into the customer network:
/// the agent long-polls BlueID over HTTPS for checks. The password travels as a JWE (RSA-OAEP, A256CBC-HS512) to the
/// agent's own key, bound to the request id and the person; the ciphertext is erased the moment the agent claims it.
/// No agent online or no answer in time → the sign-in fails (it never falls back to a stored password).
/// </summary>
public sealed class PassThrough(BlueIdDbContext db, TimeProvider clock)
{
    public static readonly TimeSpan AnswerWithin = TimeSpan.FromSeconds(12);
    /// <summary>An agent that has not called for this long is not online.</summary>
    public static readonly TimeSpan Online = TimeSpan.FromMinutes(2);

    /// <summary>The agent that checks this tenant's LDAP_SYNC passwords, if one is online.</summary>
    public async Task<ProvisioningClient?> AgentForAsync(Guid tenantId, CancellationToken ct)
    {
        var since = clock.GetUtcNow() - Online;
        return await db.ProvisioningClients.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.TenantId == tenantId && c.Kind == ProvisioningKind.Agent && c.PassThrough && c.Enabled && c.DeletedAt == null &&
                        c.PublicKeyJwk != null && c.LastUsedAt > since)
            .OrderByDescending(c => c.LastUsedAt).FirstOrDefaultAsync(ct);
    }

    /// <summary>Whether the tenant's LDAP_SYNC passwords are checked by an agent at all (online or not).</summary>
    public async Task<bool> ConfiguredAsync(Guid tenantId, CancellationToken ct) =>
        await db.ProvisioningClients.IgnoreQueryFilters().AnyAsync(c => c.TenantId == tenantId && c.Kind == ProvisioningKind.Agent && c.PassThrough && c.Enabled &&
                                                                         c.DeletedAt == null, ct);

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, double> AnswerMs = new();

    /// <summary>
    /// How long this tenant's agent usually takes to answer (moving average on this node), for padding the sign-ins that do not wait for
    /// it (BUG-118); null until it answered once.
    /// </summary>
    public static TimeSpan? TypicalAnswer(Guid tenantId) => AnswerMs.TryGetValue(tenantId, out var ms) ? TimeSpan.FromMilliseconds(ms) : null;

    private static void RecordAnswer(Guid tenantId, TimeSpan took) =>
        AnswerMs.AddOrUpdate(tenantId, took.TotalMilliseconds, (_, old) => old * 0.8 + took.TotalMilliseconds * 0.2);

    /// <summary>true/false = the agent's answer; null = nobody answered (unavailable).</summary>
    public async Task<bool?> VerifyAsync(User user, string password, CancellationToken ct)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var agent = await AgentForAsync(user.TenantId, ct);
        if (agent is null)
        {
            return null;
        }

        var now = clock.GetUtcNow();
        var request = new PassThroughRequest { TenantId = user.TenantId, UserId = user.Id, ClaimedBy = agent.Id, ExpiresAt = now + AnswerWithin };
        request.Ciphertext = System.Text.Encoding.UTF8.GetBytes(Encrypt(agent.PublicKeyJwk!, request.Id, user.UserPrincipalName, password));
        db.PassThroughRequests.Add(request);
        await db.SaveChangesAsync(ct);
        db.Entry(request).State = EntityState.Detached;

        var deadline = now + AnswerWithin;
        try
        {
            while (clock.GetUtcNow() < deadline)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(150), ct);
                var state = await db.PassThroughRequests.IgnoreQueryFilters().Where(r => r.Id == request.Id).Select(r => r.State).FirstAsync(ct);
                if (state is PassThroughState.Valid or PassThroughState.Invalid)
                {
                    RecordAnswer(user.TenantId, System.Diagnostics.Stopwatch.GetElapsedTime(started));
                    return state == PassThroughState.Valid;
                }

                if (state == PassThroughState.Failed)
                {
                    return null;
                }
            }

            return null;
        }
        finally
        {
            // However the wait ends — no answer, or the browser gone (cancelled) — an unclaimed or unanswered request is closed and its
            // encrypted password erased (docs/00 D25, BUG-080). Not cancellable: the erase must happen.
            await db.PassThroughRequests.IgnoreQueryFilters()
                .Where(r => r.Id == request.Id && (r.State == PassThroughState.Pending || r.State == PassThroughState.Claimed))
                .ExecuteUpdateAsync(r => r.SetProperty(x => x.State, PassThroughState.Failed).SetProperty(x => x.Ciphertext, (byte[]?)null), CancellationToken.None);
        }
    }

    public static string Encrypt(string publicJwk, Guid requestId, string userName, string password)
    {
        var key = new JsonWebKey(publicJwk);
        var payload = JsonSerializer.Serialize(new Dictionary<string, object> { ["rid"] = requestId.ToString(), ["upn"] = userName, ["pwd"] = password });
        return new JsonWebTokenHandler().EncryptToken(payload, new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512));
    }

    /// <summary>The next check for this agent, claimed atomically (its ciphertext erased in the same transaction); null = none.</summary>
    public async Task<PassThroughTask?> ClaimAsync(Guid tenantId, Guid agentId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var row = await db.PassThroughRequests.FromSql($"""
                SELECT * FROM provisioning.pass_through_requests
                WHERE tenant_id = {tenantId} AND claimed_by = {agentId} AND state = 'PENDING' AND expires_at > {now} AND deleted_at IS NULL
                ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED
                """).IgnoreQueryFilters().FirstOrDefaultAsync(ct);
        if (row?.Ciphertext is not { } ciphertext)
        {
            await tx.RollbackAsync(ct);
            return null;
        }

        row.State = PassThroughState.Claimed;
        row.Ciphertext = null;
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        db.Entry(row).State = EntityState.Detached;
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == row.UserId).Select(u => new { u.UserPrincipalName, u.ExternalId }).FirstAsync(ct);
        return new PassThroughTask(row.Id, user.UserPrincipalName, user.ExternalId, System.Text.Encoding.UTF8.GetString(ciphertext));
    }

    /// <summary>Records the agent's answer for a check it claimed; false when there is no such open check.</summary>
    public async Task<bool> AnswerAsync(Guid tenantId, Guid agentId, Guid requestId, PassThroughState result, CancellationToken ct) =>
        await db.PassThroughRequests.IgnoreQueryFilters()
            .Where(r => r.Id == requestId && r.TenantId == tenantId && r.ClaimedBy == agentId && r.State == PassThroughState.Claimed && r.ExpiresAt > clock.GetUtcNow())
            .ExecuteUpdateAsync(r => r.SetProperty(x => x.State, result).SetProperty(x => x.UpdatedAt, clock.GetUtcNow()), ct) == 1;
}
