using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.AspNetCore;

/// <summary>One BlueID security event (docs/05 7.1), already verified, deduplicated and in subject order.</summary>
public sealed record BlueIdEvent(
    string Jti, string Type, int Version, string SubjectType, string SubjectId, string TenantId, long Seq, DateTimeOffset Toe, string? Txn, JsonElement Payload);

/// <summary>The product's reaction to events (create a mailbox on user.license_changed, close IMAP on user.disabled…).</summary>
public interface IBlueIdEventHandler
{
    Task HandleAsync(BlueIdEvent e, CancellationToken ct);
}

/// <summary>Deduplication by jti (7 days) and the last bid_seq handled per subject (docs/05 7.1). In memory by default.</summary>
public interface IBlueIdEventStore
{
    Task<bool> SeenAsync(string jti, CancellationToken ct);

    Task<long> LastSeqAsync(string subjectType, string subjectId, CancellationToken ct);

    Task MarkAsync(string jti, string subjectType, string subjectId, long seq, CancellationToken ct);
}

public sealed class InMemoryEventStore(TimeProvider clock) : IBlueIdEventStore
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _jtis = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> _seqs = new(StringComparer.Ordinal);

    public Task<bool> SeenAsync(string jti, CancellationToken ct) => Task.FromResult(_jtis.ContainsKey(jti));

    public Task<long> LastSeqAsync(string subjectType, string subjectId, CancellationToken ct) =>
        Task.FromResult(_seqs.TryGetValue(subjectType + ":" + subjectId, out var s) ? s : 0);

    public Task MarkAsync(string jti, string subjectType, string subjectId, long seq, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        _jtis[jti] = now;
        _seqs.AddOrUpdate(subjectType + ":" + subjectId, seq, (_, old) => Math.Max(old, seq));
        foreach (var (k, v) in _jtis)
        {
            if (v < now.AddDays(-7))
            {
                _jtis.TryRemove(k, out _);
            }
        }

        return Task.CompletedTask;
    }
}

/// <summary>RFC 8935 2.3 error of a refused SET.</summary>
public sealed record SetRefusal(string Err, string Description);

/// <summary>
/// Verifies a SET (signature from BlueID's JWKS, typ secevent+jwt, exact issuer, aud = this resource, one event),
/// drops duplicates (jti) and stale events (bid_seq), applies revocations (docs/05 7.5), then calls the product's
/// handlers. A handler failure is not marked as handled, so BlueID delivers the event again.
/// </summary>
public sealed class BlueIdEventProcessor(IOptions<BlueIdOptions> options, ConfigurationManager<OpenIdConnectConfiguration> config, IBlueIdEventStore store,
    IBlueIdRevocations revocations, IServiceScopeFactory scopes, ILogger<BlueIdEventProcessor> log) : IDisposable
{
    private const string Prefix = "urn:blueid:event:";
    private readonly SemaphoreSlim _order = new(1, 1);

    public void Dispose() => _order.Dispose();

    /// <summary>Null = accepted (also when it was a duplicate); otherwise why it was refused.</summary>
    public async Task<SetRefusal?> ProcessAsync(string set, CancellationToken ct)
    {
        var o = options.Value;
        var meta = await config.GetConfigurationAsync(ct);
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(set, new TokenValidationParameters
        {
            ValidIssuer = o.IssuerWithSlash,
            ValidAudience = o.Resource,
            IssuerSigningKeys = meta.SigningKeys,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
            ValidTypes = ["secevent+jwt"],
            // RFC 8417: no exp; the token is a statement of fact, replay is stopped by jti.
            ValidateLifetime = false,
            RequireExpirationTime = false,
        });
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
        {
            if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                // A key BlueID published since the last refresh: look again once.
                config.RequestRefresh();
            }

            var err = result.Exception switch
            {
                SecurityTokenInvalidIssuerException => "invalid_issuer",
                SecurityTokenInvalidAudienceException => "invalid_audience",
                SecurityTokenSignatureKeyNotFoundException or SecurityTokenInvalidSignatureException => "invalid_key",
                _ => "invalid_request",
            };
            return new SetRefusal(err, result.Exception?.Message ?? "invalid SET");
        }

        BlueIdEvent e;
        try
        {
            e = Parse(jwt);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or KeyNotFoundException or InvalidOperationException or ArgumentException)
        {
            return new SetRefusal("invalid_request", "malformed SET: " + ex.Message);
        }

        // One event at a time per receiver: order within a subject is BlueID's promise and ours to keep.
        await _order.WaitAsync(ct);
        try
        {
            if (await store.SeenAsync(e.Jti, ct) || e.Seq <= await store.LastSeqAsync(e.SubjectType, e.SubjectId, ct))
            {
                return null;
            }

            await ApplyRevocationAsync(e, ct);
            await using (var scope = scopes.CreateAsyncScope())
            {
                foreach (var handler in scope.ServiceProvider.GetServices<IBlueIdEventHandler>())
                {
                    await handler.HandleAsync(e, ct);
                }
            }

            await store.MarkAsync(e.Jti, e.SubjectType, e.SubjectId, e.Seq, ct);
            log.LogInformation("BlueID event {Type} for {SubjectType} {SubjectId} (seq {Seq})", e.Type, e.SubjectType, e.SubjectId, e.Seq);
            return null;
        }
        finally
        {
            _order.Release();
        }
    }

    private async Task ApplyRevocationAsync(BlueIdEvent e, CancellationToken ct)
    {
        string? Str(string name) => e.Payload.ValueKind == JsonValueKind.Object && e.Payload.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        switch (e.Type)
        {
            case "user.disabled":
                await revocations.RevokeUserAsync(e.TenantId, e.SubjectId, e.Toe, "user_disabled", ct);
                break;
            case "user.deleted":
                await revocations.RevokeUserAsync(e.TenantId, e.SubjectId, e.Toe, "user_deleted", ct);
                break;
            case "user.credentials_changed" when Str("kind") == "password":
                await revocations.RevokeUserAsync(e.TenantId, e.SubjectId, e.Toe, "password_changed", ct);
                break;
            case "user.sessions_revoked":
                if (e.Payload.TryGetProperty("sessionIds", out var ids) && ids.ValueKind == JsonValueKind.Array)
                {
                    await revocations.RevokeSessionsAsync(ids.EnumerateArray().Select(x => x.GetString()!).ToList(), e.Toe, "sessions_revoked", ct);
                }
                else
                {
                    await revocations.RevokeUserAsync(e.TenantId, e.SubjectId, e.Toe, "sessions_revoked", ct);
                }

                break;
            case "tenant.suspended":
                await revocations.SuspendTenantAsync(e.TenantId, e.Toe, ct);
                break;
            case "tenant.resumed":
                await revocations.ResumeTenantAsync(e.TenantId, ct);
                break;
            case "tenant.deleted":
                // docs/05 7.5 (1.18): every token of the tenant is refused for good; no tenant.resumed follows (BUG-101).
                await revocations.SuspendTenantAsync(e.TenantId, e.Toe, ct);
                break;
        }
    }

    private static BlueIdEvent Parse(JsonWebToken jwt)
    {
        using var events = JsonDocument.Parse(jwt.GetClaim("events").Value);
        var only = events.RootElement.EnumerateObject().ToList();
        if (only.Count != 1 || !only[0].Name.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new FormatException("exactly one BlueID event expected");
        }

        // urn:blueid:event:user.disabled:v1
        var rest = only[0].Name[Prefix.Length..];
        var colon = rest.LastIndexOf(":v", StringComparison.Ordinal);
        // Name and version checked before use: an odd name was an overflow or a range error out of here (found by fuzzing).
        if (colon <= 0 || !int.TryParse(rest.AsSpan(colon + 2), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,
                out var version) || version < 1)
        {
            throw new FormatException("event type must be urn:blueid:event:<type>:v<version>");
        }

        using var subId = JsonDocument.Parse(jwt.GetClaim("sub_id").Value);
        var subject = subId.RootElement.GetProperty("id").GetString();
        if (string.IsNullOrEmpty(subject))
        {
            throw new FormatException("sub_id.id missing");
        }

        return new BlueIdEvent(
            jwt.Id,
            rest[..colon],
            version,
            jwt.GetPayloadValue<string>("bid_subject_type"),
            subject,
            jwt.GetPayloadValue<string>("tid"),
            jwt.GetPayloadValue<long>("bid_seq"),
            DateTimeOffset.FromUnixTimeSeconds(jwt.GetPayloadValue<long>("toe")),
            jwt.TryGetPayloadValue<string>("txn", out var txn) ? txn : null,
            only[0].Value.Clone());
    }
}

public static class BlueIdEndpointExtensions
{
    /// <summary>The push receiver (RFC 8935): 202 when accepted or a duplicate, 400 with "err" when refused.</summary>
    public static IEndpointConventionBuilder MapBlueIdEvents(this IEndpointRouteBuilder app, string pattern = "/blueid/events") =>
        app.MapPost(pattern, async (HttpContext http, BlueIdEventProcessor processor, IOptions<BlueIdOptions> options) =>
        {
            if (options.Value.EventBearerToken is { } expected &&
                !(http.Request.Headers.Authorization.ToString() is { } auth && auth.StartsWith("Bearer ", StringComparison.Ordinal) && Fixed.Equal(auth[7..], expected)))
            {
                return Results.Json(new { err = "authentication_failed", description = "bearer token required" }, statusCode: StatusCodes.Status400BadRequest);
            }

            if (!string.Equals(http.Request.ContentType?.Split(';')[0].Trim(), "application/secevent+jwt", StringComparison.OrdinalIgnoreCase))
            {
                return Results.Json(new { err = "invalid_request", description = "Content-Type must be application/secevent+jwt" }, statusCode: StatusCodes.Status400BadRequest);
            }

            using var reader = new StreamReader(http.Request.Body);
            var set = await reader.ReadToEndAsync(http.RequestAborted);
            var refusal = await processor.ProcessAsync(set.Trim(), http.RequestAborted);
            return refusal is null ? Results.StatusCode(StatusCodes.Status202Accepted)
                : Results.Json(new { err = refusal.Err, description = refusal.Description }, statusCode: StatusCodes.Status400BadRequest);
        }).DisableAntiforgery().AllowAnonymous();
}

/// <summary>Polling fallback (RFC 8936, docs/05 7.4) when <see cref="BlueIdOptions.PollEvents"/> is on: long polls and acknowledges.</summary>
public sealed class BlueIdEventPoller(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http,
    BlueIdEventProcessor processor, ILogger<BlueIdEventPoller> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.PollEvents)
        {
            return;
        }

        var ack = new List<string>();
        var errs = new Dictionary<string, object>();
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                (ack, errs) = await PollOnceAsync(ack, errs, false, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.LogWarning(ex, "BlueID event poll failed");
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
        }
    }

    /// <summary>One poll: sends the acknowledgements of the previous one, processes what comes back.</summary>
    public async Task<(List<string> Ack, Dictionary<string, object> Errs)> PollOnceAsync(List<string> ack, Dictionary<string, object> errs, bool returnImmediately,
        CancellationToken ct)
    {
        var o = options.Value;
        var token = await tokens.GetAsync(o.IssuerWithSlash + "directory", "events.poll", ct);
        using var client = http.CreateClient(BlueIdDefaults.HttpClient);
        client.Timeout = TimeSpan.FromSeconds(45);
        using var req = new HttpRequestMessage(HttpMethod.Post, o.IssuerWithSlash + "events/v1/poll")
        {
            Content = JsonContent(new { ack, setErrs = errs, maxEvents = 100, returnImmediately }),
        };
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        using var res = await client.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        var nextAck = new List<string>();
        var nextErrs = new Dictionary<string, object>();
        foreach (var p in doc.RootElement.GetProperty("sets").EnumerateObject())
        {
            var refusal = await processor.ProcessAsync(p.Value.GetString()!, ct);
            if (refusal is null)
            {
                nextAck.Add(p.Name);
            }
            else
            {
                nextErrs[p.Name] = new { err = refusal.Err, description = refusal.Description };
            }
        }

        return (nextAck, nextErrs);
    }

    private static StringContent JsonContent(object body) =>
        new(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json");
}
