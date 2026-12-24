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
/// <param name="Jti">The SET's unique id: the same event delivered again has the same <paramref name="Jti"/>.</param>
/// <param name="Type">The event type without prefix or version, for example <c>user.disabled</c> (docs/05 7.2); ignore types you do not know.</param>
/// <param name="Version">The event version (<c>…:v1</c> → 1).</param>
/// <param name="SubjectType"><c>user</c>, <c>group</c>, <c>tenant</c>, <c>org_unit</c>… (<c>bid_subject_type</c>).</param>
/// <param name="SubjectId">The subject's id (<c>sub</c> of a user, group id, tenant id…).</param>
/// <param name="TenantId">The tenant (<c>tid</c>).</param>
/// <param name="Seq">The subject's sequence number (<c>bid_seq</c>): grows by subject; a handler sees each subject's events in this order.</param>
/// <param name="Toe">Time of event: when it happened at BlueID (revocations compare token <c>iat</c> with it).</param>
/// <param name="Txn">Events of one BlueID transaction share it (several changes in one operation); null when alone.</param>
/// <param name="Payload">The event's fields (docs/05 7.2); new fields may appear in a MINOR version — ignore what you do not know.</param>
public sealed record BlueIdEvent(
    string Jti, string Type, int Version, string SubjectType, string SubjectId, string TenantId, long Seq, DateTimeOffset Toe, string? Txn, JsonElement Payload);

/// <summary>
/// The product's reaction to events (create a mailbox on <c>user.license_changed</c>, close IMAP on <c>user.disabled</c>…). Register
/// any number (<c>services.AddScoped&lt;IBlueIdEventHandler, MyHandler&gt;()</c>); docs/11 "Tham chiếu gói" lists what is guaranteed.
/// </summary>
/// <remarks>
/// Guaranteed: called only with verified events; the revocation of the event (docs/05 7.5) is already recorded when it is called; one
/// event at a time per process, a subject's events in <see cref="BlueIdEvent.Seq"/> order; each event in a new dependency-injection
/// scope; all handlers in registration order. If a handler throws, the event is not marked as handled: the push answers 500 (the poll
/// does not acknowledge it) and BlueID delivers it again, so every handler — also those that had succeeded — runs again: handlers must
/// be idempotent. Not guaranteed: exactly once; order across subjects; that an event older than one already handled for the same
/// subject reaches the handler (it is dropped).
/// </remarks>
public interface IBlueIdEventHandler
{
    /// <summary>Reacts to one event. Throw to have it delivered again; return to have it marked as handled.</summary>
    Task HandleAsync(BlueIdEvent e, CancellationToken ct);
}

/// <summary>
/// Deduplication by jti (at least 7 days) and the last <c>bid_seq</c> handled per subject (docs/05 7.1). In memory by default (one
/// process); a product with several processes registers a shared one before <c>AddBlueId</c> (docs/11 "Tham chiếu gói": PostgreSQL,
/// Valkey).
/// </summary>
/// <remarks>
/// The processor calls <see cref="SeenAsync"/> and <see cref="LastSeqAsync"/> before the handlers and <see cref="MarkAsync"/> after
/// them, holding a lock of its own process only: two processes may handle the same event at once — handlers stay idempotent.
/// </remarks>
public interface IBlueIdEventStore
{
    /// <summary>True when <paramref name="jti"/> was marked (and is still kept: at least 7 days).</summary>
    Task<bool> SeenAsync(string jti, CancellationToken ct);

    /// <summary>The highest <c>bid_seq</c> marked for the subject; 0 when none.</summary>
    Task<long> LastSeqAsync(string subjectType, string subjectId, CancellationToken ct);

    /// <summary>Records the event as handled: its jti, and the subject's last seq raised to <paramref name="seq"/> (never lowered).</summary>
    Task MarkAsync(string jti, string subjectType, string subjectId, long seq, CancellationToken ct);
}

/// <summary>The default <see cref="IBlueIdEventStore"/>: memory of this process only (lost at restart: events seen again are handled again).</summary>
public sealed class InMemoryEventStore(TimeProvider clock) : IBlueIdEventStore
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _jtis = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> _seqs = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task<bool> SeenAsync(string jti, CancellationToken ct) => Task.FromResult(_jtis.ContainsKey(jti));

    /// <inheritdoc />
    public Task<long> LastSeqAsync(string subjectType, string subjectId, CancellationToken ct) =>
        Task.FromResult(_seqs.TryGetValue(subjectType + ":" + subjectId, out var s) ? s : 0);

    /// <inheritdoc />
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
/// <param name="Err"><c>invalid_request</c>, <c>invalid_issuer</c>, <c>invalid_audience</c>, <c>invalid_key</c>, <c>authentication_failed</c>.</param>
/// <param name="Description">Why, for the log (BlueID records it with the failed delivery).</param>
public sealed record SetRefusal(string Err, string Description);

/// <summary>
/// Verifies a SET (signature from BlueID's JWKS, typ secevent+jwt, exact issuer, aud = this resource, one event),
/// drops duplicates (jti) and stale events (bid_seq), applies revocations (docs/05 7.5), then calls the product's
/// handlers. A handler failure is not marked as handled, so BlueID delivers the event again. Used by
/// <see cref="BlueIdEndpointExtensions.MapBlueIdEvents"/> and <see cref="BlueIdEventPoller"/>; call it yourself only for SETs that
/// reach you another way.
/// </summary>
public sealed class BlueIdEventProcessor(IOptions<BlueIdOptions> options, ConfigurationManager<OpenIdConnectConfiguration> config, IBlueIdEventStore store,
    IBlueIdRevocations revocations, IServiceScopeFactory scopes, ILogger<BlueIdEventProcessor> log) : IDisposable
{
    private const string Prefix = "urn:blueid:event:";
    private readonly SemaphoreSlim _order = new(1, 1);

    /// <summary>Releases the ordering lock.</summary>
    public void Dispose() => _order.Dispose();

    /// <summary>
    /// Null = accepted (handled now, or a duplicate / older event already covered); otherwise why it was refused for good (do not
    /// retry). A handler's exception propagates: the event stays unhandled and BlueID delivers it again.
    /// </summary>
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

/// <summary>The push receiver of security events.</summary>
public static class BlueIdEndpointExtensions
{
    /// <summary>
    /// The push receiver (RFC 8935, docs/05 7.3) at <paramref name="pattern"/>: 202 when accepted or a duplicate, 400 with
    /// <c>{ "err", "description" }</c> when refused for good (wrong bearer — checked in fixed time when
    /// <see cref="BlueIdOptions.EventBearerToken"/> is set —, wrong content type, bad SET); 500 when a handler threw (BlueID retries).
    /// Anonymous by design: the SET's signature is the authentication.
    /// </summary>
    public static IEndpointConventionBuilder MapBlueIdEvents(this IEndpointRouteBuilder app, string pattern = "/blueid/events") =>
        app.MapPost(pattern, async (HttpContext http, BlueIdEventProcessor processor, IOptions<BlueIdOptions> options, ILogger<BlueIdEventProcessor> log) =>
        {
            // Empty is "not set": compose and .NET configuration pass an unset variable as "" (BUG-182).
            if (options.Value.EventBearerToken is { Length: > 0 } expected &&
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
            SetRefusal? refusal;
            try
            {
                refusal = await processor.ProcessAsync(set.Trim(), http.RequestAborted);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !http.RequestAborted.IsCancellationRequested)
            {
                // A handler failed (a timeout of its own included): 500 whatever the host's error handling is, so BlueID delivers the event again (docs/11).
                log.LogError(ex, "A BlueID event handler failed; BlueID will deliver the event again");
                return Results.StatusCode(StatusCodes.Status500InternalServerError);
            }

            return refusal is null ? Results.StatusCode(StatusCodes.Status202Accepted)
                : Results.Json(new { err = refusal.Err, description = refusal.Description }, statusCode: StatusCodes.Status400BadRequest);
        }).DisableAntiforgery().AllowAnonymous();
}

/// <summary>
/// Polling fallback (RFC 8936, docs/05 7.4) when <see cref="BlueIdOptions.PollEvents"/> is on: long polls, hands each SET to
/// <see cref="BlueIdEventProcessor"/>, acknowledges accepted ones and reports refused ones in the next poll. Same guarantees as pushes:
/// an event whose handler fails holds back only later events of the same subject and comes again after 5 seconds; on an error of the
/// poll itself (timeouts included) it waits 5 seconds and polls again, never ending the host.
/// </summary>
public sealed class BlueIdEventPoller(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http,
    BlueIdEventProcessor processor, ILogger<BlueIdEventPoller> log) : BackgroundService
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(5);
    // Events of the last page whose handlers failed: asked for on top of the usual page, so that they never crowd out newer ones.
    private int _held;

    /// <summary>Polls until the host stops (does nothing when <see cref="BlueIdOptions.PollEvents"/> is off).</summary>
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
                (ack, errs) = await PollOnceAsync(ack, errs, _held > 0, stoppingToken);
                if (_held > 0)
                {
                    await Task.Delay(RetryAfter, stoppingToken);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                // A timed out request is an OperationCanceledException too: letting it out would stop the whole host.
                log.LogWarning(ex, "BlueID event poll failed");
                await Task.Delay(RetryAfter, stoppingToken);
            }
        }
    }

    /// <summary>
    /// One poll: sends the acknowledgements and errors of the previous one, processes what comes back, returns the next ones. An event whose
    /// handler failed is in neither list (BlueID serves it again), nor are the later events of its subject.
    /// </summary>
    public async Task<(List<string> Ack, Dictionary<string, object> Errs)> PollOnceAsync(List<string> ack, Dictionary<string, object> errs, bool returnImmediately,
        CancellationToken ct)
    {
        var o = options.Value;
        var token = await tokens.GetAsync(o.IssuerWithSlash + "directory", "events.poll", ct);
        using var client = http.CreateClient(BlueIdDefaults.HttpClient);
        client.Timeout = TimeSpan.FromSeconds(45);
        using var req = new HttpRequestMessage(HttpMethod.Post, o.IssuerWithSlash + "events/v1/poll")
        {
            Content = JsonContent(new { ack, setErrs = errs, maxEvents = Math.Min(1000, 100 + _held), returnImmediately }),
        };
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        using var res = await client.SendAsync(req, ct);
        res.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        var nextAck = new List<string>();
        var nextErrs = new Dictionary<string, object>();
        var failedSubjects = new HashSet<string>(StringComparer.Ordinal);
        var held = 0;
        foreach (var p in doc.RootElement.GetProperty("sets").EnumerateObject())
        {
            var set = p.Value.GetString()!;
            var subject = SubjectOf(set);
            if (subject is not null && failedSubjects.Contains(subject))
            {
                // Handling a later event first would make the failed one count as covered (bid_seq) and lose it.
                held++;
                continue;
            }

            SetRefusal? refusal;
            try
            {
                refusal = await processor.ProcessAsync(set, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                log.LogError(ex, "A BlueID event handler failed for {Jti}; the event comes again", p.Name);
                held++;
                if (subject is not null)
                {
                    failedSubjects.Add(subject);
                }

                continue;
            }

            if (refusal is null)
            {
                nextAck.Add(p.Name);
            }
            else
            {
                nextErrs[p.Name] = new { err = refusal.Err, description = refusal.Description };
            }
        }

        _held = held;
        return (nextAck, nextErrs);
    }

    /// <summary>The subject a SET names, for ordering only: nothing is trusted before the processor has verified it.</summary>
    private static string? SubjectOf(string set)
    {
        try
        {
            var jwt = new JsonWebToken(set);
            return jwt.GetPayloadValue<string>("bid_subject_type") + " " + jwt.GetClaim("sub_id").Value;
        }
        catch (Exception e) when (e is ArgumentException or SecurityTokenException or JsonException or FormatException)
        {
            return null;
        }
    }

    private static StringContent JsonContent(object body) =>
        new(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json");
}
