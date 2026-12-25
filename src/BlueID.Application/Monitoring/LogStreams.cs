using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>
/// Log streams (docs/00 D101, docs/13 row 13g): pushes each organisation's audit and sign-in log rows to its SIEM collector over HTTPS.
/// Rows go in id order from a cursor per stream; a failed batch is retried with growing pauses and the cursor only moves after a 2xx.
/// </summary>
public sealed class LogStreamPusher(IServiceScopeFactory scopes, IHttpClientFactory http, TimeProvider clock, ILogger<LogStreamPusher> log) : BackgroundService
{
    public const string HttpClientName = "blueid-log-streams";
    public const string Purpose = "log-streams";
    public const string JsonLines = "JSON_LINES";
    public const string SplunkHec = "SPLUNK_HEC";
    public static readonly string[] Formats = [JsonLines, SplunkHec];
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);
    public const int BatchSize = 500;
    private const int BatchesPerRun = 20;
    /// <summary>
    /// Sign-in rows are written without the audit chain's lock, so a lower id can commit a moment after a higher one: only rows older than
    /// this are read, so the cursor does not step over a row still being written.
    /// </summary>
    public static readonly TimeSpan SignInSettle = TimeSpan.FromSeconds(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("LOG_STREAMS");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("LOG_STREAMS", e);
                log.LogError(e, "Log stream run failed");
            }

            await Task.Delay(Interval, clock, stoppingToken);
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        List<Guid> ids;
        var now = clock.GetUtcNow();
        await using (var scope = scopes.CreateAsyncScope())
        {
            ids = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().LogStreams.IgnoreQueryFilters()
                .Where(s => s.Enabled && s.DeletedAt == null && (s.NextAttemptAt == null || s.NextAttemptAt <= now)).Select(s => s.Id).ToListAsync(ct);
        }

        foreach (var id in ids)
        {
            // BUG-168: one stream that cannot be served never keeps the other organisations' streams waiting.
            try
            {
                await RunAsync(id, ct);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                log.LogError(e, "Log stream {Id} stopped", id);
                await RecordStoppedAsync(id, e, ct);
            }
        }
    }

    /// <summary>BUG-187: a stream that stops before it sends (its header can no longer be read, perhaps) counts as failing too.</summary>
    private async Task RecordStoppedAsync(Guid id, Exception e, CancellationToken ct)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var again = clock.GetUtcNow().AddHours(1);
            var error = $"the stream stopped ({e.GetType().Name}); saving the header value again may help";
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().LogStreams.IgnoreQueryFilters().Where(s => s.Id == id)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.LastError, error).SetProperty(x => x.FailureCount, x => x.FailureCount + 1).SetProperty(x => x.NextAttemptAt, again), ct);
        }
        catch (Exception failed) when (!ct.IsCancellationRequested)
        {
            log.LogError(failed, "The failure of log stream {Id} could not be saved", id);
        }
    }

    /// <summary>Sends what the stream has not sent yet; returns the rows delivered (0 when another node holds the stream).</summary>
    public async Task<int> RunAsync(Guid streamId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        // Several nodes run this service: one sender per stream at a time, or rows would be sent twice.
        await db.Database.OpenConnectionAsync(ct);
        var lockKey = BitConverter.ToInt64(streamId.ToByteArray(), 0) ^ 0x4C4F4753; // "LOGS"
        if (!await db.Database.SqlQuery<bool>($"SELECT pg_try_advisory_lock({lockKey}) AS \"Value\"").SingleAsync(ct))
        {
            return 0;
        }

        try
        {
            var stream = await db.LogStreams.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.Id == streamId && s.DeletedAt == null && s.Enabled, ct);
            if (stream is null)
            {
                return 0;
            }

            var header = HeaderValue(stream, scope.ServiceProvider.GetRequiredService<MasterKey>());
            var sent = 0;
            for (var batch = 0; batch < BatchesPerRun; batch++)
            {
                var (lines, auditTo, signInTo) = await NextBatchAsync(db, stream, ct);
                if (lines.Count == 0)
                {
                    break;
                }

                var error = await PostAsync(stream, header, lines, ct);
                if (error is not null)
                {
                    stream.FailureCount++;
                    stream.LastError = error;
                    // 1, 2, 4 … minutes, at most an hour; nothing is lost meanwhile (the rows stay where they are).
                    stream.NextAttemptAt = clock.GetUtcNow().AddMinutes(Math.Min(60, 1 << Math.Min(stream.FailureCount - 1, 6)));
                    await db.SaveChangesAsync(ct);
                    return sent;
                }

                stream.AuditCursor = auditTo;
                stream.SignInCursor = signInTo;
                stream.LastSentAt = clock.GetUtcNow();
                stream.LastError = null;
                stream.FailureCount = 0;
                stream.NextAttemptAt = null;
                // Never cancelled: rows that left and are not recorded would be sent again after a restart (BUG-179).
                await db.SaveChangesAsync(CancellationToken.None);
                sent += lines.Count;
            }

            return sent;
        }
        finally
        {
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock({lockKey})", CancellationToken.None);
        }
    }

    /// <summary>The next rows after the cursors, oldest first (at most <see cref="BatchSize"/>), as lines, and where the cursors end.</summary>
    private async Task<(List<string> Lines, long AuditTo, long SignInTo)> NextBatchAsync(BlueIdDbContext db, LogStream s, CancellationToken ct)
    {
        var lines = new List<(DateTimeOffset At, string Line)>();
        long auditTo = s.AuditCursor, signInTo = s.SignInCursor;
        if (s.AuditLogs)
        {
            var rows = await db.AuditLogs.IgnoreQueryFilters().AsNoTracking().Where(a => a.TenantId == s.TenantId && a.Id > s.AuditCursor).OrderBy(a => a.Id).Take(BatchSize).ToListAsync(ct);
            foreach (var a in rows)
            {
                lines.Add((a.OccurredAt, Event(s.Format, "AuditLogs", a.OccurredAt, new JsonObject
                {
                    ["id"] = a.Id,
                    ["tenantId"] = s.TenantId.ToString(),
                    ["actorId"] = a.ActorId?.ToString(),
                    ["actorName"] = a.ActorName,
                    ["ip"] = a.Ip,
                    ["userAgent"] = a.UserAgent,
                    ["action"] = a.Action,
                    ["entity"] = a.Entity,
                    ["entityId"] = a.EntityId,
                    ["result"] = a.Result.ToString().ToUpperInvariant(),
                    ["oldValue"] = Parse(a.OldValue),
                    ["newValue"] = Parse(a.NewValue),
                })));
                auditTo = a.Id;
            }
        }

        if (s.SignInLogs)
        {
            var settled = clock.GetUtcNow() - SignInSettle;
            var rows = await db.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.TenantId == s.TenantId && l.Id > s.SignInCursor && l.OccurredAt <= settled)
                .OrderBy(l => l.Id).Take(BatchSize).ToListAsync(ct);
            foreach (var l in rows)
            {
                lines.Add((l.OccurredAt, Event(s.Format, "SignInLogs", l.OccurredAt, new JsonObject
                {
                    ["id"] = l.Id,
                    ["tenantId"] = s.TenantId.ToString(),
                    ["userId"] = l.UserId?.ToString(),
                    ["clientId"] = l.ClientId,
                    ["resource"] = l.Resource,
                    ["ip"] = l.Ip,
                    ["userAgent"] = l.UserAgent,
                    ["country"] = l.Country,
                    ["result"] = l.Result.ToString().ToUpperInvariant(),
                    ["failureCode"] = l.FailureCode,
                    ["mfaUsed"] = l.MfaUsed,
                    ["kind"] = l.Kind.ToString().ToUpperInvariant(),
                    ["conditionalAccess"] = Parse(l.ConditionalAccess),
                    ["risk"] = Parse(l.Risk),
                })));
                signInTo = l.Id;
            }
        }

        return (lines.OrderBy(x => x.At).Select(x => x.Line).ToList(), auditTo, signInTo);
    }

    private static string Event(string format, string category, DateTimeOffset at, JsonObject body)
    {
        body["category"] = category;
        body["time"] = at.ToString("O");
        if (format == SplunkHec)
        {
            return new JsonObject
            {
                ["time"] = at.ToUnixTimeMilliseconds() / 1000.0,
                ["source"] = "blueid",
                ["sourcetype"] = "blueid:" + category.ToLowerInvariant(),
                ["event"] = body,
            }.ToJsonString();
        }

        return body.ToJsonString();
    }

    private static JsonNode? Parse(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(json);
        }
        catch (JsonException)
        {
            return json;
        }
    }

    private static string? HeaderValue(LogStream s, MasterKey master) =>
        s.HeaderValueCiphertext is { Length: > 0 } c ? Encoding.UTF8.GetString(master.Decrypt(Purpose, c)) : null;

    /// <summary>Null on a 2xx answer, else a short reason (status code or error kind — never the collector's answer body).</summary>
    private async Task<string?> PostAsync(LogStream s, string? header, IReadOnlyList<string> lines, CancellationToken ct)
    {
        using var client = http.CreateClient(HttpClientName);
        using var req = new HttpRequestMessage(HttpMethod.Post, s.TargetUrl);
        req.Content = new StringContent(string.Join('\n', lines) + "\n", Encoding.UTF8, s.Format == SplunkHec ? "application/json" : "application/x-ndjson");
        if (s.HeaderName is { Length: > 0 } name && header is not null)
        {
            req.Headers.TryAddWithoutValidation(name, header);
        }

        try
        {
            using var res = await client.SendAsync(req, ct);
            return res.IsSuccessStatusCode ? null : "HTTP " + (int)res.StatusCode;
        }
        catch (HttpRequestException e)
        {
            return "unreachable: " + (e.HttpRequestError == HttpRequestError.Unknown ? "error" : e.HttpRequestError.ToString());
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return "timeout";
        }
    }
}
