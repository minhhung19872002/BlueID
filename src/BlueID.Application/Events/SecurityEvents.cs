using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Events;

/// <summary>Security Event Tokens (RFC 8417) in the shape of docs/05 7.1: one event per SET, signed with the active key.</summary>
public sealed class SetFactory(KeyRing keys, BidSettings settings)
{
    public const string EventPrefix = "urn:blueid:event:";

    public string Create(EventDelivery d, OutboxEvent e, string audience)
    {
        using var payload = JsonDocument.Parse(e.Payload);
        var claims = new Dictionary<string, object>
        {
            ["jti"] = d.Jti.ToString("D"),
            ["toe"] = e.CreatedAt.ToUnixTimeSeconds(),
            ["txn"] = e.Txn.ToString("N"),
            ["sub_id"] = new Dictionary<string, object> { ["format"] = "opaque", ["id"] = e.SubjectId.ToString("D") },
            ["tid"] = e.TenantId.ToString("D"),
            ["bid_subject_type"] = e.SubjectType,
            ["bid_seq"] = e.SubjectSeq,
            ["events"] = new Dictionary<string, object> { [EventPrefix + e.EventType + ":v1"] = payload.RootElement.Clone() },
        };
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = settings.Issuer + "/",
            Audience = audience,
            IssuedAt = DateTime.UtcNow,
            TokenType = "secevent+jwt",
            SigningCredentials = new SigningCredentials(keys.Active.Key, SecurityAlgorithms.RsaSha256),
            Claims = claims,
        };
        // RFC 8417 2.2: a SET has no "exp" and no "nbf".
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }
}

/// <summary>
/// Pushes SETs (RFC 8935, docs/05 7.3): at least once, in order within each subject (a later event of a subject waits
/// for the earlier one to be delivered or failed), different subjects in parallel. 2xx = delivered; 400 = refused for
/// good; 429/5xx/timeouts retry 1 s, 2 s, 4 s … at most 10 minutes apart for 72 hours, honouring Retry-After.
/// Each resource has its own lane (BUG-130, BlueDrive R15): a product that answers slowly or not at all only delays its own
/// events, never another product's. Several nodes can run it: rows are claimed with FOR UPDATE SKIP LOCKED.
/// </summary>
public sealed class EventPusher(IServiceScopeFactory scopes, IHttpClientFactory http, SetFactory sets, TimeProvider clock, ILogger<EventPusher> log)
    : BackgroundService
{
    public const string HttpClientName = "blueid-events";
    public static readonly TimeSpan GiveUpAfter = TimeSpan.FromHours(72);
    private static readonly TimeSpan Tick = TimeSpan.FromMilliseconds(200);

    // Resources whose lane runs on this node; a lane drains its resource and then ends.
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> busy = new();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var lanes = new List<Task>();
        using var timer = new PeriodicTimer(Tick, clock);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                lanes.RemoveAll(t => t.IsCompleted);
                try
                {
                    foreach (var resource in await DueResourcesAsync(stoppingToken))
                    {
                        if (busy.TryAdd(resource, 0))
                        {
                            lanes.Add(Task.Run(() => DrainAsync(resource, stoppingToken), CancellationToken.None));
                        }
                    }
                    Monitoring.JobHealth.Ran("EVENTS");
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
                {
                    Monitoring.JobHealth.Failed("EVENTS", ex);
                    log.LogError(ex, "Security event delivery loop failed");
                }
            }
        }
        finally
        {
            await Task.WhenAll(lanes);
        }
    }

    private async Task DrainAsync(Guid resource, CancellationToken ct)
    {
        try
        {
            while (await RunOnceAsync(resource, ct) > 0)
            {
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Security event delivery to resource {Resource} failed", resource);
        }
        finally
        {
            busy.TryRemove(resource, out _);
        }
    }

    private async Task<List<Guid>> DueResourcesAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        return await db.Database.SqlQuery<Guid>($"""
            SELECT DISTINCT d.resource_id AS "Value" FROM events.deliveries d JOIN apps.resources r ON r.id = d.resource_id
            WHERE d.status = 'PENDING' AND d.next_attempt_at <= {now} AND r.event_endpoint IS NOT NULL
            """).ToListAsync(ct);
    }

    /// <summary>Claims and pushes one batch of one resource; returns how many deliveries were attempted.</summary>
    public async Task<int> RunOnceAsync(Guid resourceId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var now = clock.GetUtcNow();
        var batch = await db.EventDeliveries.FromSql($"""
            SELECT d.* FROM events.deliveries d JOIN apps.resources r ON r.id = d.resource_id
            WHERE d.resource_id = {resourceId} AND d.status = 'PENDING' AND d.next_attempt_at <= {now} AND r.event_endpoint IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM events.deliveries p
                              WHERE p.resource_id = d.resource_id AND p.subject_type = d.subject_type AND p.subject_id = d.subject_id
                                AND p.status = 'PENDING' AND p.subject_seq < d.subject_seq)
            ORDER BY d.id LIMIT 50 FOR UPDATE OF d SKIP LOCKED
            """).ToListAsync(ct);
        if (batch.Count == 0)
        {
            return 0;
        }

        var outboxIds = batch.Select(d => d.OutboxId).ToList();
        var events = await db.Outbox.AsNoTracking().Where(o => outboxIds.Contains(o.Id)).ToDictionaryAsync(o => o.Id, ct);
        var resource = await db.ApiResources.IgnoreQueryFilters().SingleAsync(r => r.Id == resourceId, ct);
        var master = scope.ServiceProvider.GetRequiredService<MasterKey>();
        var results = await Task.WhenAll(batch.Select(d => SendAsync(d, events[d.OutboxId], resource, master, ct)));
        var failed = false;
        foreach (var (d, (ok, permanent, error, retryAfter)) in batch.Zip(results))
        {
            d.Attempts++;
            if (ok)
            {
                d.Status = DeliveryStatus.Delivered;
                d.DeliveredAt = clock.GetUtcNow();
                d.LastError = null;
                continue;
            }

            d.LastError = error is { Length: > 500 } ? error[..500] : error;
            var delay = retryAfter ?? TimeSpan.FromSeconds(Math.Min(600, Math.Pow(2, Math.Min(10, d.Attempts - 1))));
            if (permanent || now + delay - d.CreatedAt > GiveUpAfter)
            {
                // Still available by polling for 7 more days (docs/05 7.3).
                d.Status = DeliveryStatus.Failed;
                failed = true;
                log.LogWarning("Security event {Jti} to {Resource} failed for good: {Error}", d.Jti, resource.Identifier, d.LastError);
            }
            else
            {
                d.NextAttemptAt = clock.GetUtcNow() + delay;
            }
        }

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        if (failed)
        {
            await scope.ServiceProvider.GetRequiredService<PlatformNotices>().EventDeliveryFailingAsync(resource, ct);
        }

        return batch.Count;
    }

    private async Task<(bool Ok, bool Permanent, string? Error, TimeSpan? RetryAfter)> SendAsync(EventDelivery d, OutboxEvent e, ApiResource r, MasterKey master,
        CancellationToken ct)
    {
        try
        {
            using var client = http.CreateClient(HttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Post, r.EventEndpoint) { Content = new StringContent(sets.Create(d, e, r.Identifier)) };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/secevent+jwt");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (EventAuth.BearerToken(r, master) is { } bearer)
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            using var res = await client.SendAsync(req, cts.Token);
            if (res.IsSuccessStatusCode)
            {
                return (true, false, null, null);
            }

            var code = (int)res.StatusCode;
            var body = await res.Content.ReadAsStringAsync(ct);
            var retryAfter = res.Headers.RetryAfter?.Delta is { } delta ? delta
                : res.Headers.RetryAfter?.Date is { } date ? date - DateTimeOffset.UtcNow : (TimeSpan?)null;
            // RFC 8935 2.3: 400 carries "err"; the receiver refused this SET, sending it again changes nothing.
            return (false, code is 400 or 401 or 403 or 404, $"HTTP {code} {(body.Length > 200 ? body[..200] : body)}", retryAfter);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException)
        {
            if (ct.IsCancellationRequested)
            {
                throw;
            }

            return (false, false, ex.GetType().Name + ": " + ex.Message, null);
        }
    }
}

/// <summary>eventAuth of a resource: { "type": "bearer", "token": base64(AES-GCM under purpose "event-auth") } or none.</summary>
public static class EventAuth
{
    public const string Purpose = "event-auth";

    public static string? BearerToken(ApiResource r, MasterKey master)
    {
        using var doc = JsonDocument.Parse(r.EventAuth);
        return doc.RootElement.TryGetProperty("type", out var t) && t.GetString() == "bearer" && doc.RootElement.TryGetProperty("token", out var token)
            ? System.Text.Encoding.UTF8.GetString(master.Decrypt(Purpose, Convert.FromBase64String(token.GetString()!)))
            : null;
    }

    public static string Bearer(string token, MasterKey master) =>
        JsonSerializer.Serialize(new { type = "bearer", token = Convert.ToBase64String(master.Encrypt(Purpose, System.Text.Encoding.UTF8.GetBytes(token))) });
}

/// <summary>
/// Polling (RFC 8936, docs/05 7.4) for the resource of the calling client: acknowledges, records errors, returns what
/// is pending (and failed pushes for 7 more days), long-polling up to 30 seconds when there is nothing.
/// </summary>
public sealed class EventPoll(IServiceScopeFactory scopes, SetFactory sets, TimeProvider clock)
{
    public static readonly TimeSpan MaxWait = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan KeepFailed = TimeSpan.FromDays(7);

    public sealed record Request(IReadOnlyList<string>? Ack, Dictionary<string, SetError>? SetErrs, int? MaxEvents, bool? ReturnImmediately);

    public sealed record SetError(string? Err, string? Description);

    public sealed record Response(Dictionary<string, string> Sets, bool MoreAvailable);

    public async Task<Response> PollAsync(Guid resourceId, Request r, CancellationToken ct)
    {
        var max = Math.Clamp(r.MaxEvents ?? 100, 0, 1000);
        await using (var scope = scopes.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var now = clock.GetUtcNow();
            var acks = (r.Ack ?? []).Select(a => Guid.TryParse(a, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToList();
            if (acks.Count > 0)
            {
                await db.EventDeliveries.Where(d => d.ResourceId == resourceId && acks.Contains(d.Jti) && d.Status != DeliveryStatus.Delivered)
                    .ExecuteUpdateAsync(d => d.SetProperty(x => x.Status, DeliveryStatus.Delivered).SetProperty(x => x.DeliveredAt, now), ct);
            }

            foreach (var (jti, err) in r.SetErrs ?? [])
            {
                if (Guid.TryParse(jti, out var g))
                {
                    var text = $"poll {err.Err}: {err.Description}";
                    await db.EventDeliveries.Where(d => d.ResourceId == resourceId && d.Jti == g)
                        .ExecuteUpdateAsync(d => d.SetProperty(x => x.Status, DeliveryStatus.Failed).SetProperty(x => x.LastError, text.Length > 500 ? text[..500] : text), ct);
                }
            }
        }

        var deadline = clock.GetUtcNow() + (r.ReturnImmediately == true || max == 0 ? TimeSpan.Zero : MaxWait);
        while (true)
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var since = clock.GetUtcNow() - EventPusher.GiveUpAfter - KeepFailed;
            var rows = max == 0 ? [] : await db.EventDeliveries.AsNoTracking()
                // A SET the product itself refused (setErrs, "poll …") is not served again (BUG-100): it would come first in every answer and
                // keep newer events — user.disabled, tenant.suspended — from a polling product. Push failures stay pollable (docs/05 7.4).
                .Where(d => d.ResourceId == resourceId && d.CreatedAt > since &&
                            (d.Status == DeliveryStatus.Pending || (d.Status == DeliveryStatus.Failed && (d.LastError == null || !d.LastError.StartsWith("poll ")))))
                .OrderBy(d => d.Id).Take(max + 1).ToListAsync(ct);
            if (rows.Count > 0 || clock.GetUtcNow() >= deadline)
            {
                var page = rows.Take(max).ToList();
                var outboxIds = page.Select(d => d.OutboxId).ToList();
                var events = await db.Outbox.AsNoTracking().Where(o => outboxIds.Contains(o.Id)).ToDictionaryAsync(o => o.Id, ct);
                var audience = await db.ApiResources.IgnoreQueryFilters().Where(x => x.Id == resourceId).Select(x => x.Identifier).FirstAsync(ct);
                return new Response(page.ToDictionary(d => d.Jti.ToString("D"), d => sets.Create(d, events[d.OutboxId], audience)), rows.Count > max);
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), clock, ct);
        }
    }
}

/// <summary>Mail to platform administrators about operational problems (docs/05 7.3, 13.49).</summary>
public sealed class PlatformNotices(BlueIdDbContext db, MailQueue mail, TimeProvider clock)
{
    /// <summary>At most one per resource per hour.</summary>
    public async Task EventDeliveryFailingAsync(ApiResource resource, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var claimed = await db.ApiResources.IgnoreQueryFilters()
            .Where(r => r.Id == resource.Id && (r.LastFailureNoticeAt == null || r.LastFailureNoticeAt < now.AddHours(-1)))
            .ExecuteUpdateAsync(r => r.SetProperty(x => x.LastFailureNoticeAt, now), ct);
        if (claimed == 0)
        {
            return;
        }

        await ToOperatorsAsync("event_delivery_failing",
            new Dictionary<string, object?> { ["resource"] = resource.Name, ["identifier"] = resource.Identifier, ["endpoint"] = resource.EventEndpoint }, ct);
    }

    /// <summary>Contract 1.76 (docs/00 D158): at most once a day, however many workers look.</summary>
    public async Task<bool> DiskSpaceLowAsync(Monitoring.DiskSpace.Space space, CancellationToken ct)
    {
        const string template = "disk_space_low";
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock(hashtextextended({"notice:" + template}, 0))", ct);
        var dayAgo = clock.GetUtcNow().AddDays(-1);
        if (await db.MailMessages.IgnoreQueryFilters().AnyAsync(m => m.Template == template && m.CreatedAt > dayAgo, ct))
        {
            return false;
        }

        static string Gigabytes(long bytes) => (bytes / (double)(1L << 30)).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture);
        await ToOperatorsAsync(template, new Dictionary<string, object?> { ["free"] = Gigabytes(space.FreeBytes), ["total"] = Gigabytes(space.TotalBytes) }, ct);
        await tx.CommitAsync(ct);
        return true;
    }

    /// <summary>Contract 1.77 (docs/00 D159): once per set of rows, in the caller's transaction.</summary>
    public Task AuditChainBrokenAsync(IReadOnlyList<long> rows, CancellationToken ct) =>
        ToOperatorsAsync("audit_chain_broken", new Dictionary<string, object?> { ["rows"] = string.Join(", ", rows.Take(20)) + (rows.Count > 20 ? " …" : "") }, ct);

    private async Task ToOperatorsAsync(string template, IReadOnlyDictionary<string, object?> args, CancellationToken ct)
    {
        var admins = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                            join t in db.Tenants.IgnoreQueryFilters() on u.TenantId equals t.Id
                            where a.RoleCode == Security.AdminRoles.PlatformAdmin && a.DeletedAt == null && u.DeletedAt == null && u.Mail != null &&
                                  t.Type == TenantType.Platform
                            select new { u.Id, u.TenantId, u.Mail, u.Locale }).ToListAsync(ct);
        foreach (var a in admins)
        {
            await mail.EnqueueAsync(a.TenantId, a.Id, template, a.Mail!, a.Locale ?? JsonStringLocalizerFactory.Fallback, args, ct);
        }
    }
}
