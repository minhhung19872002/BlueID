using System.Text.Json;
using BlueID.Application.Features.Admin;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>
/// Contract 1.73 (docs/00 D155): the organisation's connections that do not work right now — BlueID Connect agents, pushes into applications and log
/// streams. A SCIM token client is not here: BlueID cannot know when it should have called.
/// </summary>
public static class ConnectionHealth
{
    public const string Agent = "AGENT", App = "APP_PROVISIONING", Stream = "LOG_STREAM";
    public const string Silent = "SILENT", Failing = "FAILING";

    /// <summary>An error may heal at the next run; one that stays this long needs somebody.</summary>
    public static readonly TimeSpan FailingFor = TimeSpan.FromHours(3);

    /// <summary>Silence is measured on the agent's last call; the wait only covers BlueID itself having been down.</summary>
    public static readonly TimeSpan SilentConfirm = TimeSpan.FromMinutes(10);

    public sealed record Trouble(Guid TenantId, string Kind, Guid Id, string Name, string Problem, DateTimeOffset Since);

    public static async Task<List<Trouble>> LookAsync(BlueIdDbContext db, DateTimeOffset now, Guid? tenantId, CancellationToken ct)
    {
        var tenants = db.Tenants.IgnoreQueryFilters()
            .Where(t => t.DeletedAt == null && (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial) && (tenantId == null || t.Id == tenantId)).Select(t => t.Id);
        var found = new List<Trouble>();
        foreach (var a in await db.ProvisioningClients.IgnoreQueryFilters().AsNoTracking()
                     .Where(c => c.DeletedAt == null && c.Enabled && c.Kind == ProvisioningKind.Agent && c.LastUsedAt != null && tenants.Contains(c.TenantId)).ToListAsync(ct))
        {
            var (failed, interval) = Report(a.LastSyncReport);
            if (now - a.LastUsedAt!.Value >= SilentAfter(a.PassThrough, interval))
            {
                found.Add(new Trouble(a.TenantId, Agent, a.Id, a.Name, Silent, a.LastUsedAt.Value));
            }
            else if (failed)
            {
                found.Add(new Trouble(a.TenantId, Agent, a.Id, a.Name, Failing, now));
            }
        }

        foreach (var p in await (from o in db.OutboundProvisionings.IgnoreQueryFilters().AsNoTracking()
                                 where o.DeletedAt == null && o.Enabled && o.LastReport != null && tenants.Contains(o.TenantId)
                                 select new
                                 {
                                     o.TenantId, o.AppId, o.LastReport,
                                     Name = db.SamlApplications.IgnoreQueryFilters().Where(x => x.Id == o.AppId && x.DeletedAt == null).Select(x => x.Name).FirstOrDefault()
                                         ?? db.ClientApplications.IgnoreQueryFilters().Where(x => x.Id == o.AppId && x.DeletedAt == null).Select(x => x.Name).FirstOrDefault(),
                                 }).ToListAsync(ct))
        {
            if (p.Name is not null && Report(p.LastReport).Failed)
            {
                found.Add(new Trouble(p.TenantId, App, p.AppId, p.Name, Failing, now));
            }
        }

        found.AddRange((await db.LogStreams.IgnoreQueryFilters().AsNoTracking()
            .Where(s => s.DeletedAt == null && s.Enabled && s.FailureCount > 0 && tenants.Contains(s.TenantId)).Select(s => new { s.TenantId, s.Id, s.Name }).ToListAsync(ct))
            .Select(s => new Trouble(s.TenantId, Stream, s.Id, s.Name, Failing, now)));
        return found;
    }

    /// <summary>
    /// An agent that checks passwords calls all the time. Else it says how often it runs (Connect 1.73 as a service); without that it may be a daily task.
    /// </summary>
    public static TimeSpan SilentAfter(bool passThrough, TimeSpan? interval) =>
        passThrough ? TimeSpan.FromMinutes(30) : interval is not { } every ? TimeSpan.FromHours(26) : every * 3 > FailingFor ? every * 3 : FailingFor;

    /// <summary>The agent writes its report itself: whatever does not look like one counts as no news.</summary>
    private static (bool Failed, TimeSpan? Interval) Report(string? json)
    {
        if (json is null)
        {
            return (false, null);
        }

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return (false, null);
        }

        var failed = root.TryGetProperty("errors", out var e) && e.ValueKind == JsonValueKind.Array && e.GetArrayLength() > 0;
        return (failed, root.TryGetProperty("intervalSeconds", out var i) && i.ValueKind == JsonValueKind.Number && i.TryGetInt32(out var s) && s > 0 ? TimeSpan.FromSeconds(s) : null);
    }

    /// <summary>What administrators should see now: the troubles that lasted long enough.</summary>
    public static async Task<IReadOnlyList<ConnectionProblemDto>> ListAsync(BlueIdDbContext db, Guid tenantId, DateTimeOffset now, CancellationToken ct)
    {
        var noted = await db.ConnectionProblems.IgnoreQueryFilters().AsNoTracking().Where(p => p.TenantId == tenantId && p.AlertAt <= now).ToListAsync(ct);
        if (noted.Count == 0)
        {
            return [];
        }

        // Looked at again: what works by now or was removed is not shown any more.
        return [.. from t in await LookAsync(db, now, tenantId, ct)
                   join p in noted on (t.Id, t.Problem) equals (p.ConnectionId, p.Problem)
                   orderby p.Since, t.Id
                   select new ConnectionProblemDto(t.Kind, t.Id, t.Name, t.Problem, p.Since)];
    }
}

/// <summary>
/// Contract 1.73 (docs/00 D155, BUG-187): every five minutes notes which connections do not work; one that stays so is mailed once to the administrators.
/// When it works again the note goes, so the next outage is told again. Safe on several nodes: unique notes, one UPDATE claims the mail.
/// </summary>
public sealed class ConnectionMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<ConnectionMonitor> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    public async Task RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        var seen = await ConnectionHealth.LookAsync(db, now, null, ct);
        var noted = await db.ConnectionProblems.IgnoreQueryFilters().AsNoTracking().ToListAsync(ct);
        var current = seen.Select(t => (t.Id, t.Problem)).ToHashSet();
        var gone = noted.Where(p => !current.Contains((p.ConnectionId, p.Problem))).Select(p => p.Id).ToList();
        await db.ConnectionProblems.IgnoreQueryFilters().Where(p => gone.Contains(p.Id)).ExecuteDeleteAsync(ct);
        foreach (var t in seen.Where(t => !noted.Any(p => p.ConnectionId == t.Id && p.Problem == t.Problem)))
        {
            var alertAt = now + (t.Problem == ConnectionHealth.Silent ? ConnectionHealth.SilentConfirm : ConnectionHealth.FailingFor);
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.connection_problems (tenant_id, connection_id, kind, problem, since, alert_at)
                VALUES ({t.TenantId}, {t.Id}, {t.Kind}, {t.Problem}, {t.Since}, {alertAt}) ON CONFLICT DO NOTHING
                """, ct);
        }

        foreach (var tenant in noted.Where(p => p.NotifiedAt is null && p.AlertAt <= now && !gone.Contains(p.Id)).GroupBy(p => p.TenantId))
        {
            try
            {
                await TellAsync(tenant.Key, [.. tenant], seen, now, ct);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                // One organisation never keeps the others waiting; it is tried again in five minutes.
                log.LogError(e, "Notice of broken connections of tenant {TenantId} failed", tenant.Key);
            }
        }
    }

    private async Task TellAsync(Guid tenantId, List<ConnectionProblem> problems, List<ConnectionHealth.Trouble> seen, DateTimeOffset now, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var due = new List<ConnectionProblemDto>();
        foreach (var p in problems)
        {
            if (await db.ConnectionProblems.IgnoreQueryFilters().Where(x => x.Id == p.Id && x.NotifiedAt == null)
                    .ExecuteUpdateAsync(x => x.SetProperty(y => y.NotifiedAt, now), ct) == 1)
            {
                due.Add(new ConnectionProblemDto(p.Kind, p.ConnectionId, seen.First(t => t.Id == p.ConnectionId && t.Problem == p.Problem).Name, p.Problem, p.Since));
            }
        }

        if (due.Count > 0)
        {
            var mails = await scope.ServiceProvider.GetRequiredService<Mail.SecurityNotices>().ConnectionsBrokenAsync(tenantId, due, ct);
            log.LogWarning("Tenant {TenantId}: {Count} connections do not work; {Mails} administrators told", tenantId, due.Count, mails);
        }

        await tx.CommitAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, clock);
        do
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("CONNECTIONS");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("CONNECTIONS", ex);
                log.LogWarning(ex, "Connection monitor run failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
