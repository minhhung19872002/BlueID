using System.Collections.Concurrent;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>
/// Contract 1.74 (docs/00 D156): every background loop says here when a pass went well or failed; <see cref="JobHeartbeat"/> saves it each minute.
/// Kept per process: loops that run twice a second must not write each time.
/// </summary>
public static class JobHealth
{
    /// <summary>The row of the process itself: written each minute by whoever runs background work.</summary>
    public const string Process = "PROCESS";

    /// <summary>Every loop; a name that is not here is not shown (a loop that a later version dropped).</summary>
    public static readonly IReadOnlyList<string> Names =
    [
        "ACCESS_REVIEWS", "AUDIT_CHAIN", "CONNECTIONS", "CREDENTIAL_EXPIRY", "EVENTS", "GROUP_EXPIRY", "HOUSEKEEPING",
        "LIFECYCLE_WORKFLOWS", "LOGOUT", "LOG_RETENTION", "LOG_STREAMS", "MAIL", "PARTNERS", "ROLE_ACTIVATIONS",
        "SCIM_PUSH", "SUBSCRIPTIONS", "TENANT_PURGE", "USER_PURGE",
    ];

    /// <summary>Nobody has run background work for this long: it is not running.</summary>
    public static readonly TimeSpan StoppedAfter = TimeSpan.FromMinutes(5);

    /// <summary>No loop waits longer than an hour: three missed passes are no accident.</summary>
    public static readonly TimeSpan LateAfter = TimeSpan.FromHours(3);

    internal static readonly ConcurrentDictionary<string, DateTimeOffset> Good = new(StringComparer.Ordinal);
    internal static readonly ConcurrentDictionary<string, (DateTimeOffset At, string Error)> Bad = new(StringComparer.Ordinal);

    public static void Ran(string job) => Good[job] = DateTimeOffset.UtcNow;

    /// <summary>Only the kind of error is kept: messages may name people or addresses, and the log has them.</summary>
    public static void Failed(string job, Exception e) => Bad[job] = (DateTimeOffset.UtcNow, e.GetType().Name);
}

/// <summary>Saves <see cref="JobHealth"/> each minute (auth.background_jobs). Several workers: the latest moment wins.</summary>
public sealed class JobHeartbeat(IServiceScopeFactory scopes, DiskSpace disk, ILogger<JobHeartbeat> log) : BackgroundService
{
    private readonly DateTimeOffset started = DateTimeOffset.UtcNow;

    public async Task RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = DateTimeOffset.UtcNow;
        // A worker that was away: its loops get their time again, counted from this start.
        await SaveAsync(db, JobHealth.Process, now, null, ct);
        foreach (var job in JobHealth.Names)
        {
            await SaveAsync(db, job, JobHealth.Good.TryGetValue(job, out var good) ? good : null, JobHealth.Bad.TryGetValue(job, out var bad) ? bad : null, ct);
        }
    }

    /// <summary>Contract 1.76 (docs/00 D158): the operators hear of a disk that fills up while mail still leaves.</summary>
    public async Task WarnOfDiskAsync(CancellationToken ct)
    {
        if (disk.Now() is { } space && DiskSpace.IsLow(space))
        {
            await using var scope = scopes.CreateAsyncScope();
            if (await scope.ServiceProvider.GetRequiredService<Events.PlatformNotices>().DiskSpaceLowAsync(space, ct))
            {
                log.LogWarning("Only {Free} of {Total} bytes are free on the disk of this server", space.FreeBytes, space.TotalBytes);
            }
        }
    }

    private Task SaveAsync(BlueIdDbContext db, string job, DateTimeOffset? good, (DateTimeOffset At, string Error)? bad, CancellationToken ct)
    {
        var badAt = bad?.At;
        var error = bad?.Error;
        return db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.background_jobs AS j (name, started_at, last_ok_at, last_error_at, last_error)
            VALUES ({job}, {started}, {good}, {badAt}, {error})
            ON CONFLICT (name) DO UPDATE SET
                started_at = GREATEST(j.started_at, EXCLUDED.started_at),
                last_ok_at = GREATEST(j.last_ok_at, EXCLUDED.last_ok_at),
                last_error = CASE WHEN EXCLUDED.last_error_at > COALESCE(j.last_error_at, '-infinity') THEN EXCLUDED.last_error ELSE j.last_error END,
                last_error_at = GREATEST(j.last_error_at, EXCLUDED.last_error_at)
            """, ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                await WarnOfDiskAsync(stoppingToken);
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                log.LogWarning(e, "The state of background work could not be saved");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
