using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>
/// Contract 1.77 (docs/00 D159, BUG-196): walks the hash chain of the audit log once a day and tells the operators when a row was changed or removed.
/// The end of the chain goes to the server's log each time: whoever can rewrite the whole chain in the database cannot rewrite a copy kept elsewhere.
/// </summary>
public sealed class AuditChainMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<AuditChainMonitor> log) : BackgroundService
{
    public const int Row = 1;
    private static readonly TimeSpan Every = TimeSpan.FromHours(24);
    private static readonly TimeSpan GiveUp = TimeSpan.FromHours(1);

    /// <summary>False when it is not time yet or another worker is walking.</summary>
    public async Task<bool> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        var (due, abandoned) = (now - Every, now - GiveUp);
        if (await db.Database.ExecuteSqlAsync($"""
            INSERT INTO audit.chain_checks AS c (id, claimed_at, rows, last_id, last_hash, broken, acknowledged) VALUES ({Row}, {now}, 0, 0, ''::bytea, ARRAY[]::bigint[], ARRAY[]::bigint[])
            ON CONFLICT (id) DO UPDATE SET claimed_at = EXCLUDED.claimed_at
            WHERE (c.checked_at IS NULL OR c.checked_at <= {due}) AND (c.claimed_at <= {abandoned} OR c.checked_at >= c.claimed_at)
            """, ct) == 0)
        {
            return false;
        }

        var end = await db.AuditChainChecks.AsNoTracking().Where(c => c.Id == Row).Select(c => new { c.LastId, c.LastHash }).SingleAsync(ct);
        var walk = await scope.ServiceProvider.GetRequiredService<AuditChainVerifier>().VerifyAsync(ct);
        var found = walk.Broken.ToList();
        if (end.LastId > 0 && !await db.AuditLogs.AnyAsync(a => a.Id == end.LastId && a.Hash == end.LastHash, ct))
        {
            found.Add(end.LastId);
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var check = await db.AuditChainChecks.FromSql($"SELECT * FROM audit.chain_checks WHERE id = {Row} FOR UPDATE").SingleAsync(ct);
        var news = found.Except(check.Acknowledged).Except(check.Broken).Order().ToArray();
        check.Broken = [.. check.Broken.Union(news).Order()];
        (check.CheckedAt, check.Rows, check.LastId, check.LastHash) = (clock.GetUtcNow(), walk.Checked, walk.LastId, walk.LastHash);
        await db.SaveChangesAsync(ct);
        if (news.Length > 0)
        {
            await scope.ServiceProvider.GetRequiredService<Events.PlatformNotices>().AuditChainBrokenAsync(news, ct);
        }

        await tx.CommitAsync(ct);
        if (news.Length > 0)
        {
            log.LogError("The audit log was changed outside BlueID: rows {Rows} do not match the hash chain", string.Join(", ", news));
        }

        log.LogInformation("Audit chain checked: {Rows} rows, last {LastId}, hash {LastHash}", walk.Checked, walk.LastId, Convert.ToHexStringLower(walk.LastHash));
        return true;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), clock);
        do
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                JobHealth.Ran("AUDIT_CHAIN");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                JobHealth.Failed("AUDIT_CHAIN", e);
                log.LogError(e, "The audit chain could not be checked");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
