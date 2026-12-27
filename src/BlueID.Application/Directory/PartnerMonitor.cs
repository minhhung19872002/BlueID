using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>
/// Contract 1.87 (docs/00 D170): ends partner relationships whose time is over (they already open nothing: every request checks the date) and tells
/// the customer's global administrators 30, 7 and 1 days before. The unique row of a reminder and its mails are one transaction: sent once.
/// </summary>
public sealed class PartnerMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<PartnerMonitor> log) : BackgroundService
{
    public static readonly int[] NoticeDays = [30, 7, 1];

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var ended = await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().ExpirePartnerRelationshipsAsync(ct);
        var now = clock.GetUtcNow();
        var soon = now.AddDays(NoticeDays[0]);
        var due = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().PartnerRelationships.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.Status == PartnerRelationshipStatus.Active && r.EndsAt > now && r.EndsAt <= soon && r.DeletedAt == null).OrderBy(r => r.EndsAt).ToListAsync(ct);
        foreach (var r in due)
        {
            try
            {
                await RemindAsync(r, now, ct);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                log.LogError(e, "Reminder of partner relationship {Id} failed; tried again on the next pass", r.Id);
            }
        }

        return ended;
    }

    private async Task RemindAsync(PartnerRelationship r, DateTimeOffset now, CancellationToken ct)
    {
        var ends = r.EndsAt!.Value;
        // A relationship as short as the notice was accepted knowing its end.
        var days = NoticeDays.Last(d => ends <= now.AddDays(d));
        if (r.Days <= days)
        {
            return;
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var key = $"partner_relationship:{r.Id:D}";
        if (await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.expiry_notices (tenant_id, credential, expires_at, days, created_at) VALUES ({r.CustomerTenantId!.Value}, {key}, {ends}, {days}, {now})
            ON CONFLICT DO NOTHING
            """, ct) == 1)
        {
            await scope.ServiceProvider.GetRequiredService<Mail.SecurityNotices>().PartnerEndingAsync(r, ct);
        }

        await tx.CommitAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("PARTNERS");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("PARTNERS", e);
                log.LogError(e, "Partner relationships could not be checked; next run in a minute");
            }

            await Task.Delay(TimeSpan.FromMinutes(1), clock, stoppingToken);
        }
    }
}
