using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>
/// Purges tenants whose scheduled deletion time has come (docs/00 D40): tenant.deleted to the products and every row of the tenant,
/// in one transaction per tenant (PurgeTenantAsync re-checks the schedule under the tenant lock, so several nodes are safe).
/// </summary>
public sealed class TenantPurger(IServiceScopeFactory scopes, TimeProvider clock, ILogger<TenantPurger> log) : BackgroundService
{
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        var due = await db.Tenants.IgnoreQueryFilters()
            .Where(t => t.DeletedAt == null && t.Type == TenantType.Customer && t.DeletionScheduledFor != null && t.DeletionScheduledFor <= now)
            .Select(t => t.Id).ToListAsync(ct);
        var purged = 0;
        foreach (var id in due)
        {
            await using var each = scopes.CreateAsyncScope();
            try
            {
                if (await each.ServiceProvider.GetRequiredService<IDirectoryWriter>().PurgeTenantAsync(id, ct))
                {
                    purged++;
                    log.LogInformation("Tenant {TenantId} purged", id);
                }
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                // BUG-168: the others are purged all the same.
                log.LogError(e, "Tenant {TenantId} could not be purged; tried again in ten minutes", id);
            }
        }

        return purged;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("TENANT_PURGE");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("TENANT_PURGE", e);
                log.LogError(e, "Tenant purge failed; next run in ten minutes");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(10), clock, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
