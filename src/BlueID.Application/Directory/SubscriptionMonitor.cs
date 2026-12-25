using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>
/// Subscriptions over time (docs/00 D37): every minute, subscriptions past their end become EXPIRED and their holders lose the SKU
/// (user.license_changed, docs/05 7.2) — tokens already stop carrying it at the end date, the event tells products that cache it;
/// subscriptions ending within <see cref="WarnBefore"/> are announced once by mail to the tenant's global administrators and the
/// platform operators. Scheduled changes (docs/00 D128) take effect here too. Safe on several nodes: expiry re-checks each row under the tenant lock, a warning is claimed by one UPDATE.
/// </summary>
public sealed class SubscriptionMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<SubscriptionMonitor> log) : BackgroundService
{
    public static readonly TimeSpan WarnBefore = TimeSpan.FromDays(14);

    public async Task RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        // Scheduled changes first (contract 1.50): one due just before the end still happens in its order.
        var failed = await sp.GetRequiredService<IDirectoryWriter>().ApplySubscriptionChangesAsync(ct);
        foreach (var change in failed)
        {
            log.LogWarning("Scheduled change {Change} of subscription {Sku} failed: {Code}", change.Id, change.ProductSku, change.FailureCode);
            await sp.GetRequiredService<Mail.SecurityNotices>().SubscriptionChangeFailedAsync(change, ct);
        }

        var ended = await sp.GetRequiredService<IDirectoryWriter>().ExpireSubscriptionsAsync(ct);
        if (ended > 0)
        {
            log.LogInformation("{Count} subscriptions expired", ended);
        }

        var db = sp.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        var horizon = now + WarnBefore;
        var due = await db.Subscriptions.IgnoreQueryFilters().AsNoTracking()
            .Where(s => s.DeletedAt == null && s.Status == SubscriptionStatus.Active && s.ExpiryWarnedAt == null && s.ValidTo != null &&
                        s.ValidTo > now && s.ValidTo <= horizon)
            .Select(s => s.Id).ToListAsync(ct);
        var notices = sp.GetRequiredService<Mail.SecurityNotices>();
        foreach (var id in due)
        {
            // One node, one mail: whoever sets the mark sends.
            var claimed = await db.Subscriptions.IgnoreQueryFilters().Where(s => s.Id == id && s.ExpiryWarnedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ExpiryWarnedAt, now), ct);
            if (claimed == 1)
            {
                var sub = await db.Subscriptions.IgnoreQueryFilters().AsNoTracking().FirstAsync(s => s.Id == id, ct);
                await notices.SubscriptionExpiringAsync(sub, ct);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("SUBSCRIPTIONS");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("SUBSCRIPTIONS", e);
                log.LogError(e, "Subscription monitor failed; next run in a minute");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(1), clock, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
