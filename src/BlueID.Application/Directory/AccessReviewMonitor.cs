using BlueID.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>
/// docs/00 D103: completes access reviews whose time is over and carries out their decisions, every five minutes; also ends access package
/// assignments and requests whose time is over (D104) and starts the next round of repeating reviews (D138).
/// </summary>
public sealed class AccessReviewMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<AccessReviewMonitor> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        // docs/00 D104: access package assignments and requests that ran out end on the same beat.
        var done = await writer.RunDueAccessReviewsAsync(ct) + await writer.ExpireAccessPackagesAsync(ct);
        // Contract 1.60 (docs/00 D138): after the endings, so a round never starts while the one before it is still being carried out.
        var started = await writer.RepeatAccessReviewsAsync(ct);
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var notices = scope.ServiceProvider.GetRequiredService<Mail.SecurityNotices>();
        foreach (var review in started)
        {
            await notices.AccessReviewStartedAsync(review, await AccessReviewRules.ReviewersAsync(db, review, ct), ct);
        }

        return done + started.Count;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("ACCESS_REVIEWS");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("ACCESS_REVIEWS", e);
                log.LogError(e, "Access review completion failed");
            }

            await Task.Delay(Interval, clock, stoppingToken);
        }
    }
}
