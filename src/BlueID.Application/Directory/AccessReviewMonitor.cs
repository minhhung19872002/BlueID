using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>docs/00 D103: completes access reviews whose time is over and carries out their decisions, every five minutes.</summary>
public sealed class AccessReviewMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<AccessReviewMonitor> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().RunDueAccessReviewsAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogError(e, "Access review completion failed");
            }

            await Task.Delay(Interval, clock, stoppingToken);
        }
    }
}
