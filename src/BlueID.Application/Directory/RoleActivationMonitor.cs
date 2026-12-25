using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>
/// docs/00 D102: ends admin role activations and eligibilities whose time is over, every minute. Permission checks already ignore an expired
/// activation at once; this makes the rows (and the audit log) say so.
/// </summary>
public sealed class RoleActivationMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<RoleActivationMonitor> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().ExpireRoleActivationsAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("ROLE_ACTIVATIONS");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("ROLE_ACTIVATIONS", e);
                log.LogError(e, "Role activation expiry failed");
            }

            await Task.Delay(Interval, clock, stoppingToken);
        }
    }
}
