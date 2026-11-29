using BlueID.Infrastructure.Persistence;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace BlueID.Infrastructure.Health;

/// <summary>/health/ready: the database answers (a node that cannot reach PostgreSQL leaves the load balancer).</summary>
public sealed class DatabaseHealthCheck(BlueIdDbContext db) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) =>
        await db.Database.CanConnectAsync(cancellationToken) ? HealthCheckResult.Healthy() : HealthCheckResult.Unhealthy("database unreachable");
}

/// <summary>
/// Graceful shutdown (PROMPT 7, docs/00 D27): on SIGTERM the node first reports not ready, waits BID_SHUTDOWN_DRAIN_SECONDS
/// (default 5) so the proxy stops sending it new requests, then the host stops and drains what is in flight.
/// </summary>
public sealed class ShutdownDrain : Microsoft.Extensions.Diagnostics.HealthChecks.IHealthCheck
{
    private volatile bool _stopping;

    public static void Register(Microsoft.Extensions.DependencyInjection.IServiceCollection services, Microsoft.Extensions.Configuration.IConfiguration config)
    {
        var drain = TimeSpan.FromSeconds(int.TryParse(config["BID_SHUTDOWN_DRAIN_SECONDS"], out var s) && s is >= 0 and <= 20 ? s : 5);
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<ShutdownDrain>(services);
        Microsoft.Extensions.DependencyInjection.OptionsServiceCollectionExtensions.Configure<Microsoft.Extensions.Hosting.HostOptions>(services,
            o => o.ShutdownTimeout = TimeSpan.FromSeconds(25));
        Microsoft.Extensions.DependencyInjection.ServiceCollectionHostedServiceExtensions.AddHostedService(services,
            sp => new Notifier(Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<ShutdownDrain>(sp), drain,
                Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<Microsoft.Extensions.Hosting.IHostApplicationLifetime>(sp)));
    }

    public bool Stopping => _stopping;

    /// <summary>
    /// While draining, every response says <c>Connection: close</c>: the proxy does not reuse a keep-alive connection to a node
    /// that is about to stop (a request on such a connection would fail half-way and could not be retried), its next request
    /// opens a new connection, which goes to another node once this one stops listening (BUG-038).
    /// </summary>
    public static Microsoft.AspNetCore.Builder.IApplicationBuilder UseShutdownDrain(Microsoft.AspNetCore.Builder.IApplicationBuilder app)
    {
        var drain = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<ShutdownDrain>(app.ApplicationServices);
        return Microsoft.AspNetCore.Builder.UseExtensions.Use(app, async (http, next) =>
        {
            if (drain._stopping)
            {
                http.Response.Headers.Connection = "close";
            }

            await next(http);
        });
    }

    public Task<Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult> CheckHealthAsync(
        Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckContext context, CancellationToken cancellationToken = default) =>
        Task.FromResult(_stopping
            ? Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult.Unhealthy("shutting down")
            : Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckResult.Healthy());

    private sealed class Notifier(ShutdownDrain drain, TimeSpan wait, Microsoft.Extensions.Hosting.IHostApplicationLifetime lifetime) : Microsoft.Extensions.Hosting.IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            // ApplicationStopping callbacks run before the server stops accepting connections: say "not ready", then wait.
            lifetime.ApplicationStopping.Register(() =>
            {
                drain._stopping = true;
                Thread.Sleep(wait);
            });
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
