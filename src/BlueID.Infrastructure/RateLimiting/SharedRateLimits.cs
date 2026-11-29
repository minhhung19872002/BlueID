using System.Threading.RateLimiting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;

namespace BlueID.Infrastructure.RateLimiting;

/// <summary>
/// Request-rate limits shared by every web / api copy (PROMPT 1: Valkey for rate limiting; docs/00 D29). A fixed window is one
/// Valkey counter per partition and window (INCR, expiring after two windows), so two copies behind the proxy count together —
/// in memory each copy let the full limit through on its own. Without BID_VALKEY (development, tests) the limit is in memory.
/// When Valkey cannot be reached the copy falls back to its own in-memory window and logs it (at most once a minute): sign-in
/// keeps working, and guessing stays stopped by the per-account lockouts kept in PostgreSQL (docs/00 D12).
/// </summary>
public sealed class SharedCounter(IConnectionMultiplexer? valkey, ILogger<SharedCounter> log, TimeProvider clock)
{
    private const string Script = "local n = redis.call('INCR', KEYS[1]) if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end return n";
    private long _lastWarning;

    public bool Shared => valkey is not null;

    /// <summary>The count of the current window after this increment, or null when Valkey is not configured or not reachable.</summary>
    public async ValueTask<long?> IncrementAsync(string key, TimeSpan window)
    {
        if (valkey is null)
        {
            return null;
        }

        try
        {
            var result = await valkey.GetDatabase().ScriptEvaluateAsync(Script, [(RedisKey)key], [(long)(window.TotalMilliseconds * 2)]);
            return (long)result;
        }
        catch (Exception ex) when (ex is RedisException or TimeoutException or ObjectDisposedException)
        {
            var now = clock.GetUtcNow().ToUnixTimeSeconds();
            var last = Interlocked.Read(ref _lastWarning);
            if (now - last >= 60 && Interlocked.CompareExchange(ref _lastWarning, now, last) == last)
            {
                log.LogWarning("Valkey not reachable for rate limiting ({Error}); this copy limits on its own until it is back", ex.GetType().Name);
            }

            return null;
        }
    }

    /// <summary>BID_VALKEY = "host:port,password=…" (StackExchange.Redis syntax). Connecting never blocks start-up.</summary>
    public static void Register(IServiceCollection services, IConfiguration config)
    {
        var connection = config["BID_VALKEY"];
        if (string.IsNullOrWhiteSpace(connection))
        {
            services.AddSingleton(sp => new SharedCounter(null, sp.GetRequiredService<ILogger<SharedCounter>>(), sp.GetRequiredService<TimeProvider>()));
            return;
        }

        var options = ConfigurationOptions.Parse(connection);
        options.AbortOnConnectFail = false;
        options.ConnectTimeout = 2000;
        options.SyncTimeout = 1000;
        options.AsyncTimeout = 1000;
        options.ClientName = "blueid";
        services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(options));
        services.AddSingleton(sp => new SharedCounter(sp.GetRequiredService<IConnectionMultiplexer>(), sp.GetRequiredService<ILogger<SharedCounter>>(),
            sp.GetRequiredService<TimeProvider>()));
    }

    /// <summary>A fixed-window partition counted in Valkey (in memory when it is not there).</summary>
    public static RateLimitPartition<string> FixedWindow(SharedCounter counter, string policy, string partition, int permitLimit, TimeSpan window) =>
        RateLimitPartition.Get(partition, key => new SharedFixedWindowLimiter(counter, $"bid:rl:{policy}:{key}", permitLimit, window, counter.Clock));

    internal TimeProvider Clock => clock;
}

/// <summary>One partition: Valkey decides when reachable, the in-memory window otherwise.</summary>
internal sealed class SharedFixedWindowLimiter(SharedCounter counter, string key, int permitLimit, TimeSpan window, TimeProvider clock) : RateLimiter
{
    private readonly FixedWindowRateLimiter _local = new(new FixedWindowRateLimiterOptions { PermitLimit = permitLimit, Window = window, QueueLimit = 0 });

    public override TimeSpan? IdleDuration => _local.IdleDuration;

    public override RateLimiterStatistics? GetStatistics() => _local.GetStatistics();

    // The rate-limiting middleware tries the synchronous path first and goes async only when it is refused: with Valkey the
    // synchronous answer is always "not here", so every request is counted in Valkey (counting locally first was the bug).
    protected override RateLimitLease AttemptAcquireCore(int permitCount) => counter.Shared ? Lease.Denied : _local.AttemptAcquire(permitCount);

    protected override async ValueTask<RateLimitLease> AcquireAsyncCore(int permitCount, CancellationToken cancellationToken)
    {
        if (!counter.Shared)
        {
            return await _local.AcquireAsync(permitCount, cancellationToken);
        }

        var slot = clock.GetUtcNow().ToUnixTimeMilliseconds() / (long)window.TotalMilliseconds;
        var count = await counter.IncrementAsync($"{key}:{slot}", window);
        if (count is null)
        {
            return await _local.AcquireAsync(permitCount, cancellationToken);
        }

        // Denied until the next window starts (Retry-After, docs/05 12).
        return count <= permitLimit ? Lease.Granted
            : Lease.DeniedFor(TimeSpan.FromMilliseconds((slot + 1) * (long)window.TotalMilliseconds - clock.GetUtcNow().ToUnixTimeMilliseconds()));
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _local.Dispose();
        }

        base.Dispose(disposing);
    }

    private sealed class Lease(bool acquired, TimeSpan? retryAfter = null) : RateLimitLease
    {
        public static readonly Lease Granted = new(true);
        public static readonly Lease Denied = new(false);

        public static Lease DeniedFor(TimeSpan retryAfter) => new(false, retryAfter);

        public override bool IsAcquired => acquired;

        public override IEnumerable<string> MetadataNames => retryAfter is null ? [] : [MetadataName.RetryAfter.Name];

        public override bool TryGetMetadata(string metadataName, out object? metadata)
        {
            metadata = retryAfter is { } r && metadataName == MetadataName.RetryAfter.Name ? r : null;
            return metadata is not null;
        }
    }
}
