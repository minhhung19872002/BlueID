using BlueID.Infrastructure.RateLimiting;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.Extensions.Logging.Abstractions;
using StackExchange.Redis;

namespace BlueID.IntegrationTests;

/// <summary>docs/00 D29: the request-rate limit is shared by every copy through Valkey, and falls back per copy without it.</summary>
public sealed class SharedRateLimitTests : IAsyncLifetime
{
    private readonly IContainer _valkey = new ContainerBuilder("valkey/valkey:8.1.12-alpine3.24")
        .WithCommand("valkey-server", "--save", "", "--appendonly", "no")
        .WithPortBinding(6379, true)
        .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Ready to accept connections"))
        .Build();

    public Task InitializeAsync() => _valkey.StartAsync();

    public Task DisposeAsync() => _valkey.DisposeAsync().AsTask();

    private static async Task<int> GrantedAsync(System.Threading.RateLimiting.PartitionedRateLimiter<string> limiter, int attempts)
    {
        var granted = 0;
        for (var i = 0; i < attempts; i++)
        {
            // As Microsoft.AspNetCore.RateLimiting does: the synchronous attempt first, the asynchronous one when refused.
            var lease = limiter.AttemptAcquire("203.0.113.7");
            if (!lease.IsAcquired)
            {
                lease.Dispose();
                lease = await limiter.AcquireAsync("203.0.113.7");
            }

            granted += lease.IsAcquired ? 1 : 0;
            lease.Dispose();
        }

        return granted;
    }

    private static System.Threading.RateLimiting.PartitionedRateLimiter<string> Node(SharedCounter counter, string policy) =>
        System.Threading.RateLimiting.PartitionedRateLimiter.Create<string, string>(ip => SharedCounter.FixedWindow(counter, policy, ip, 5, TimeSpan.FromMinutes(1)));

    [Fact]
    public async Task A_refused_request_learns_when_to_come_back_shared_or_not()
    {
        var endpoint = $"{_valkey.Hostname}:{_valkey.GetMappedPublicPort(6379)}";
        await using var valkey = await ConnectionMultiplexer.ConnectAsync(endpoint);
        foreach (var counter in new[] { new SharedCounter(valkey, NullLogger<SharedCounter>.Instance, TimeProvider.System),
                     new SharedCounter(null, NullLogger<SharedCounter>.Instance, TimeProvider.System) })
        {
            using var node = Node(counter, "test-" + Guid.NewGuid().ToString("N"));
            (await GrantedAsync(node, 5)).Should().Be(5);
            var lease = node.AttemptAcquire("203.0.113.7");
            if (!lease.IsAcquired)
            {
                lease.Dispose();
                lease = await node.AcquireAsync("203.0.113.7");
            }

            using (lease)
            {
                lease.IsAcquired.Should().BeFalse();
                lease.TryGetMetadata(System.Threading.RateLimiting.MetadataName.RetryAfter, out var wait).Should().BeTrue("docs/05 12: 429 has Retry-After");
                wait.Should().BeGreaterThan(TimeSpan.Zero).And.BeLessThanOrEqualTo(TimeSpan.FromMinutes(1));
            }
        }
    }

    [Fact]
    public async Task Two_copies_share_one_limit_through_valkey()
    {
        var endpoint = $"{_valkey.Hostname}:{_valkey.GetMappedPublicPort(6379)}";
        await using var a = await ConnectionMultiplexer.ConnectAsync(endpoint);
        await using var b = await ConnectionMultiplexer.ConnectAsync(endpoint);
        var policy = "test-" + Guid.NewGuid().ToString("N");
        using var nodeA = Node(new SharedCounter(a, NullLogger<SharedCounter>.Instance, TimeProvider.System), policy);
        using var nodeB = Node(new SharedCounter(b, NullLogger<SharedCounter>.Instance, TimeProvider.System), policy);

        var granted = 0;
        for (var i = 0; i < 6; i++)
        {
            granted += await GrantedAsync(nodeA, 1) + await GrantedAsync(nodeB, 1);
        }

        granted.Should().Be(5, "both copies count on one Valkey counter (in memory each would have let 5 through)");
    }

    [Fact]
    public async Task Without_valkey_each_copy_still_limits_on_its_own()
    {
        var options = ConfigurationOptions.Parse("127.0.0.1:1");
        options.AbortOnConnectFail = false;
        options.ConnectTimeout = 200;
        options.AsyncTimeout = 200;
        await using var gone = await ConnectionMultiplexer.ConnectAsync(options);
        using var node = Node(new SharedCounter(gone, NullLogger<SharedCounter>.Instance, TimeProvider.System), "test-gone");
        (await GrantedAsync(node, 8)).Should().Be(5, "an unreachable Valkey falls back to the copy's own window, never to no limit");

        using var memory = Node(new SharedCounter(null, NullLogger<SharedCounter>.Instance, TimeProvider.System), "test-memory");
        (await GrantedAsync(memory, 8)).Should().Be(5);
    }
}
