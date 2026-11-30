using System.Security.Claims;
using BlueID.AspNetCore;
using BlueID.Samples.SharedStores;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.Extensions.Options;
using Npgsql;
using StackExchange.Redis;

namespace BlueID.IntegrationTests;

/// <summary>
/// docs/11 "Tham chiếu gói": the rules of IBlueIdRevocations and IBlueIdEventStore, run against the package's in-memory stores and
/// the shared examples products copy (samples/SharedStores) on a real PostgreSQL and a real Valkey.
/// </summary>
public sealed class SharedStoreTests : IAsyncLifetime
{
    private IContainer _postgres = null!;
    private IContainer _valkey = null!;
    private NpgsqlDataSource _data = null!;
    private ConnectionMultiplexer _redis = null!;
    private static readonly IOptions<BlueIdOptions> Options = Microsoft.Extensions.Options.Options.Create(new BlueIdOptions());

    public async Task InitializeAsync()
    {
        _postgres = new ContainerBuilder("postgres:16.16-alpine").WithEnvironment("POSTGRES_PASSWORD", "stores").WithPortBinding(5432, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("database system is ready to accept connections", w => w.WithTimeout(TimeSpan.FromMinutes(2))))
            .Build();
        _valkey = new ContainerBuilder("valkey/valkey:8.1.12-alpine3.24").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Ready to accept connections")).Build();
        await Task.WhenAll(_postgres.StartAsync(), _valkey.StartAsync());
        _data = NpgsqlDataSource.Create($"Host=127.0.0.1;Port={_postgres.GetMappedPublicPort(5432)};Username=postgres;Password=stores;Database=postgres");
        for (var i = 0; ; i++)
        {
            try
            {
                await PostgresBlueIdStores.EnsureSchemaAsync(_data, default);
                break;
            }
            catch (NpgsqlException) when (i < 20)
            {
                await Task.Delay(500); // the server restarts once after initdb
            }
        }

        _redis = await ConnectionMultiplexer.ConnectAsync($"127.0.0.1:{_valkey.GetMappedPublicPort(6379)}");
    }

    public async Task DisposeAsync()
    {
        await _redis.DisposeAsync();
        await _data.DisposeAsync();
        await Task.WhenAll(_postgres.DisposeAsync().AsTask(), _valkey.DisposeAsync().AsTask());
    }

    private IEnumerable<(string Name, IBlueIdRevocations Revocations, IBlueIdEventStore Events)> Stores()
    {
        yield return ("memory", new InMemoryRevocations(Options, TimeProvider.System), new InMemoryEventStore(TimeProvider.System));
        yield return ("postgres", new PostgresBlueIdRevocations(_data, Options), new PostgresBlueIdEventStore(_data));
        yield return ("valkey", new ValkeyBlueIdRevocations(_redis, Options, "t" + Guid.NewGuid().ToString("N")[..6] + ":"),
            new ValkeyBlueIdEventStore(_redis, "t" + Guid.NewGuid().ToString("N")[..6] + ":"));
    }

    [Fact]
    public async Task Every_store_keeps_the_revocation_rules()
    {
        foreach (var (name, r, _) in Stores())
        {
            var now = DateTimeOffset.UtcNow;
            var sub = Guid.NewGuid().ToString("D");
            var tid = Guid.NewGuid().ToString("D");

            // A user revocation refuses tokens issued at or before it, not later ones …
            await r.RevokeUserAsync(tid, sub, now, "user_disabled", default);
            (await r.CheckAsync(Token(sub, tid, now.AddSeconds(-5)), default)).Should().NotBeNull(name);
            (await r.CheckAsync(Token(sub, tid, now), default)).Should().NotBeNull(name);
            (await r.CheckAsync(Token(sub, tid, now.AddSeconds(5)), default)).Should().BeNull(name);
            // … and an older event never weakens it.
            await r.RevokeUserAsync(tid, sub, now.AddMinutes(-10), "password_changed", default);
            (await r.CheckAsync(Token(sub, tid, now.AddSeconds(-1)), default))!.Reason.Should().Be("user_disabled", name);

            // A session revocation refuses every token of the session.
            var sid = Guid.NewGuid().ToString("D");
            await r.RevokeSessionsAsync([sid], now, "sessions_revoked", default);
            (await r.CheckAsync(Token(Guid.NewGuid().ToString("D"), tid, now.AddMinutes(1), sid), default)).Should().NotBeNull(name);

            // A suspended tenant refuses every token of the tenant until resumed.
            var other = Guid.NewGuid().ToString("D");
            await r.SuspendTenantAsync(other, now, default);
            (await r.CheckAsync(Token(Guid.NewGuid().ToString("D"), other, now.AddHours(1)), default))!.Reason.Should().Be("tenant_suspended", name);
            await r.ResumeTenantAsync(other, default);
            (await r.CheckAsync(Token(Guid.NewGuid().ToString("D"), other, now.AddHours(1)), default)).Should().BeNull(name);
        }
    }

    [Fact]
    public async Task Every_store_deduplicates_and_never_lowers_a_subjects_sequence()
    {
        foreach (var (name, _, e) in Stores())
        {
            var jti = Guid.NewGuid().ToString("N");
            var subject = Guid.NewGuid().ToString("D");
            (await e.SeenAsync(jti, default)).Should().BeFalse(name);
            (await e.LastSeqAsync("user", subject, default)).Should().Be(0, name);
            await e.MarkAsync(jti, "user", subject, 5, default);
            (await e.SeenAsync(jti, default)).Should().BeTrue(name);
            (await e.LastSeqAsync("user", subject, default)).Should().Be(5, name);
            await e.MarkAsync(Guid.NewGuid().ToString("N"), "user", subject, 3, default);
            (await e.LastSeqAsync("user", subject, default)).Should().Be(5, name + ": never lowered");
            (await e.LastSeqAsync("group", subject, default)).Should().Be(0, name + ": per subject type");
        }
    }

    [Fact]
    public async Task Two_processes_sharing_a_store_see_each_others_revocations_and_handled_events()
    {
        // The reason for a shared store: a pushed event reaches one process; the other must refuse the token and skip the event too.
        var a = new PostgresBlueIdRevocations(_data, Options);
        var b = new PostgresBlueIdRevocations(_data, Options);
        var sub = Guid.NewGuid().ToString("D");
        await a.RevokeUserAsync("t", sub, DateTimeOffset.UtcNow, "user_disabled", default);
        (await b.CheckAsync(Token(sub, "t", DateTimeOffset.UtcNow.AddSeconds(-1)), default)).Should().NotBeNull();

        var prefix = "s" + Guid.NewGuid().ToString("N")[..6] + ":";
        var ea = new ValkeyBlueIdEventStore(_redis, prefix);
        var eb = new ValkeyBlueIdEventStore(_redis, prefix);
        await ea.MarkAsync("j1", "user", sub, 1, default);
        (await eb.SeenAsync("j1", default)).Should().BeTrue();
    }

    private static ClaimsPrincipal Token(string sub, string tid, DateTimeOffset iat, string? sid = null) => new(new ClaimsIdentity(
        new[] { new Claim("sub", sub), new Claim("tid", tid), new Claim("iat", iat.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)) }
            .Concat(sid is null ? [] : [new Claim("sid", sid)]), "test"));
}
