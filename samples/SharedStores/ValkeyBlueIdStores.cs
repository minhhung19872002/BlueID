// Example for products (docs/11 "Tham chiếu gói", several processes): the BlueID.AspNetCore stores shared through Valkey (or Redis).
// Copy into the product and register BEFORE AddBlueId:
//   var valkey = await ConnectionMultiplexer.ConnectAsync("valkey:6379,password=…");
//   services.AddSingleton<IBlueIdEventStore>(new ValkeyBlueIdEventStore(valkey));
//   services.AddSingleton<IBlueIdRevocations>(sp => new ValkeyBlueIdRevocations(valkey, sp.GetRequiredService<IOptions<BlueIdOptions>>()));
//   services.AddBlueId(...);
// Valkey must keep its data across restarts for revocations (AOF or RDB), or a restart forgets them for up to the retention.
// BlueID's tests compile this file and run the package's rules against a real Valkey (SharedStoreTests).
using System.Security.Claims;
using BlueID.AspNetCore;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace BlueID.Samples.SharedStores;

/// <summary>Deduplication and per-subject order kept in Valkey.</summary>
public sealed class ValkeyBlueIdEventStore(IConnectionMultiplexer valkey, string prefix = "blueid:") : IBlueIdEventStore
{
    // Raise the subject's seq, never lower it (one atomic step).
    private const string RaiseSeq = """
        local current = tonumber(redis.call('GET', KEYS[1]) or '0')
        if tonumber(ARGV[1]) > current then redis.call('SET', KEYS[1], ARGV[1]) end
        return 1
        """;

    public async Task<bool> SeenAsync(string jti, CancellationToken ct) => await valkey.GetDatabase().KeyExistsAsync(prefix + "jti:" + jti);

    public async Task<long> LastSeqAsync(string subjectType, string subjectId, CancellationToken ct) =>
        (long?)await valkey.GetDatabase().StringGetAsync(prefix + "seq:" + subjectType + ":" + subjectId) ?? 0;

    public async Task MarkAsync(string jti, string subjectType, string subjectId, long seq, CancellationToken ct)
    {
        var db = valkey.GetDatabase();
        await db.StringSetAsync(prefix + "jti:" + jti, 1, TimeSpan.FromDays(7));
        await db.ScriptEvaluateAsync(RaiseSeq, [prefix + "seq:" + subjectType + ":" + subjectId], [seq]);
    }
}

/// <summary>Revocations kept in Valkey with the same rules as the package's in-memory store (IBlueIdRevocations remarks).</summary>
public sealed class ValkeyBlueIdRevocations(IConnectionMultiplexer valkey, IOptions<BlueIdOptions> options, string prefix = "blueid:") : IBlueIdRevocations
{
    // A user revocation is never weakened: keep the later toe (ARGV[2], unix seconds).
    private const string RevokeLater = """
        local old = redis.call('HGET', KEYS[1], 'toe')
        if old and tonumber(old) > tonumber(ARGV[2]) then return 0 end
        redis.call('HSET', KEYS[1], 'reason', ARGV[1], 'toe', ARGV[2])
        redis.call('EXPIRE', KEYS[1], ARGV[3])
        return 1
        """;

    private long Retention => (long)options.Value.RevocationRetention.TotalSeconds;

    public async Task RevokeUserAsync(string tid, string sub, DateTimeOffset toe, string reason, CancellationToken ct) =>
        await valkey.GetDatabase().ScriptEvaluateAsync(RevokeLater, [prefix + "rev:user:" + sub], [reason, toe.ToUnixTimeSeconds(), Retention]);

    public async Task RevokeSessionsAsync(IEnumerable<string> sids, DateTimeOffset toe, string reason, CancellationToken ct)
    {
        var db = valkey.GetDatabase();
        foreach (var sid in sids)
        {
            await db.HashSetAsync(prefix + "rev:session:" + sid, [new("reason", reason), new("toe", toe.ToUnixTimeSeconds())]);
            await db.KeyExpireAsync(prefix + "rev:session:" + sid, options.Value.RevocationRetention);
        }
    }

    // Tenant suspensions never expire by themselves: only tenant.resumed lifts them.
    public async Task SuspendTenantAsync(string tid, DateTimeOffset toe, CancellationToken ct) =>
        await valkey.GetDatabase().HashSetAsync(prefix + "rev:tenant:" + tid, [new("reason", "tenant_suspended"), new("toe", toe.ToUnixTimeSeconds())]);

    public async Task ResumeTenantAsync(string tid, CancellationToken ct) => await valkey.GetDatabase().KeyDeleteAsync(prefix + "rev:tenant:" + tid);

    public async Task<Revocation?> CheckAsync(ClaimsPrincipal token, CancellationToken ct)
    {
        var db = valkey.GetDatabase();
        if (token.FindFirst("tid")?.Value is { } tid && await ReadAsync(db, prefix + "rev:tenant:" + tid) is { } t)
        {
            return t;
        }

        if (token.FindFirst("sid")?.Value is { } sid && await ReadAsync(db, prefix + "rev:session:" + sid) is { } s)
        {
            return s;
        }

        // Tokens issued at or before the event are refused.
        return token.FindFirst("sub")?.Value is { } sub && await ReadAsync(db, prefix + "rev:user:" + sub) is { } u &&
               long.TryParse(token.FindFirst("iat")?.Value, out var iat) && DateTimeOffset.FromUnixTimeSeconds(iat) <= u.Toe
            ? u
            : null;
    }

    private static async Task<Revocation?> ReadAsync(IDatabase db, string key)
    {
        var fields = await db.HashGetAsync(key, ["reason", "toe"]);
        return fields[0].IsNull ? null : new Revocation(fields[0]!, DateTimeOffset.FromUnixTimeSeconds((long)fields[1]));
    }
}
