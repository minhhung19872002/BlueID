// Example for products (docs/11 "Tham chiếu gói", several processes): the BlueID.AspNetCore stores shared through PostgreSQL.
// Copy into the product and register BEFORE AddBlueId:
//   var data = NpgsqlDataSource.Create(connectionString);
//   await PostgresBlueIdStores.EnsureSchemaAsync(data, ct);              // once, or put the DDL in your migrations
//   services.AddSingleton<IBlueIdEventStore>(new PostgresBlueIdEventStore(data));
//   services.AddSingleton<IBlueIdRevocations>(sp => new PostgresBlueIdRevocations(data, sp.GetRequiredService<IOptions<BlueIdOptions>>()));
//   services.AddBlueId(...);
// BlueID's tests compile this file and run the package's rules against a real PostgreSQL (SharedStoreTests).
using System.Security.Claims;
using BlueID.AspNetCore;
using Microsoft.Extensions.Options;
using Npgsql;

namespace BlueID.Samples.SharedStores;

/// <summary>Schema of the shared stores (any schema name of yours works; these tables are all that is needed).</summary>
public static class PostgresBlueIdStores
{
    public const string Ddl = """
        CREATE TABLE IF NOT EXISTS blueid_event_jti (jti text PRIMARY KEY, seen_at timestamptz NOT NULL);
        CREATE TABLE IF NOT EXISTS blueid_event_seq (subject text PRIMARY KEY, seq bigint NOT NULL);
        CREATE TABLE IF NOT EXISTS blueid_revocations (kind text NOT NULL, key text NOT NULL, reason text NOT NULL, toe timestamptz NOT NULL,
            PRIMARY KEY (kind, key));
        """;

    public static async Task EnsureSchemaAsync(NpgsqlDataSource data, CancellationToken ct)
    {
        await using var cmd = data.CreateCommand(Ddl);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

/// <summary>Deduplication and per-subject order kept in PostgreSQL: every process of the product sees what the others handled.</summary>
public sealed class PostgresBlueIdEventStore(NpgsqlDataSource data) : IBlueIdEventStore
{
    public async Task<bool> SeenAsync(string jti, CancellationToken ct)
    {
        await using var cmd = data.CreateCommand("SELECT EXISTS (SELECT 1 FROM blueid_event_jti WHERE jti = $1)");
        cmd.Parameters.AddWithValue(jti);
        return (bool)(await cmd.ExecuteScalarAsync(ct))!;
    }

    public async Task<long> LastSeqAsync(string subjectType, string subjectId, CancellationToken ct)
    {
        await using var cmd = data.CreateCommand("SELECT seq FROM blueid_event_seq WHERE subject = $1");
        cmd.Parameters.AddWithValue(subjectType + ":" + subjectId);
        return await cmd.ExecuteScalarAsync(ct) is long seq ? seq : 0;
    }

    public async Task MarkAsync(string jti, string subjectType, string subjectId, long seq, CancellationToken ct)
    {
        // One statement: the jti, the subject's seq raised (never lowered — GREATEST), and jtis older than 7 days dropped.
        await using var cmd = data.CreateCommand("""
            WITH j AS (INSERT INTO blueid_event_jti (jti, seen_at) VALUES ($1, now()) ON CONFLICT (jti) DO NOTHING),
                 s AS (INSERT INTO blueid_event_seq (subject, seq) VALUES ($2, $3)
                       ON CONFLICT (subject) DO UPDATE SET seq = GREATEST(blueid_event_seq.seq, EXCLUDED.seq))
            DELETE FROM blueid_event_jti WHERE seen_at < now() - interval '7 days'
            """);
        cmd.Parameters.AddWithValue(jti);
        cmd.Parameters.AddWithValue(subjectType + ":" + subjectId);
        cmd.Parameters.AddWithValue(seq);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

/// <summary>Revocations kept in PostgreSQL with the same rules as the package's in-memory store (IBlueIdRevocations remarks).</summary>
public sealed class PostgresBlueIdRevocations(NpgsqlDataSource data, IOptions<BlueIdOptions> options) : IBlueIdRevocations
{
    public Task RevokeUserAsync(string tid, string sub, DateTimeOffset toe, string reason, CancellationToken ct) =>
        // Never weakened: an older event does not replace a newer revocation.
        ExecuteAsync("""
            INSERT INTO blueid_revocations (kind, key, reason, toe) VALUES ('user', $1, $2, $3)
            ON CONFLICT (kind, key) DO UPDATE SET reason = EXCLUDED.reason, toe = EXCLUDED.toe WHERE EXCLUDED.toe >= blueid_revocations.toe
            """, ct, sub, reason, toe);

    public async Task RevokeSessionsAsync(IEnumerable<string> sids, DateTimeOffset toe, string reason, CancellationToken ct)
    {
        foreach (var sid in sids)
        {
            await ExecuteAsync("""
                INSERT INTO blueid_revocations (kind, key, reason, toe) VALUES ('session', $1, $2, $3)
                ON CONFLICT (kind, key) DO UPDATE SET reason = EXCLUDED.reason, toe = EXCLUDED.toe
                """, ct, sid, reason, toe);
        }
    }

    public Task SuspendTenantAsync(string tid, DateTimeOffset toe, CancellationToken ct) =>
        ExecuteAsync("""
            INSERT INTO blueid_revocations (kind, key, reason, toe) VALUES ('tenant', $1, 'tenant_suspended', $2)
            ON CONFLICT (kind, key) DO UPDATE SET toe = EXCLUDED.toe
            """, ct, tid, toe);

    public Task ResumeTenantAsync(string tid, CancellationToken ct) =>
        ExecuteAsync("DELETE FROM blueid_revocations WHERE kind = 'tenant' AND key = $1", ct, tid);

    public async Task<Revocation?> CheckAsync(ClaimsPrincipal token, CancellationToken ct)
    {
        var tid = token.FindFirst("tid")?.Value ?? "";
        var sid = token.FindFirst("sid")?.Value ?? "";
        var sub = token.FindFirst("sub")?.Value ?? "";
        var iat = long.TryParse(token.FindFirst("iat")?.Value, out var i) ? DateTimeOffset.FromUnixTimeSeconds(i) : DateTimeOffset.MaxValue;
        var keep = DateTimeOffset.UtcNow - options.Value.RevocationRetention;
        // Tenant first, then session, then user (tokens at or before the event); user/session rows older than the retention are ignored.
        await using var cmd = data.CreateCommand("""
            SELECT reason, toe FROM blueid_revocations
            WHERE (kind = 'tenant' AND key = $1)
               OR (kind = 'session' AND key = $2 AND toe >= $5)
               OR (kind = 'user' AND key = $3 AND toe >= $4 AND toe >= $5)
            ORDER BY CASE kind WHEN 'tenant' THEN 0 WHEN 'session' THEN 1 ELSE 2 END LIMIT 1
            """);
        cmd.Parameters.AddWithValue(tid);
        cmd.Parameters.AddWithValue(sid);
        cmd.Parameters.AddWithValue(sub);
        cmd.Parameters.AddWithValue(iat);
        cmd.Parameters.AddWithValue(keep);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new Revocation(r.GetString(0), r.GetFieldValue<DateTimeOffset>(1)) : null;
    }

    private async Task ExecuteAsync(string sql, CancellationToken ct, params object[] values)
    {
        await using var cmd = data.CreateCommand(sql);
        foreach (var v in values)
        {
            cmd.Parameters.AddWithValue(v);
        }

        await cmd.ExecuteNonQueryAsync(ct);
    }
}
