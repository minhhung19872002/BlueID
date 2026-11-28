using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Infrastructure.Security;

/// <summary>One loaded signing key.</summary>
public sealed record LoadedKey(string Kid, string Algorithm, SigningKeyStatus Status, SecurityKey Key);

/// <summary>
/// Signing keys of the deployment (PROMPT 7, docs/00 D15). Every node keeps the current set in memory and reloads it from
/// keys.signing_keys every <see cref="RefreshInterval"/>; when the set changes, <see cref="GetChangeToken"/> fires and
/// OpenIddict rebuilds its options, so a rotation reaches every node without a restart. Rotation itself runs on one node
/// at a time (advisory lock) in <see cref="RotateAsync"/>.
/// </summary>
public sealed class KeyRing(IServiceScopeFactory scopes, MasterKey master, TimeProvider clock, ILogger<KeyRing> log) : IDisposable
{
    public const string Purpose = "signing-keys";
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromSeconds(30);
    /// <summary>A key is published at least this long before it signs (PROMPT 7).</summary>
    public static readonly TimeSpan PublishBeforeUse = TimeSpan.FromHours(48);
    public static readonly TimeSpan ActiveFor = TimeSpan.FromDays(90);
    /// <summary>Kept for validation and in JWKS after it stops signing: the longest token it may have signed (refresh tokens, 90 days) plus margin.</summary>
    public static readonly TimeSpan RetireAfter = TimeSpan.FromDays(91);
    private const long RotationLockKey = 0x426C75654944_4B52; // "BlueID" + "KR"
    /// <summary>Every algorithm has its own ACTIVE/NEXT/RETIRING keys (docs/00 D20). RS256 is the default signer.</summary>
    public static readonly string[] Algorithms = ["RS256", "ES256"];

    private volatile IReadOnlyList<LoadedKey> _keys = [];
    private CancellationTokenSource _changed = new();
    private readonly Lock _gate = new();

    public IReadOnlyList<LoadedKey> Keys => _keys;

    /// <summary>The RS256 key that signs now (tokens by default, logout tokens, security events).</summary>
    public LoadedKey Active => ActiveOf("RS256");

    /// <summary>The key of an algorithm that signs now.</summary>
    public LoadedKey ActiveOf(string algorithm) =>
        _keys.FirstOrDefault(k => k.Status == SigningKeyStatus.Active && k.Algorithm == algorithm) ?? throw new InvalidOperationException($"No active {algorithm} signing key.");

    public IChangeToken GetChangeToken()
    {
        lock (_gate)
        {
            return new CancellationChangeToken(_changed.Token);
        }
    }

    /// <summary>First start of a deployment: an ACTIVE key (nothing was published before, so no 48 h wait) and its NEXT.</summary>
    public async Task EnsureAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock({0})", [RotationLockKey], ct);
        var now = clock.GetUtcNow();
        foreach (var alg in Algorithms)
        {
            if (!await db.SigningKeys.AnyAsync(k => k.Status == SigningKeyStatus.Active && k.Algorithm == alg, ct))
            {
                // A new algorithm on an existing deployment starts the same way: nothing signed with it yet, nothing to wait for.
                db.SigningKeys.Add(NewKey(SigningKeyStatus.Active, now, alg));
                log.LogWarning("No active {Algorithm} signing key: created one", alg);
            }

            if (!await db.SigningKeys.AnyAsync(k => k.Status == SigningKeyStatus.Next && k.Algorithm == alg, ct))
            {
                db.SigningKeys.Add(NewKey(SigningKeyStatus.Next, now, alg));
            }
        }

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        await ReloadAsync(ct);
    }

    /// <summary>
    /// Scheduled rotation: NEXT becomes ACTIVE once ACTIVE is 90 days old and NEXT has been published for 48 hours; the old
    /// ACTIVE becomes RETIRING (still published and accepted) until <see cref="RetireAfter"/>; a new NEXT is created.
    /// Returns true when something changed.
    /// </summary>
    public async Task<bool> RotateAsync(CancellationToken ct) => await RotateAsync(null, ct);

    /// <summary>
    /// Rotation on demand by a platform administrator (PROMPT 6.8): the NEXT key of <paramref name="algorithm"/> becomes ACTIVE
    /// now, whatever the age of the ACTIVE one — but never before NEXT has been published for 48 hours (PROMPT 7).
    /// Returns false when NEXT is not old enough yet.
    /// </summary>
    public async Task<bool> RotateNowAsync(string algorithm, CancellationToken ct)
    {
        if (!Algorithms.Contains(algorithm, StringComparer.Ordinal))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        return await RotateAsync(algorithm, ct);
    }

    private async Task<bool> RotateAsync(string? forced, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock({0})", [RotationLockKey], ct);
        var now = clock.GetUtcNow();
        var changed = false;
        foreach (var old in await db.SigningKeys.Where(k => k.Status == SigningKeyStatus.Retiring && k.RetireAt <= now).ToListAsync(ct))
        {
            old.Status = SigningKeyStatus.Retired;
            old.PrivateKeyEncrypted = []; // nothing can sign with it any more
            changed = true;
        }

        foreach (var alg in Algorithms)
        {
            var active = await db.SigningKeys.FirstOrDefaultAsync(k => k.Status == SigningKeyStatus.Active && k.Algorithm == alg, ct);
            var next = await db.SigningKeys.FirstOrDefaultAsync(k => k.Status == SigningKeyStatus.Next && k.Algorithm == alg, ct);
            if (active is not null && next is not null && (active.ActivatedAt + ActiveFor <= now || forced == alg) && next.CreatedAt + PublishBeforeUse <= now)
            {
                active.Status = SigningKeyStatus.Retiring;
                active.RetireAt = now + RetireAfter;
                await db.SaveChangesAsync(ct); // free the "one ACTIVE" slot before promoting
                next.Status = SigningKeyStatus.Active;
                next.ActivatedAt = now;
                await db.SaveChangesAsync(ct);
                log.LogInformation("Signing key rotated: {Old} retiring, {New} active", active.Kid, next.Kid);
                next = null;
                changed = true;
            }

            if (next is null && !await db.SigningKeys.AnyAsync(k => k.Status == SigningKeyStatus.Next && k.Algorithm == alg, ct))
            {
                db.SigningKeys.Add(NewKey(SigningKeyStatus.Next, now, alg));
                changed = true;
            }
        }

        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        if (changed)
        {
            await ReloadAsync(ct);
        }

        return changed;
    }

    /// <summary>Reads the published keys; fires the change token when the set (kid + status) differs.</summary>
    public async Task ReloadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var rows = await db.SigningKeys.AsNoTracking()
            .Where(k => k.Status == SigningKeyStatus.Active || k.Status == SigningKeyStatus.Next || k.Status == SigningKeyStatus.Retiring)
            .ToListAsync(ct);
        // The RS256 ACTIVE key first: OpenIddict signs with the first credential of the list (docs/00 D15); ES256 is chosen
        // per application (docs/00 D20).
        var ordered = rows.OrderBy(r => r.Algorithm == "RS256" ? 0 : 1).ThenBy(r => r.Status switch { SigningKeyStatus.Active => 0, SigningKeyStatus.Next => 1, _ => 2 })
            .ThenBy(r => r.CreatedAt).ToList();
        var signature = string.Join('|', ordered.Select(r => r.Kid + ":" + r.Status));
        if (signature == string.Join('|', _keys.Select(k => k.Kid + ":" + k.Status)))
        {
            return;
        }

        _keys = ordered.Select(r => new LoadedKey(r.Kid, r.Algorithm, r.Status, ToSecurityKey(r))).ToList();
        CancellationTokenSource previous;
        lock (_gate)
        {
            previous = _changed;
            _changed = new CancellationTokenSource();
        }

        log.LogInformation("Signing keys loaded: {Keys}", signature);
        await previous.CancelAsync();
        previous.Dispose();
    }

    private SecurityKey ToSecurityKey(SigningKey row)
    {
        var pkcs8 = master.Decrypt(Purpose, row.PrivateKeyEncrypted);
        if (row.Algorithm == "ES256")
        {
            var ec = ECDsa.Create();
            ec.ImportPkcs8PrivateKey(pkcs8, out _);
            return new ECDsaSecurityKey(ec) { KeyId = row.Kid };
        }

        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(pkcs8, out _);
        return new RsaSecurityKey(rsa) { KeyId = row.Kid };
    }

    private SigningKey NewKey(SigningKeyStatus status, DateTimeOffset now, string algorithm)
    {
        var kid = now.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture) + "-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6));
        byte[] pkcs8;
        string jwk;
        if (algorithm == "ES256")
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var q = ec.ExportParameters(false).Q;
            jwk = JsonSerializer.Serialize(new { kty = "EC", use = "sig", alg = "ES256", kid, crv = "P-256", x = Base64UrlEncoder.Encode(q.X), y = Base64UrlEncoder.Encode(q.Y) });
            pkcs8 = ec.ExportPkcs8PrivateKey();
        }
        else
        {
            using var rsa = RSA.Create(3072);
            var p = rsa.ExportParameters(false);
            jwk = JsonSerializer.Serialize(new { kty = "RSA", use = "sig", alg = "RS256", kid, n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) });
            pkcs8 = rsa.ExportPkcs8PrivateKey();
        }

        return new SigningKey
        {
            Kid = kid,
            Algorithm = algorithm,
            PrivateKeyEncrypted = master.Encrypt(Purpose, pkcs8),
            PublicJwk = jwk,
            Status = status,
            CreatedAt = now,
            ActivatedAt = status == SigningKeyStatus.Active ? now : null,
        };
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _changed.Dispose();
        }
    }
}
