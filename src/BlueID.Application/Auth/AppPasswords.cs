using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

public sealed record AppPasswordDto(Guid Id, string Name, Guid ResourceId, string ResourceName, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt, string? LastUsedIp);

public sealed record NewAppPassword(AppPasswordDto AppPassword, string Password);

public sealed record AppPasswordCheck(bool Valid, Guid? Sub, Guid? Tid, Guid? AppPasswordId, string? Reason);

/// <summary>
/// App passwords (PROMPT 3) for protocols that cannot do OAuth. Each is bound to one product resource; the product
/// checks it through /internal/v1/app-passwords/verify with the same account, tenant and policy rules as the web
/// sign-in (lesson 8), and guessing is slowed per account and per client IP.
/// </summary>
public sealed class AppPasswords(BlueIdDbContext db, MasterKey master, PolicyReader policies, IDirectoryWriter writer, Access.ConditionalAccess access,
    SignInService signIn, TimeProvider clock)
{
    public const string Purpose = "app-passwords";
    public const int MaxPerUser = 20;
    private const string Alphabet = "abcdefghijkmnopqrstuvwxyz";

    public async Task<IReadOnlyList<AppPasswordDto>> ListAsync(Guid userId, CancellationToken ct) =>
        await (from a in db.AppPasswords.IgnoreQueryFilters()
               join r in db.ApiResources.IgnoreQueryFilters() on a.ResourceId equals r.Id
               where a.UserId == userId && a.RevokedAt == null && a.DeletedAt == null
               orderby a.CreatedAt, a.Id
               select new AppPasswordDto(a.Id, a.Name, a.ResourceId, r.Name, a.CreatedAt, a.LastUsedAt, a.LastUsedIp)).ToListAsync(ct);

    public async Task<NewAppPassword> CreateAsync(User user, Guid resourceId, string? name, Actor actor, CancellationToken ct)
    {
        if (!(await policies.MfaAsync(user.TenantId, ct)).AppPasswordsAllowed)
        {
            throw AppException.Forbidden("app_passwords_disabled");
        }

        var resource = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(r => r.Id == resourceId && r.DeletedAt == null, ct)
                       ?? throw AppException.NotFound("resource_not_found");
        if (await db.AppPasswords.IgnoreQueryFilters().CountAsync(a => a.UserId == user.Id && a.RevokedAt == null && a.DeletedAt == null, ct) >= MaxPerUser)
        {
            throw AppException.Conflict("app_passwords_too_many");
        }

        // 16 letters ≈ 75 bits, shown in groups of four; spaces and dashes are ignored when it is checked.
        var raw = new string(RandomNumberGenerator.GetItems<char>(Alphabet, 16));
        var row = new AppPassword
        {
            TenantId = user.TenantId, UserId = user.Id, ResourceId = resourceId, Name = MfaService.CleanName(name, resource.Name), Hash = Hash(user.Id, raw),
        };
        await writer.AddAppPasswordAsync(user.TenantId, row, actor, ct);
        return new NewAppPassword(new AppPasswordDto(row.Id, row.Name, resourceId, resource.Name, row.CreatedAt, null, null),
            string.Join(' ', Enumerable.Range(0, 4).Select(i => raw.Substring(i * 4, 4))));
    }

    /// <summary>docs/05 10: valid only for the calling product's resource; any account/tenant problem reads as "invalid".</summary>
    public async Task<AppPasswordCheck> VerifyAsync(string username, string password, string? clientIp, Guid resourceId, CancellationToken ct, string? clientId = null)
    {
        var now = clock.GetUtcNow();
        User? user = null;
        Tenant? tenant = null;
        if (Identifiers.TryNormalizeAddress(username ?? "", out var upn))
        {
            user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.UserPrincipalName == upn && u.DeletedAt == null, ct);
            tenant = user is null ? null : await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        }

        var typed = Normalize(password);
        var hash = Hash(user?.Id ?? Guid.Empty, typed);
        // BUG-102: a name that does not exist goes the same way as one that does — same lookups, same counting, "locked" after the same
        // number of tries — so neither the answer nor its time tells whether the account exists. Unknown names count under a hash of the name.
        var subject = user is not null ? "u:" + user.Id.ToString("N")
            : "n:" + Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(upn ?? username ?? "")))[..32];
        var pairKey = $"ap:{subject}|ip:{SignInService.GuessingKeyOf(clientIp)}";
        var accountKey = $"ap:{subject}";
        if (await db.Lockouts.AsNoTracking().AnyAsync(l => (l.Key == pairKey || l.Key == accountKey) && l.Until > now, ct))
        {
            return new AppPasswordCheck(false, null, null, null, "locked");
        }

        var owner = user?.Id ?? Guid.Empty;
        var candidates = await db.AppPasswords.IgnoreQueryFilters()
            .Where(a => a.UserId == owner && a.ResourceId == resourceId && a.RevokedAt == null && a.DeletedAt == null).ToListAsync(ct);
        if (user is null)
        {
            await FailAsync(pairKey, Guid.Empty, SignInService.FreeFailures, ct);
            await FailAsync(accountKey, Guid.Empty, SignInService.FreeAccountFailures, ct);
            return new AppPasswordCheck(false, null, null, null, "invalid");
        }

        AppPassword? match = null;
        foreach (var c in candidates)
        {
            if (CryptographicOperations.FixedTimeEquals(c.Hash, hash))
            {
                match = c;
            }
        }

        if (match is null)
        {
            await FailAsync(pairKey, user.TenantId, SignInService.FreeFailures, ct);
            await FailAsync(accountKey, user.TenantId, SignInService.FreeAccountFailures, ct);
            return new AppPasswordCheck(false, null, null, null, "invalid");
        }

        // Same rules as the web sign-in (lesson 8): account and tenant state, then the tenant's policy.
        if (SignInService.AccountGate(user, tenant) is not null)
        {
            return new AppPasswordCheck(false, null, null, null, "invalid");
        }

        // docs/00 D42 (BUG-083): a federated domain's people are switched off at their IdP; an app password would outlive that.
        if (await signIn.IsFederatedDomainAsync(user, ct))
        {
            return new AppPasswordCheck(false, null, null, null, "federated_domain");
        }

        if (!(await policies.MfaAsync(user.TenantId, ct)).AppPasswordsAllowed)
        {
            return new AppPasswordCheck(false, null, null, null, "disabled_by_policy");
        }

        // Conditional access (docs/00 D23): app passwords are the "legacy" client type; any MFA requirement blocks them.
        var decision = await access.EvaluateAsync(new Access.AccessContext(user, clientId, clientIp, Access.ClientTypes.Legacy, ["pwd"]), ct);
        if (decision.Block)
        {
            await signIn.LogPolicyBlockAsync(user, clientId, null, clientIp, "app-password", decision, ct);
            return new AppPasswordCheck(false, null, null, null, "blocked_by_policy");
        }

        await db.AppPasswords.IgnoreQueryFilters().Where(a => a.Id == match.Id)
            .ExecuteUpdateAsync(a => a.SetProperty(x => x.LastUsedAt, now).SetProperty(x => x.LastUsedIp, clientIp), ct);
        await db.Lockouts.Where(l => l.Key == pairKey || l.Key == accountKey).ExecuteDeleteAsync(ct);
        return new AppPasswordCheck(true, user.Id, user.TenantId, match.Id, null);
    }

    private async Task FailAsync(string key, Guid tenantId, int free, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var failures = await db.Database.SqlQuery<int>($"""
            INSERT INTO auth.lockouts (key, tenant_id, failures, until, updated_at) VALUES ({key}, {tenantId}, 1, NULL, {now})
            ON CONFLICT (key) DO UPDATE SET failures = auth.lockouts.failures + 1, updated_at = {now}
            RETURNING failures AS value
            """).ToListAsync(ct);
        var delay = SignInService.DelayAfter(failures[0], free);
        if (delay > TimeSpan.Zero)
        {
            await db.Lockouts.Where(l => l.Key == key).ExecuteUpdateAsync(l => l.SetProperty(x => x.Until, now + delay), ct);
        }
    }

    private static string Normalize(string? p) => new string((p ?? "").Where(c => c is not (' ' or '-')).Take(64).ToArray()).ToLowerInvariant();

    private byte[] Hash(Guid userId, string password)
    {
        var data = new byte[16 + Encoding.UTF8.GetByteCount(password)];
        userId.TryWriteBytes(data);
        Encoding.UTF8.GetBytes(password, data.AsSpan(16));
        return HMACSHA256.HashData(master.Derive(Purpose, 32), data);
    }
}
