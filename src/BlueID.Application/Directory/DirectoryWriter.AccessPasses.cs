using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// docs/00 D91: gives the person a temporary access pass (replacing any earlier one) and returns its code — the only time it is seen.
    /// Members only (guests sign in at home, resource accounts never).
    /// </summary>
    Task<(TemporaryAccessPass Pass, string Code)> CreateTemporaryAccessPassAsync(Guid tenantId, Guid userId, DateTimeOffset? startsAt, int lifetimeMinutes,
        bool oneTime, Actor actor, CancellationToken ct);

    Task DeleteTemporaryAccessPassAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);
}

/// <summary>Codes and limits of temporary access passes (docs/00 D91).</summary>
public static class TemporaryAccessPasses
{
    public const int MinLifetimeMinutes = 10;
    public const int MaxLifetimeMinutes = 24 * 60;
    public const int CodeLength = 16;

    /// <summary>Letters and digits that cannot be mistaken for one another when read aloud or copied (no 0/O, 1/l/I).</summary>
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    public static string NewCode() => RandomNumberGenerator.GetString(Alphabet, CodeLength);

    /// <summary>SHA-256 of the code: it carries about 93 random bits, so no slow hash is needed.</summary>
    public static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

    /// <summary>Whether the text typed could be a pass at all (cheap check before reading the database).</summary>
    public static bool LooksLikeCode(string? text) => text is { Length: CodeLength } && text.All(c => Alphabet.Contains(c, StringComparison.Ordinal));

    public static bool Matches(TemporaryAccessPass pass, string typed) => CryptographicOperations.FixedTimeEquals(pass.Hash, Hash(typed));
}

public sealed partial class DirectoryWriter
{
    public async Task<(TemporaryAccessPass Pass, string Code)> CreateTemporaryAccessPassAsync(Guid tenantId, Guid userId, DateTimeOffset? startsAt,
        int lifetimeMinutes, bool oneTime, Actor actor, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var errors = new List<FieldError>();
        if (lifetimeMinutes is < TemporaryAccessPasses.MinLifetimeMinutes or > TemporaryAccessPasses.MaxLifetimeMinutes)
        {
            errors.Add(new FieldError("lifetimeMinutes", "access_pass_lifetime_invalid"));
        }

        var start = startsAt ?? now;
        if (start < now.AddMinutes(-5) || start > now.AddDays(30))
        {
            errors.Add(new FieldError("startsAt", "access_pass_start_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        var user = await FindUserAsync(tenantId, userId, ct);
        EnsureCanSignIn(user);
        if (user.AccountType != AccountType.Member)
        {
            throw AppException.Unprocessable("access_pass_members_only");
        }

        var code = TemporaryAccessPasses.NewCode();
        return await InTransactionAsync(async () =>
        {
            await LockUserAsync(userId, ct);
            // The earlier pass stops working the moment a new one exists.
            await db.TemporaryAccessPasses.IgnoreQueryFilters().Where(p => p.UserId == userId).ExecuteDeleteAsync(ct);
            var pass = new TemporaryAccessPass
            {
                TenantId = tenantId, UserId = userId, Hash = TemporaryAccessPasses.Hash(code), StartsAt = start,
                ExpiresAt = start.AddMinutes(lifetimeMinutes), OneTime = oneTime, CreatedBy = actor.UserId,
            };
            db.TemporaryAccessPasses.Add(pass);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.access_pass_created", "user", userId, null,
                new { passId = pass.Id, pass.StartsAt, pass.ExpiresAt, pass.OneTime }), ct);
            return (pass, code);
        }, ct);
    }

    public async Task DeleteTemporaryAccessPassAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            var n = await db.TemporaryAccessPasses.IgnoreQueryFilters().Where(p => p.UserId == userId && p.TenantId == tenantId).ExecuteDeleteAsync(ct);
            if (n == 0)
            {
                throw AppException.NotFound("access_pass_not_found");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "user.access_pass_deleted", "user", userId, null, null), ct);
            return true;
        }, ct);
    }
}
