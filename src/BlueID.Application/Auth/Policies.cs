using System.Globalization;
using System.Text;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

/// <summary>
/// Reads the password and second-factor policy of a tenant (defaults when the tenant has none). Every field has a
/// reader here or in <see cref="PasswordRules"/> / sign-in (lesson 4). Platform-level query: sign-in runs before the
/// tenant of the request is known.
/// </summary>
public sealed class PolicyReader(BlueIdDbContext db)
{
    public async Task<PasswordPolicy> PasswordAsync(Guid tenantId, CancellationToken ct) =>
        await db.PasswordPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new PasswordPolicy { TenantId = tenantId };

    public async Task<MfaPolicy> MfaAsync(Guid tenantId, CancellationToken ct) =>
        await db.MfaPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new MfaPolicy { TenantId = tenantId };

    public async Task<TokenPolicy> TokenAsync(Guid tenantId, CancellationToken ct) =>
        await db.TokenPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new TokenPolicy { TenantId = tenantId };

    /// <summary>Contract 1.25: no row = on for everyone, as before (docs/00 D60).</summary>
    public async Task<SelfServiceResetPolicy> SelfServiceResetAsync(Guid tenantId, CancellationToken ct) =>
        await db.SelfServiceResetPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new SelfServiceResetPolicy { TenantId = tenantId };

    /// <summary>Contract 1.30: no row = pronouns and name pronunciation both off (docs/00 D69).</summary>
    public async Task<ProfileFieldPolicy> ProfileFieldsAsync(Guid tenantId, CancellationToken ct) =>
        await db.ProfileFieldPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new ProfileFieldPolicy { TenantId = tenantId };

    /// <summary>Contract 1.29: no row = no licence auto-claim (docs/00 D68).</summary>
    public async Task<LicenseAutoClaimPolicy> LicenseAutoClaimAsync(Guid tenantId, CancellationToken ct) =>
        await db.LicenseAutoClaimPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new LicenseAutoClaimPolicy { TenantId = tenantId };

    /// <summary>Contract 1.42: no row = no self-service sign-up (docs/00 D113).</summary>
    public async Task<SelfServiceSignUpPolicy> SelfServiceSignUpAsync(Guid tenantId, CancellationToken ct) =>
        await db.SelfServiceSignUpPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new SelfServiceSignUpPolicy { TenantId = tenantId };

    /// <summary>Contract 1.28: no row = no naming rules, no expiry (docs/00 D67).</summary>
    public async Task<GroupPolicy> GroupAsync(Guid tenantId, CancellationToken ct) =>
        await db.GroupPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? new GroupPolicy { TenantId = tenantId };
}

/// <summary>
/// Whether a password may be set for a user under the tenant's policy (PROMPT 6.1): length (in characters as people
/// see them), character classes when the tenant asks, the bundled common/breached list, the person's own name and
/// address, and the last N passwords.
/// </summary>
public sealed class PasswordRules(BlueIdDbContext db, PolicyReader policies, IPasswordHasher<User> hasher)
{
    public const int MaxLength = 256;

    public async Task ValidateAsync(User user, string password, CancellationToken ct)
    {
        var policy = await policies.PasswordAsync(user.TenantId, ct);
        var errors = Check(password, policy, user);
        if (errors.Count == 0 && policy.History > 0)
        {
            var previous = await db.Passwords.IgnoreQueryFilters()
                .Where(p => p.UserId == user.Id).OrderByDescending(p => p.CreatedAt).ThenByDescending(p => p.Id)
                .Take(policy.History).Select(p => p.Hash).ToListAsync(ct);
            if (previous.Any(h => hasher.VerifyHashedPassword(user, h, password) != PasswordVerificationResult.Failed))
            {
                errors.Add(new FieldError("password", "password_reused", Args(("count", policy.History))));
            }
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }
    }

    /// <summary>The rules that need no database (also used before a user exists).</summary>
    public static List<FieldError> Check(string password, PasswordPolicy policy, User? user)
    {
        var errors = new List<FieldError>();
        var length = new StringInfo(password).LengthInTextElements;
        var min = Math.Max(PasswordPolicy.FloorMinLength, policy.MinLength);
        if (length < min)
        {
            errors.Add(new FieldError("password", "password_too_short", Args(("min", min))));
            return errors;
        }

        if (length > MaxLength)
        {
            errors.Add(new FieldError("password", "password_too_long", Args(("max", MaxLength))));
            return errors;
        }

        if (policy.RequireClasses > 0 && Classes(password) < Math.Min(4, policy.RequireClasses))
        {
            errors.Add(new FieldError("password", "password_too_few_classes", Args(("count", Math.Min(4, policy.RequireClasses)))));
        }

        if (policy.BlocklistEnabled && PasswordBlocklist.Contains(password))
        {
            errors.Add(new FieldError("password", "password_common"));
        }

        if (BannedWords.Find(password, policy.BannedWords) is not null)
        {
            errors.Add(new FieldError("password", "password_banned_word"));
        }

        if (user is not null && ContainsName(password, user))
        {
            errors.Add(new FieldError("password", "password_contains_name"));
        }

        return errors;
    }

    private static int Classes(string p)
    {
        bool lower = false, upper = false, digit = false, other = false;
        foreach (var r in p.EnumerateRunes())
        {
            if (Rune.IsLower(r))
            {
                lower = true;
            }
            else if (Rune.IsUpper(r))
            {
                upper = true;
            }
            else if (Rune.IsDigit(r))
            {
                digit = true;
            }
            else
            {
                other = true;
            }
        }

        return (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (other ? 1 : 0);
    }

    /// <summary>The local part of the sign-in name, or a name part of 4+ letters, inside the password.</summary>
    private static bool ContainsName(string password, User user)
    {
        var p = password.ToLowerInvariant();
        var parts = new List<string>();
        var at = user.UserPrincipalName.IndexOf('@', StringComparison.Ordinal);
        if (at > 0)
        {
            parts.Add(user.UserPrincipalName[..at]);
            parts.AddRange(user.UserPrincipalName[..at].Split('.', '_', '-', '+'));
        }

        parts.AddRange((user.DisplayName ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return parts.Select(x => x.ToLowerInvariant()).Where(x => new StringInfo(x).LengthInTextElements >= 4).Any(x => p.Contains(x, StringComparison.Ordinal));
    }

    private static Dictionary<string, object?> Args(params (string Key, object? Value)[] values) => values.ToDictionary(v => v.Key, v => v.Value);
}

/// <summary>
/// The organisation's banned words (docs/00 D87): matched as a part of the password after both are folded the same way — NFKC, lower case,
/// the usual character swaps (0→o, 1→l, 3→e, 4→a, 5→s, 7→t, @→a, $→s, !→i) and without spaces or punctuation — so "Bluestar2026!" and
/// "8lue-$tar" both contain "bluestar" (when "8" is not folded, the second does not; the list is a deterrent, not a dictionary attack model).
/// </summary>
public static class BannedWords
{
    public const int MaxWords = 1000;
    public const int MinLength = 4;
    public const int MaxLength = 64;

    public static string Fold(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value.Normalize(NormalizationForm.FormKC).ToLowerInvariant())
        {
            var c = ch switch
            {
                '0' => 'o', '1' => 'l', '3' => 'e', '4' => 'a', '5' => 's', '7' => 't', '@' => 'a', '$' => 's', '!' => 'i', '|' => 'l',
                _ => ch,
            };
            if (char.IsLetterOrDigit(c))
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    /// <summary>The first banned word the password contains, or null.</summary>
    public static string? Find(string password, IReadOnlyList<string>? words)
    {
        if (words is not { Count: > 0 })
        {
            return null;
        }

        var folded = Fold(password);
        return words.FirstOrDefault(w => Fold(w) is { Length: > 0 } f && folded.Contains(f, StringComparison.Ordinal));
    }

    /// <summary>Clean and check an administrator's list: trimmed, distinct by folded form, each 4..64 characters once folded.</summary>
    public static string[] Clean(IEnumerable<string> words)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in words)
        {
            var w = Infrastructure.Text.Identifiers.CleanText(raw ?? "").Trim();
            var folded = Fold(w);
            if (folded.Length is < MinLength or > MaxLength)
            {
                throw new ValidationFailedException([new FieldError("bannedWords", "banned_word_invalid",
                    new Dictionary<string, object?> { ["min"] = MinLength, ["max"] = MaxLength })]);
            }

            if (seen.Add(folded))
            {
                list.Add(w);
            }
        }

        return list.Count > MaxWords
            ? throw new ValidationFailedException([new FieldError("bannedWords", "banned_words_too_many", new Dictionary<string, object?> { ["max"] = MaxWords })])
            : [.. list];
    }
}
