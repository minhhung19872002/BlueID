using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

public sealed record TotpEnrolment(Guid MethodId, string Secret, string OtpAuthUri, string QrDataUri);

/// <summary>Result of one second-factor attempt. <see cref="Amr"/> are the RFC 8176 values it adds; the code is for the log.</summary>
public sealed record FactorResult(bool Ok, IReadOnlyList<string> Amr, string? FailureCode, MfaMethod? Method = null)
{
    public static FactorResult Fail(string code) => new(false, [], code);
}

/// <summary>
/// Second factors other than WebAuthn (PROMPT 6.1): TOTP (RFC 6238, QR code), one-time codes by mail (only when the
/// tenant allows it), recovery codes. Secrets are encrypted (TOTP) or keyed-hashed (codes) at rest; every code is
/// single-use; wrong codes count against the account with growing delays (<see cref="FactorLimiter"/>).
/// </summary>
public sealed class MfaService(
    BlueIdDbContext db, MasterKey master, IDirectoryWriter writer, PolicyReader policies, MailQueue mail, SecurityNotices notices,
    FactorLimiter limiter, TimeProvider clock)
{
    public const string TotpPurpose = "mfa-totp";
    public const string Issuer = "BlueID";
    public const int MaxMethodsPerType = 5;
    public const int RecoveryCodeCount = 10;
    public static readonly TimeSpan EnrolmentLifetime = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan EmailCodeLifetime = TimeSpan.FromMinutes(10);
    public const int EmailCodeAttempts = 5;
    private static readonly TimeSpan EmailResendGap = TimeSpan.FromSeconds(30);
    private const int EmailCodesPerHour = 5;
    private const string RecoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789";

    /// <summary>Confirmed methods that count as a second factor (recovery codes are a fallback, not a method).</summary>
    public async Task<List<MfaMethod>> FactorsAsync(User user, CancellationToken ct)
    {
        var policy = await policies.MfaAsync(user.TenantId, ct);
        return await db.MfaMethods.IgnoreQueryFilters()
            .Where(m => m.UserId == user.Id && m.DeletedAt == null && m.ConfirmedAt != null && m.Type != MfaMethodType.RecoveryCodes &&
                        (m.Type != MfaMethodType.EmailOtp || policy.EmailOtpAllowed))
            .OrderByDescending(m => m.IsDefault).ThenBy(m => m.CreatedAt).ThenBy(m => m.Id).ToListAsync(ct);
    }

    public async Task<int> RecoveryCodesLeftAsync(Guid userId, CancellationToken ct) =>
        await db.RecoveryCodes.IgnoreQueryFilters().CountAsync(c => c.UserId == userId && c.DeletedAt == null && c.UsedAt == null, ct);

    // ---------- TOTP ----------

    public async Task<TotpEnrolment> BeginTotpAsync(User user, string? name, CancellationToken ct)
    {
        await EnsureRoomAsync(user.Id, MfaMethodType.Totp, ct);
        await DropUnconfirmedAsync(user.Id, MfaMethodType.Totp, ct);
        var secret = Totp.NewSecret();
        var row = new MfaMethod
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            Type = MfaMethodType.Totp,
            Name = CleanName(name, "Authenticator app"),
            SecretEncrypted = master.Encrypt(TotpPurpose, secret),
        };
        db.MfaMethods.Add(row);
        await db.SaveChangesAsync(ct);
        var uri = Totp.OtpAuthUri(Issuer, user.UserPrincipalName, secret);
        var svg = Net.Codecrete.QrCodeGenerator.QrCode.EncodeText(uri, Net.Codecrete.QrCodeGenerator.QrCode.Ecc.Medium).ToSvgString(4, "#000000", "#ffffff");
        return new TotpEnrolment(row.Id, Base32.Encode(secret), uri, "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svg)));
    }

    /// <summary>Confirms an enrolment with a first code; returns new recovery codes when this is the person's first factor.</summary>
    public async Task<IReadOnlyList<string>?> ConfirmTotpAsync(User user, Guid methodId, string code, Actor actor, CancellationToken ct)
    {
        var row = await PendingAsync(user.Id, methodId, MfaMethodType.Totp, ct);
        if (!await limiter.TryAttemptAsync(user, ct))
        {
            throw AppException.Unprocessable("mfa_locked");
        }

        var step = Totp.Match(master.Decrypt(TotpPurpose, row.SecretEncrypted!), code, clock.GetUtcNow(), row.TotpPeriod ?? Totp.PeriodSeconds, row.TotpDigits ?? Totp.Digits);
        if (step is null)
        {
            throw new ValidationFailedException([new FieldError("code", "mfa_code_invalid")]);
        }

        row.LastUsedStep = step;
        await limiter.ResetAsync(user.Id, ct);
        return await ConfirmAsync(user, row, actor, ct);
    }

    public async Task<FactorResult> VerifyTotpAsync(User user, string code, CancellationToken ct)
    {
        if (!await limiter.TryAttemptAsync(user, ct))
        {
            return FactorResult.Fail("mfa_locked");
        }

        var now = clock.GetUtcNow();
        var methods = await db.MfaMethods.IgnoreQueryFilters().AsNoTracking()
            .Where(m => m.UserId == user.Id && m.Type == MfaMethodType.Totp && m.ConfirmedAt != null && m.DeletedAt == null).ToListAsync(ct);
        MfaMethod? matched = null;
        long matchedStep = 0;
        foreach (var m in methods)
        {
            // Every method is tried so the time taken does not tell which one matched.
            if (Totp.Match(master.Decrypt(TotpPurpose, m.SecretEncrypted!), code, now, m.TotpPeriod ?? Totp.PeriodSeconds, m.TotpDigits ?? Totp.Digits) is { } step &&
                matched is null)
            {
                matched = m;
                matchedStep = step;
            }
        }

        if (matched is null)
        {
            return FactorResult.Fail("mfa_code_invalid");
        }

        // Single use: the step only moves forward, atomically (two parallel uses of one code: one wins).
        var n = await db.Database.ExecuteSqlAsync($"""
            UPDATE auth.mfa_methods SET last_used_step = {matchedStep}, last_used_at = {now}
            WHERE id = {matched.Id} AND (last_used_step IS NULL OR last_used_step < {matchedStep})
            """, ct);
        if (n == 0)
        {
            return FactorResult.Fail("mfa_code_reused");
        }

        await limiter.ResetAsync(user.Id, ct);
        return new FactorResult(true, ["otp"], null, matched);
    }

    /// <summary>
    /// docs/00 D94 (docs/13 row 5j): an administrator registers a person's hardware OATH (TOTP) token — serial, base32 secret as the vendor
    /// delivers it, 30/60-second step, 6/8 digits — proved by a code the token shows now (a mistyped secret never becomes a method).
    /// No recovery codes are made here (the administrator would see them); the person makes them with their next method.
    /// </summary>
    public async Task<MfaMethod> ImportHardwareOathAsync(User user, string? serial, string? secretBase32, int period, int digits, string? code, Actor actor,
        CancellationToken ct)
    {
        var errors = new List<FieldError>();
        var cleanSerial = serial?.Trim();
        if (cleanSerial is not { Length: >= 1 and <= 64 } || cleanSerial.Any(char.IsControl))
        {
            errors.Add(new FieldError("serial", "oath_serial_invalid"));
        }

        if (period is not (30 or 60) || digits is not (6 or 8))
        {
            errors.Add(new FieldError(period is not (30 or 60) ? "period" : "digits", "oath_settings_invalid"));
        }

        byte[]? secret = null;
        try
        {
            secret = Base32.Decode((secretBase32 ?? "").Replace(" ", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToUpperInvariant());
        }
        catch (FormatException)
        {
        }

        if (secret is not { Length: >= 10 and <= 64 })
        {
            errors.Add(new FieldError("secret", "oath_secret_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        await EnsureRoomAsync(user.Id, MfaMethodType.Totp, ct);
        var step = Totp.Match(secret, code ?? "", clock.GetUtcNow(), period, digits);
        if (step is null)
        {
            throw new ValidationFailedException([new FieldError("code", "mfa_code_invalid")]);
        }

        var row = new MfaMethod
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            Type = MfaMethodType.Totp,
            Name = CleanName("Hardware token " + cleanSerial, "Hardware token"),
            SecretEncrypted = master.Encrypt(TotpPurpose, secret),
            HardwareSerial = cleanSerial,
            TotpPeriod = period,
            TotpDigits = digits,
            LastUsedStep = step,
        };
        await writer.AddMfaMethodAsync(user.TenantId, user.Id, row, [], actor, ct);
        return row;
    }

    // ---------- E-mail codes ----------

    public async Task<Guid> BeginEmailAsync(User user, string address, CancellationToken ct)
    {
        var policy = await policies.MfaAsync(user.TenantId, ct);
        if (!policy.EmailOtpAllowed)
        {
            throw AppException.Forbidden("mfa_email_not_allowed");
        }

        if (!Identifiers.TryNormalizeAddress(address, out var to))
        {
            throw new ValidationFailedException([new FieldError("email", "email_invalid")]);
        }

        if (await db.MfaMethods.IgnoreQueryFilters().AnyAsync(m => m.UserId == user.Id && m.Type == MfaMethodType.EmailOtp && m.ConfirmedAt != null && m.DeletedAt == null, ct))
        {
            throw AppException.Conflict("mfa_email_exists");
        }

        await DropUnconfirmedAsync(user.Id, MfaMethodType.EmailOtp, ct);
        var row = new MfaMethod { TenantId = user.TenantId, UserId = user.Id, Type = MfaMethodType.EmailOtp, Name = to, Email = to };
        db.MfaMethods.Add(row);
        await db.SaveChangesAsync(ct);
        await SendCodeAsync(user, row.Id, to, ct);
        return row.Id;
    }

    public async Task<IReadOnlyList<string>?> ConfirmEmailAsync(User user, Guid methodId, string code, Actor actor, CancellationToken ct)
    {
        var row = await PendingAsync(user.Id, methodId, MfaMethodType.EmailOtp, ct);
        var r = await CheckEmailCodeAsync(user, methodId, code, ct);
        if (!r.Ok)
        {
            throw new ValidationFailedException([new FieldError("code", r.FailureCode == "mfa_locked" ? "mfa_locked" : "mfa_code_invalid")]);
        }

        return await ConfirmAsync(user, row, actor, ct);
    }

    /// <summary>
    /// Sends a sign-in code to the person's enrolled address, or — for the extra challenge after suspicious traffic
    /// (docs/00 D17) — to their primary address when they have no second factor (methodId null).
    /// </summary>
    public async Task<bool> SendSignInCodeAsync(User user, Guid? methodId, CancellationToken ct)
    {
        string? to;
        if (methodId is { } id)
        {
            var policy = await policies.MfaAsync(user.TenantId, ct);
            to = policy.EmailOtpAllowed
                ? await db.MfaMethods.IgnoreQueryFilters().Where(m => m.Id == id && m.UserId == user.Id && m.Type == MfaMethodType.EmailOtp && m.ConfirmedAt != null && m.DeletedAt == null)
                    .Select(m => m.Email).FirstOrDefaultAsync(ct)
                : null;
        }
        else
        {
            to = user.Mail;
        }

        return to is not null && await SendCodeAsync(user, methodId, to, ct);
    }

    public async Task<FactorResult> VerifyEmailCodeAsync(User user, Guid? methodId, string code, CancellationToken ct)
    {
        var r = await CheckEmailCodeAsync(user, methodId, code, ct);
        if (r.Ok && methodId is { } id)
        {
            await db.MfaMethods.IgnoreQueryFilters().Where(m => m.Id == id).ExecuteUpdateAsync(m => m.SetProperty(x => x.LastUsedAt, clock.GetUtcNow()), ct);
        }

        return r;
    }

    private async Task<bool> SendCodeAsync(User user, Guid? methodId, string to, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var recent = await db.EmailTokens.IgnoreQueryFilters()
            .Where(t => t.UserId == user.Id && t.Purpose == EmailTokenPurpose.Otp && t.CreatedAt > now.AddHours(-1))
            .Select(t => t.CreatedAt).ToListAsync(ct);
        if (recent.Count >= EmailCodesPerHour || recent.Any(c => c > now - EmailResendGap))
        {
            return false;
        }

        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
        await using var tx = db.Database.CurrentTransaction is null ? await db.Database.BeginTransactionAsync(ct) : null;
        // A new code replaces the previous one.
        await db.EmailTokens.IgnoreQueryFilters()
            .Where(t => t.UserId == user.Id && t.Purpose == EmailTokenPurpose.Otp && t.UsedAt == null && t.ExpiresAt > now)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.ExpiresAt, now), ct);
        db.EmailTokens.Add(new EmailToken
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            Purpose = EmailTokenPurpose.Otp,
            TokenHash = CodeHash("email-otp", user.Id, code),
            SentTo = to,
            MethodId = methodId,
            CreatedAt = now,
            ExpiresAt = now + EmailCodeLifetime,
        });
        await db.SaveChangesAsync(ct);
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == user.TenantId, ct);
        await mail.EnqueueAsync(user.TenantId, user.Id, "email_code", to, SecurityNotices.LanguageOf(user, tenant),
            new Dictionary<string, object?> { ["code"] = code, ["minutes"] = (int)EmailCodeLifetime.TotalMinutes, ["account"] = user.UserPrincipalName }, ct);
        if (tx is not null)
        {
            await tx.CommitAsync(ct);
        }

        return true;
    }

    private async Task<FactorResult> CheckEmailCodeAsync(User user, Guid? methodId, string code, CancellationToken ct)
    {
        if (!await limiter.TryAttemptAsync(user, ct))
        {
            return FactorResult.Fail("mfa_locked");
        }

        var now = clock.GetUtcNow();
        var typed = Totp.Normalize(code);
        // Each attempt is counted on the code itself (at most 5) before it is compared.
        var token = await db.EmailTokens.FromSql($"""
            UPDATE auth.email_tokens SET attempts = attempts + 1
            WHERE id = (SELECT id FROM auth.email_tokens
                        WHERE user_id = {user.Id} AND purpose = 'OTP' AND used_at IS NULL AND expires_at > {now} AND deleted_at IS NULL
                          AND method_id IS NOT DISTINCT FROM {methodId}::uuid
                        ORDER BY created_at DESC LIMIT 1)
            RETURNING *
            """).IgnoreQueryFilters().AsNoTracking().ToListAsync(ct);
        var row = token.FirstOrDefault();
        if (row is null || typed is null || row.Attempts > EmailCodeAttempts ||
            !CryptographicOperations.FixedTimeEquals(row.TokenHash, CodeHash("email-otp", user.Id, typed)))
        {
            return FactorResult.Fail(row is null ? "mfa_code_expired" : "mfa_code_invalid");
        }

        var used = await db.EmailTokens.IgnoreQueryFilters().Where(t => t.Id == row.Id && t.UsedAt == null)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.UsedAt, now), ct);
        if (used == 0)
        {
            return FactorResult.Fail("mfa_code_reused");
        }

        await limiter.ResetAsync(user.Id, ct);
        return new FactorResult(true, ["otp"], null);
    }

    // ---------- Recovery codes ----------

    /// <summary>Replaces the person's recovery codes (needs a second factor); the new codes are shown once.</summary>
    public async Task<IReadOnlyList<string>> RegenerateRecoveryCodesAsync(User user, Actor actor, CancellationToken ct)
    {
        var codes = NewRecoveryCodes();
        await writer.ReplaceRecoveryCodesAsync(user.TenantId, user.Id, codes.Select(c => CodeHash("recovery-codes", user.Id, Normalize(c))).ToList(), actor, ct);
        return codes;
    }

    public async Task<FactorResult> UseRecoveryCodeAsync(User user, string code, CancellationToken ct)
    {
        if (!await limiter.TryAttemptAsync(user, ct))
        {
            return FactorResult.Fail("mfa_locked");
        }

        var hash = CodeHash("recovery-codes", user.Id, Normalize(code));
        var now = clock.GetUtcNow();
        var n = await db.Database.ExecuteSqlAsync($"""
            UPDATE auth.recovery_codes SET used_at = {now}, updated_at = {now}
            WHERE user_id = {user.Id} AND code_hash = {hash} AND used_at IS NULL AND deleted_at IS NULL
            """, ct);
        if (n == 0)
        {
            return FactorResult.Fail("mfa_code_invalid");
        }

        await limiter.ResetAsync(user.Id, ct);
        await notices.RecoveryCodeUsedAsync(user, await RecoveryCodesLeftAsync(user.Id, ct), ct);
        return new FactorResult(true, ["otp"], null);
    }

    public static List<string> NewRecoveryCodes() =>
        Enumerable.Range(0, RecoveryCodeCount).Select(_ =>
        {
            var chars = RandomNumberGenerator.GetItems<char>(RecoveryAlphabet, 10);
            return new string(chars, 0, 5) + "-" + new string(chars, 5, 5);
        }).ToList();

    private static string Normalize(string code) =>
        new string((code ?? "").Where(c => !char.IsWhiteSpace(c) && c != '-').Take(64).ToArray()).ToLowerInvariant();

    // ---------- Shared ----------

    /// <summary>Removes a method of the caller (and the recovery codes with the last second factor).</summary>
    public Task RemoveAsync(User user, Guid methodId, Actor actor, CancellationToken ct) => writer.RemoveMfaMethodAsync(user.TenantId, user.Id, methodId, actor, ct);

    /// <summary>Marks an enrolment confirmed through the directory writer; first factor → recovery codes.</summary>
    internal async Task<IReadOnlyList<string>?> ConfirmAsync(User user, MfaMethod row, Actor actor, CancellationToken ct)
    {
        var codes = NewRecoveryCodes();
        var created = await writer.AddMfaMethodAsync(user.TenantId, user.Id, row, codes.Select(c => CodeHash("recovery-codes", user.Id, Normalize(c))).ToList(), actor, ct);
        return created ? codes : null;
    }

    internal async Task EnsureRoomAsync(Guid userId, MfaMethodType type, CancellationToken ct)
    {
        if (await db.MfaMethods.IgnoreQueryFilters().CountAsync(m => m.UserId == userId && m.Type == type && m.ConfirmedAt != null && m.DeletedAt == null, ct) >= MaxMethodsPerType)
        {
            throw AppException.Conflict("mfa_too_many");
        }
    }

    private Task DropUnconfirmedAsync(Guid userId, MfaMethodType type, CancellationToken ct) =>
        db.MfaMethods.IgnoreQueryFilters().Where(m => m.UserId == userId && m.Type == type && m.ConfirmedAt == null).ExecuteDeleteAsync(ct);

    private async Task<MfaMethod> PendingAsync(Guid userId, Guid methodId, MfaMethodType type, CancellationToken ct)
    {
        var since = clock.GetUtcNow() - EnrolmentLifetime;
        return await db.MfaMethods.IgnoreQueryFilters()
                   .FirstOrDefaultAsync(m => m.Id == methodId && m.UserId == userId && m.Type == type && m.ConfirmedAt == null && m.DeletedAt == null && m.CreatedAt > since, ct)
               ?? throw AppException.NotFound("mfa_enrolment_not_found");
    }

    /// <summary>HMAC-SHA256 under a key derived from the master key, bound to the user: low-entropy codes cannot be brute-forced from a database copy.</summary>
    public byte[] CodeHash(string purpose, Guid userId, string code)
    {
        var data = new byte[16 + Encoding.UTF8.GetByteCount(code)];
        userId.TryWriteBytes(data);
        Encoding.UTF8.GetBytes(code, data.AsSpan(16));
        return HMACSHA256.HashData(master.Derive(purpose, 32), data);
    }

    internal static string CleanName(string? name, string fallback)
    {
        var n = Identifiers.CleanText(name ?? "");
        return n.Length is 0 ? fallback : n.Length > 100 ? n[..100] : n;
    }
}

/// <summary>
/// Wrong second-factor attempts per account (key "mfa:u:&lt;id&gt;"), across every IP: 5 free, then a growing delay up
/// to 15 minutes (the same curve as passwords, docs/00 D12). Whoever reaches this step already knows the password.
/// </summary>
public sealed class FactorLimiter(BlueIdDbContext db, TimeProvider clock)
{
    public async Task<bool> IsLockedAsync(Guid userId, CancellationToken ct)
    {
        var key = Key(userId);
        var until = await db.Lockouts.AsNoTracking().Where(l => l.Key == key).Select(l => l.Until).FirstOrDefaultAsync(ct);
        return until is { } u && u > clock.GetUtcNow();
    }

    /// <summary>
    /// Reserves one attempt before the code is compared (BUG-092): counts it and sets the delay when due in the same statement, and
    /// only while the account is not locked — parallel guesses queue on the row and stop at the lock instead of all being checked.
    /// False = locked now.
    /// </summary>
    public async Task<bool> TryAttemptAsync(User user, CancellationToken ct)
    {
        var key = Key(user.Id);
        var now = clock.GetUtcNow();
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.lockouts (key, tenant_id, failures, until, updated_at) VALUES ({key}, {user.TenantId}, 0, NULL, {now})
            ON CONFLICT (key) DO NOTHING
            """, ct);
        var free = SignInService.FreeFailures;
        var max = SignInService.MaxDelay.TotalSeconds;
        var reserved = await db.Database.SqlQuery<int>($"""
            UPDATE auth.lockouts SET failures = failures + 1, updated_at = {now},
                until = CASE WHEN failures + 1 < {free} THEN until
                             ELSE {now} + make_interval(secs => LEAST({max}, power(2, LEAST(20, failures + 1 - {free})))) END
            WHERE key = {key} AND (until IS NULL OR until <= {now})
            RETURNING failures AS value
            """).ToListAsync(ct);
        return reserved.Count == 1;
    }

    public async Task FailAsync(User user, CancellationToken ct)
    {
        var key = Key(user.Id);
        var now = clock.GetUtcNow();
        var failures = await db.Database.SqlQuery<int>($"""
            INSERT INTO auth.lockouts (key, tenant_id, failures, until, updated_at) VALUES ({key}, {user.TenantId}, 1, NULL, {now})
            ON CONFLICT (key) DO UPDATE SET failures = auth.lockouts.failures + 1, updated_at = {now}
            RETURNING failures AS value
            """).ToListAsync(ct);
        var delay = SignInService.DelayAfter(failures[0]);
        if (delay > TimeSpan.Zero)
        {
            await db.Lockouts.Where(l => l.Key == key).ExecuteUpdateAsync(l => l.SetProperty(x => x.Until, now + delay), ct);
        }
    }

    public Task ResetAsync(Guid userId, CancellationToken ct)
    {
        var key = Key(userId);
        return db.Lockouts.Where(l => l.Key == key).ExecuteDeleteAsync(ct);
    }

    private static string Key(Guid userId) => $"mfa:u:{userId:N}";
}
