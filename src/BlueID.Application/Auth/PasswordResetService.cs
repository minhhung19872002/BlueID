using System.Security.Cryptography;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using BlueID.Infrastructure.WebAuthn;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

/// <summary>
/// Self-service password reset (PROMPT 6.1). The request page always gives the same answer in the same time; when
/// the account exists a single-use link (256-bit token, only its SHA-256 stored, 30 minutes) goes to the person's
/// registered e-mail method or else their primary address. People with an authenticator app or a passkey must also
/// pass that factor (or a recovery code) before choosing the new password: a mailbox alone does not take the account.
/// </summary>
public sealed class PasswordResetService(
    BlueIdDbContext db, BidSettings settings, MailQueue mail, PasswordRules rules, IDirectoryWriter writer, TimeProvider clock,
    Provisioning.PassThrough passThrough, PolicyReader policies, GroupGraph graph)
{
    /// <summary>
    /// Contract 1.25 (B-20, docs/00 D60): whether the tenant's policy lets this person reset their own password — on, in the audience,
    /// and (second factor REQUIRED) holding an authenticator app or passkey.
    /// </summary>
    private async Task<bool> PolicyAllowsAsync(User user, SelfServiceResetPolicy policy, CancellationToken ct)
    {
        if (!policy.Enabled)
        {
            return false;
        }

        if (policy.Audience == ResetAudience.Groups && !(await graph.GroupsOfUserAsync(user.Id, ct)).Intersect(policy.GroupIds).Any())
        {
            return false;
        }

        return policy.SecondFactor != ResetSecondFactor.Required || await NeedsSecondFactorAsync(user, ct);
    }

    /// <summary>
    /// BUG-093: a person whose password lives elsewhere — a domain sent to the organisation's IdP, or LDAP_SYNC people checked by the
    /// pass-through agent — gets no BlueID password by mail: it would wait, unused, until the IdP or the agent is switched off.
    /// </summary>
    private async Task<bool> ManagedElsewhereAsync(User user, CancellationToken ct)
    {
        var domain = Identifiers.DomainOf(user.UserPrincipalName);
        var federated = await (from d in db.Domains.IgnoreQueryFilters()
                               join p in db.IdentityProviders.IgnoreQueryFilters() on d.FederationId equals p.Id
                               where d.Domain == domain && d.TenantId == user.TenantId && d.DeletedAt == null && p.DeletedAt == null && p.Enabled
                               select d.Id).AnyAsync(ct);
        return federated || (user.Source == UserSource.LdapSync && await passThrough.ConfiguredAsync(user.TenantId, ct));
    }

    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    private const int PerHour = 3;

    public async Task RequestAsync(string userName, CancellationToken ct)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            await RequestCoreAsync(userName, ct);
        }
        finally
        {
            var left = SignInService.MinimumDuration - System.Diagnostics.Stopwatch.GetElapsedTime(started);
            if (left > TimeSpan.Zero)
            {
                await Task.Delay(left, CancellationToken.None);
            }
        }
    }

    private async Task RequestCoreAsync(string userName, CancellationToken ct)
    {
        if (!Identifiers.TryNormalizeAddress(userName, out var upn))
        {
            return;
        }

        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.UserPrincipalName == upn && u.DeletedAt == null, ct);
        var tenant = user is null ? null : await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        if (user is null || SignInService.AccountGate(user, tenant) is not null || await ManagedElsewhereAsync(user, ct))
        {
            return;
        }

        var now = clock.GetUtcNow();
        if (await db.EmailTokens.IgnoreQueryFilters().CountAsync(t => t.UserId == user.Id && t.Purpose == EmailTokenPurpose.Reset && t.CreatedAt > now.AddHours(-1), ct) >= PerHour)
        {
            return;
        }

        var policy = await policies.SelfServiceResetAsync(user.TenantId, ct);
        if (!await PolicyAllowsAsync(user, policy, ct))
        {
            return;
        }

        var alternate = policy.AlternateEmail
            ? await db.MfaMethods.IgnoreQueryFilters()
                .Where(m => m.UserId == user.Id && m.Type == MfaMethodType.EmailOtp && m.ConfirmedAt != null && m.DeletedAt == null)
                .Select(m => m.Email).FirstOrDefaultAsync(ct)
            : null;
        var to = alternate ?? (policy.PrimaryEmail ? user.Mail : null);
        if (string.IsNullOrEmpty(to))
        {
            return;
        }

        var token = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        await db.EmailTokens.IgnoreQueryFilters().Where(t => t.UserId == user.Id && t.Purpose == EmailTokenPurpose.Reset && t.UsedAt == null && t.ExpiresAt > now)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.ExpiresAt, now), ct);
        db.EmailTokens.Add(new EmailToken
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            Purpose = EmailTokenPurpose.Reset,
            TokenHash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token)),
            SentTo = to,
            CreatedAt = now,
            ExpiresAt = now + Lifetime,
        });
        await db.SaveChangesAsync(ct);
        await mail.EnqueueAsync(user.TenantId, user.Id, "password_reset", to, SecurityNotices.LanguageOf(user, tenant!),
            new Dictionary<string, object?>
            {
                ["link"] = settings.Issuer + "/password/reset?token=" + token,
                ["minutes"] = (int)Lifetime.TotalMinutes,
                ["account"] = user.UserPrincipalName,
            }, ct);
        await tx.CommitAsync(ct);
    }

    /// <summary>A first administrator's "choose your password" link lives this long (the tenant wizard, docs/00 D38).</summary>
    public static readonly TimeSpan InvitationLifetime = TimeSpan.FromDays(7);

    /// <summary>
    /// Mails a new tenant's first administrator a single-use link to choose a password (same page and rules as a reset). Runs in the
    /// caller's transaction: the tenant, the person and the link exist together or not at all. <paramref name="to"/> is a contact
    /// address — the person's own mailbox at the new domain usually does not exist yet.
    /// </summary>
    public async Task InviteAsync(User user, Tenant tenant, string to, CancellationToken ct)
    {
        var token = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        var now = clock.GetUtcNow();
        db.EmailTokens.Add(new EmailToken
        {
            TenantId = user.TenantId,
            UserId = user.Id,
            // Not a self-service reset: the reset policy does not apply to a first administrator choosing a password (1.25).
            Purpose = EmailTokenPurpose.AdminSetup,
            TokenHash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token)),
            SentTo = to,
            CreatedAt = now,
            ExpiresAt = now + InvitationLifetime,
        });
        await db.SaveChangesAsync(ct);
        await mail.EnqueueAsync(user.TenantId, user.Id, "tenant_admin_invite", to, SecurityNotices.LanguageOf(user, tenant),
            new Dictionary<string, object?>
            {
                ["name"] = user.DisplayName,
                ["tenant"] = tenant.Name,
                ["account"] = user.UserPrincipalName,
                ["link"] = settings.Issuer + "/password/reset?token=" + token,
                ["days"] = (int)InvitationLifetime.TotalDays,
            }, ct);
    }

    /// <summary>The user a live reset token belongs to, or null (unknown, used, expired, account no longer allowed).</summary>
    public async Task<User?> InspectAsync(string? token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 100)
        {
            return null;
        }

        var hash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token));
        var now = clock.GetUtcNow();
        var row = await db.EmailTokens.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == hash && (t.Purpose == EmailTokenPurpose.Reset || t.Purpose == EmailTokenPurpose.AdminSetup) &&
                                      t.UsedAt == null && t.ExpiresAt > now && t.DeletedAt == null, ct);
        if (row is null)
        {
            return null;
        }

        var user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == row.UserId && u.DeletedAt == null, ct);
        var tenant = user is null ? null : await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        if (user is null || SignInService.AccountGate(user, tenant) is not null || await ManagedElsewhereAsync(user, ct))
        {
            return null;
        }

        // A link already mailed is checked again: the person may have left the audience since (1.25).
        return row.Purpose == EmailTokenPurpose.AdminSetup || await PolicyAllowsAsync(user, await policies.SelfServiceResetAsync(user.TenantId, ct), ct) ? user : null;
    }

    /// <summary>Whether the person must also pass an authenticator app or passkey (or a recovery code).</summary>
    public Task<bool> NeedsSecondFactorAsync(User user, CancellationToken ct) =>
        db.MfaMethods.IgnoreQueryFilters().AnyAsync(m => m.UserId == user.Id && m.ConfirmedAt != null && m.DeletedAt == null &&
                                                         (m.Type == MfaMethodType.Totp || m.Type == MfaMethodType.Webauthn), ct);

    /// <summary>
    /// Sets the new password and spends the token in one transaction (a refused password keeps the link usable).
    /// Every session ends (IDirectoryWriter.ChangePasswordAsync); lockouts of the account are cleared.
    /// </summary>
    public async Task<User> CompleteAsync(string token, User user, string newPassword, Actor actor, CancellationToken ct)
    {
        await rules.ValidateAsync(user, newPassword, ct);
        var hash = SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token));
        var now = clock.GetUtcNow();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var spent = await db.EmailTokens.IgnoreQueryFilters()
            .Where(t => t.TokenHash == hash && t.UserId == user.Id && (t.Purpose == EmailTokenPurpose.Reset || t.Purpose == EmailTokenPurpose.AdminSetup) &&
                        t.UsedAt == null && t.ExpiresAt > now)
            .ExecuteUpdateAsync(t => t.SetProperty(x => x.UsedAt, now), ct);
        if (spent == 0)
        {
            throw AppException.Unprocessable("reset_link_invalid");
        }

        var changed = await writer.ChangePasswordAsync(user.TenantId, user.Id, newPassword, false, "self_service_reset", actor, ct);
        var prefix = $"u:{user.Id:N}";
        await db.Lockouts.Where(l => l.Key == prefix || l.Key.StartsWith(prefix + "|") || l.Key == "mfa:" + prefix).ExecuteDeleteAsync(ct);
        await tx.CommitAsync(ct);
        return changed;
    }
}
