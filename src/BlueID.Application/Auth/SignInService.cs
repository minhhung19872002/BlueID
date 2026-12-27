using System.Security.Cryptography;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Auth;

public enum SignInStatus { Success, Failed }

/// <summary>What the person does after a correct password.</summary>
public enum SignInNext
{
    /// <summary>Signed in: <see cref="SignInOutcome.Session"/> is set.</summary>
    Done,
    /// <summary>A second factor is needed (their own, or the e-mail extra challenge when <see cref="SignInOutcome.ExtraChallenge"/>).</summary>
    SecondFactor,
    /// <summary>The tenant requires a second factor and the person has none: enrol first.</summary>
    Enrol,
}

/// <summary>
/// Outcome shown to the person: only success or one generic failure (PROMPT 0, rule 8). <see cref="FailureCode"/> is
/// for the sign-in log only and never reaches the page.
/// </summary>
public sealed record SignInOutcome(
    SignInStatus Status, User? User, Session? Session, bool MustChangePassword, string? FailureCode,
    SignInNext Next = SignInNext.Done, bool ExtraChallenge = false, bool RegistrationNudge = false);

/// <param name="DeviceHash">SHA-256 of the browser's device cookie (null when the caller has none).</param>
/// <param name="RequiredAcr">urn:blueid:acr:mfa or :phr when the application asked for it (acr_values).</param>
/// <param name="Persistent">"Stay signed in" (docs/00 D84): false = the browser drops the session when it closes.</param>
public sealed record SignInRequest(
    string UserName, string Password, string? Ip, string? UserAgent, string? ClientId = null, string? Resource = null,
    byte[]? DeviceHash = null, string? RequiredAcr = null, bool Persistent = true);

/// <summary>
/// Password sign-in and the end of every sign-in (password, second factor, passkey). Every password path costs one
/// PBKDF2 derivation (unknown name, locked, wrong password, right password) and at least <see cref="MinimumDuration"/>,
/// so the answer time does not tell whether the account exists. Guessing (docs/00 D12, D17):
/// soft lockout per (account, IP); per account across all IPs for devices the account has never used (the owner's
/// own browsers are never locked out by strangers); an IP that fails on many accounts gets an extra challenge.
/// </summary>
public sealed class SignInService(
    BlueIdDbContext db, PasswordService passwords, SessionService sessions, PolicyReader policies, MfaService mfa, SecurityNotices notices,
    Guests.GuestAccess guests, Access.ConditionalAccess access, Provisioning.PassThrough passThrough, TimeProvider clock,
    Infrastructure.Audit.AuditWriter audit, Directory.IDirectoryWriter writer)
{
    public const int FreeFailures = 5;

    /// <summary>Why the last CompleteAsync of this request returned null ("blocked_by_policy" is shown as such; the rest stay generic).</summary>
    public string? LastRefusal { get; private set; }

    /// <summary>The completed sign-in owes a password change (docs/00 D119): send the person to <c>/password/change</c> with their session.</summary>
    public bool PasswordChangeRequired { get; private set; }
    /// <summary>Failures from unknown devices, all IPs together, before the account-wide delay starts.</summary>
    public const int FreeAccountFailures = 20;
    /// <summary>Distinct accounts failed from one IP within <see cref="MassGuessWindow"/> that make the IP suspicious.</summary>
    public const int MassGuessAccounts = 10;
    public static readonly TimeSpan MassGuessWindow = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan MaxDelay = TimeSpan.FromMinutes(15);

    /// <summary>Every answer takes at least this long, so the extra lookups of an existing account do not show.</summary>
    public static readonly TimeSpan MinimumDuration = TimeSpan.FromMilliseconds(400);

    /// <summary>Set by SignInCoreAsync: this request waited for the pass-through agent.</summary>
    private bool _askedAgent;

    public async Task<SignInOutcome> PasswordSignInAsync(SignInRequest r, CancellationToken ct)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        _askedAgent = false;
        var outcome = await SignInCoreAsync(r, ct);
        var target = MinimumDuration;
        // BUG-118: in a domain whose tenant checks passwords at its directory, a name that did not wait for the agent (unknown, local,
        // locked) is answered after about as long as the agent usually takes — the time no longer tells who is a synchronised person.
        if (!_askedAgent && await PassThroughDomainTenantAsync(r.UserName, ct) is { } tenantId && Provisioning.PassThrough.TypicalAnswer(tenantId) is { } typical)
        {
            var jitter = 0.9 + System.Security.Cryptography.RandomNumberGenerator.GetInt32(0, 201) / 1000.0;
            var padded = TimeSpan.FromMilliseconds(Math.Min(Provisioning.PassThrough.AnswerWithin.TotalMilliseconds, typical.TotalMilliseconds * jitter));
            target = padded > target ? padded : target;
        }

        var left = target - System.Diagnostics.Stopwatch.GetElapsedTime(started);
        if (left > TimeSpan.Zero)
        {
            await Task.Delay(left, ct);
        }

        return outcome;
    }

    /// <summary>
    /// The current password asked again by a signed-in page (password change, BUG-143): the same guessing counters as the sign-in page,
    /// so a browser left signed in cannot be used to grind the password. False when wrong or while the account is locked.
    /// </summary>
    public async Task<bool> VerifyCurrentPasswordAsync(User user, string? password, string? ip, string? userAgent, byte[]? deviceHash, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var knownDevice = deviceHash is { } dh &&
                          await db.KnownDevices.IgnoreQueryFilters().AnyAsync(d => d.UserId == user.Id && d.DeviceHash == dh && d.DeletedAt == null, ct);
        var pairKey = $"u:{user.Id:N}|ip:{GuessingKeyOf(ip)}";
        var accountKey = $"u:{user.Id:N}";
        var pairRow = await db.Lockouts.FirstOrDefaultAsync(l => l.Key == pairKey, ct);
        var accountRow = await db.Lockouts.FirstOrDefaultAsync(l => l.Key == accountKey, ct);
        var locked = (pairRow?.Until is { } until && until > now) || (!knownDevice && accountRow?.Until is { } au && au > now);
        var current = locked ? null : await passwords.CurrentAsync(user.Id, ct);
        var ok = await passwords.VerifyAsync(user, current, password ?? "", ct) && !locked;
        if (ok)
        {
            await db.Lockouts.Where(l => l.Key == pairKey).ExecuteDeleteAsync(ct);
            return true;
        }

        if (!locked)
        {
            await RecordFailureAsync(pairKey, user.TenantId, FreeFailures, ct);
            if (!knownDevice)
            {
                await RecordFailureAsync(accountKey, user.TenantId, FreeAccountFailures, ct);
            }
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        await LogAsync(user.UserPrincipalName, null, null, ip, userAgent, user, tenant, Domain.SignInResult.Failure,
            locked ? "locked" : "bad_current_password", false, ct);
        return false;
    }

    private async Task<SignInOutcome> SignInCoreAsync(SignInRequest r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        User? user = null;
        Tenant? tenant = null;
        if (Identifiers.TryNormalizeAddress(r.UserName, out var upn))
        {
            user = await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.UserPrincipalName == upn && u.DeletedAt == null, ct);
            if (user is not null)
            {
                tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
            }
        }

        var knownDevice = user is not null && r.DeviceHash is { } dh &&
                          await db.KnownDevices.IgnoreQueryFilters().AnyAsync(d => d.UserId == user.Id && d.DeviceHash == dh && d.DeletedAt == null, ct);
        var pairKey = user is null ? null : $"u:{user.Id:N}|ip:{GuessingKeyOf(r.Ip)}";
        var accountKey = user is null ? null : $"u:{user.Id:N}";
        var pairRow = pairKey is null ? null : await db.Lockouts.FirstOrDefaultAsync(l => l.Key == pairKey, ct);
        var accountRow = accountKey is null ? null : await db.Lockouts.FirstOrDefaultAsync(l => l.Key == accountKey, ct);
        var locked = (pairRow?.Until is { } until && until > now) || (!knownDevice && accountRow?.Until is { } au && au > now);

        var current = user is null || locked ? null : await passwords.CurrentAsync(user.Id, ct);
        // Unknown user and locked account still pay for one derivation (VerifyAsync uses the dummy hash when current is null).
        var passwordOk = await passwords.VerifyAsync(user ?? new User(), current, r.Password, ct);
        // docs/00 D91: a temporary access pass typed in place of the password (also for people whose password lives elsewhere).
        var pass = user is null || locked || passwordOk ? null : await LiveAccessPassAsync(user, r.Password, now, ct);
        // People synchronised from the customer's directory: the agent checks the password there (PROMPT 6.10, docs/00 D25).
        bool? passThroughOk = null;
        // Once a tenant checks them at its directory, it always does: an offline agent never means "use another password".
        var passThroughUsed = pass is null && user is { Source: UserSource.LdapSync } && !locked && await passThrough.ConfiguredAsync(user.TenantId, ct);
        if (passThroughUsed)
        {
            _askedAgent = true;
            passThroughOk = await passThrough.VerifyAsync(user!, r.Password, ct);
            passwordOk = passThroughOk == true;
        }

        var failure = user is null ? "unknown_user"
            : locked ? "locked"
            : passThroughUsed && passThroughOk is null ? "pass_through_unavailable"
            : !passwordOk && pass is null ? "bad_password"
            : AccountGate(user, tenant);

        // A domain sent to the organisation's IdP (PROMPT 6.9) no longer signs in with BlueID passwords, even old ones.
        if (failure is null && await FederatedDomainAsync(user!, ct))
        {
            failure = "federated_domain";
        }
        // A one-time pass is spent by exactly one sign-in, even under parallel attempts (the database decides).
        if (failure is null && pass is { OneTime: true } && await db.TemporaryAccessPasses.IgnoreQueryFilters()
                .Where(p => p.Id == pass.Id && p.UsedAt == null && p.DeletedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(p => p.UsedAt, now), ct) == 0)
        {
            failure = "bad_password";
        }
        if (failure is not null)
        {
            if (failure is "bad_password")
            {
                await RecordFailureAsync(pairKey!, user!.TenantId, FreeFailures, ct);
                if (!knownDevice)
                {
                    await RecordFailureAsync(accountKey!, user.TenantId, FreeAccountFailures, ct);
                }
            }

            await LogAsync(r.UserName, r.ClientId, r.Resource, r.Ip, r.UserAgent, user, tenant, Domain.SignInResult.Failure, failure, false, ct);
            return new SignInOutcome(SignInStatus.Failed, null, null, false, failure);
        }

        await db.Lockouts.Where(l => l.Key == pairKey || l.Key == accountKey).ExecuteDeleteAsync(ct);
        DetachLockouts(pairRow, accountRow);
        // docs/00 D99: the right password after a burst of wrong ones (high sign-in risk) may be a guessed one: the person becomes risky.
        if (await access.RiskAsync(user!, ct) == Access.SignInRisks.High)
        {
            await writer.RaiseUserRiskAsync(user!.TenantId, user.Id, "MEDIUM", "success_after_failures", ct);
        }
        if (pass is not null)
        {
            // docs/00 D91: the pass is the strong proof itself (amr "tap" + "mfa"); conditional access still decides in CompleteAsync.
            var viaPass = await CompleteAsync(user!, ["tap", "mfa"], r.Ip, r.UserAgent, r.DeviceHash, true, false, r.ClientId, ct, persistent: r.Persistent);
            return viaPass is null
                ? new SignInOutcome(SignInStatus.Failed, null, null, false, "account_gate")
                : new SignInOutcome(SignInStatus.Success, user, viaPass, false, null);
        }

        var passwordPolicy = await policies.PasswordAsync(user!.TenantId, ct);
        // The customer's directory owns a passed-through password: BlueID neither ages nor changes it.
        var mustChange = !passThroughUsed && (current!.MustChange ||
                         (passwordPolicy.MaxAgeDays is { } days && (user.PasswordLastChangedAt ?? current.CreatedAt) < now.AddDays(-days)));

        var (next, extra) = await DecideAsync(user, r.DeviceHash, r.Ip, r.RequiredAcr, ct, r.ClientId);
        if (next != SignInNext.Done)
        {
            await LogAsync(r.UserName, r.ClientId, r.Resource, r.Ip, r.UserAgent, user, tenant, Domain.SignInResult.Interrupted,
                next == SignInNext.Enrol ? "mfa_enrolment_required" : extra ? "extra_challenge" : "mfa_required", false, ct);
            return new SignInOutcome(SignInStatus.Success, user, null, mustChange, null, next, extra);
        }

        var session = await CompleteAsync(user, ["pwd"], r.Ip, r.UserAgent, r.DeviceHash, false, false, r.ClientId, ct, persistent: r.Persistent);
        return session is null
            ? new SignInOutcome(SignInStatus.Failed, null, null, false, "account_gate")
            : new SignInOutcome(SignInStatus.Success, user, session, mustChange, null, RegistrationNudge: await NudgeAsync(user, now, ct));
    }

    /// <summary>
    /// docs/00 D92 (registration campaign): a member with no second factor, in a tenant that asks, who has not put it off — after a password
    /// sign-in that needed nothing more. Never instead of a required step (those go to enrolment).
    /// </summary>
    private async Task<bool> NudgeAsync(User user, DateTimeOffset now, CancellationToken ct)
    {
        if (user.AccountType != AccountType.Member || user.MfaNudgeSnoozedUntil > now)
        {
            return false;
        }

        return (await policies.MfaAsync(user.TenantId, ct)).RegistrationNudgeDays > 0 && (await mfa.FactorsAsync(user, ct)).Count == 0;
    }

    /// <summary>The person's pass when <paramref name="typed"/> is its code and it is live now (started, not expired, not spent).</summary>
    private async Task<TemporaryAccessPass?> LiveAccessPassAsync(User user, string typed, DateTimeOffset now, CancellationToken ct)
    {
        if (!Directory.TemporaryAccessPasses.LooksLikeCode(typed))
        {
            return null;
        }

        var pass = await db.TemporaryAccessPasses.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(p => p.UserId == user.Id && p.DeletedAt == null && p.UsedAt == null && p.StartsAt <= now && p.ExpiresAt > now, ct);
        return pass is not null && Directory.TemporaryAccessPasses.Matches(pass, typed) ? pass : null;
    }

    /// <summary>Whether a second factor (or enrolment) is needed after the password.</summary>
    private async Task<(SignInNext Next, bool Extra)> DecideAsync(User user, byte[]? deviceHash, string? ip, string? requiredAcr, CancellationToken ct,
        string? clientId = null)
    {
        // Conditional access (docs/00 D23) can ask for the second step here already and switch off "remember this device".
        var decision = await access.EvaluateAsync(new Access.AccessContext(user, clientId, ip, Access.ClientTypes.Browser, ["pwd"]), ct);
        requiredAcr = Stronger(requiredAcr, decision.RequiredAcr);
        var factors = await mfa.FactorsAsync(user, ct);
        var policy = await policies.MfaAsync(user.TenantId, ct);
        var suspicious = ip is not null && await SuspiciousIpAsync(ip, ct);
        if (factors.Count == 0 && !policy.Required && requiredAcr is null && !suspicious)
        {
            return (SignInNext.Done, false);
        }

        if (!suspicious && requiredAcr is null && !decision.DisableRememberDevice && policy.RememberDeviceDays > 0 && deviceHash is not null && factors.Count > 0 &&
            await db.KnownDevices.IgnoreQueryFilters().AnyAsync(d => d.UserId == user.Id && d.DeviceHash == deviceHash && d.DeletedAt == null &&
                                                                     d.MfaRememberedUntil > clock.GetUtcNow(), ct))
        {
            return (SignInNext.Done, false);
        }

        if (factors.Count > 0)
        {
            return (SignInNext.SecondFactor, false);
        }

        // No factor of their own: the extra challenge after mass guessing is a code to their primary address.
        return suspicious && !policy.Required && requiredAcr is null ? (SignInNext.SecondFactor, true) : (SignInNext.Enrol, false);
    }

    /// <summary>
    /// After a federated sign-in (docs/00 D24): a trusted IdP's MFA counts as the second step; otherwise the same decision as
    /// after a password (tenant policy, conditional access, the person's own factors).
    /// </summary>
    public async Task<(SignInNext Next, bool Extra)> SecondStepAfterFederationAsync(User user, IReadOnlyList<string> amr, byte[]? deviceHash, string? ip,
        CancellationToken ct) =>
        amr.Contains("mfa") ? (SignInNext.Done, false) : await DecideAsync(user, deviceHash, ip, null, ct);

    /// <summary>
    /// Whether the person's domain is sent to the organisation's IdP (PROMPT 6.9): then no BlueID credential signs them in — password,
    /// passkey or app password (BUG-083) — only the IdP, which is where the organisation switches people off.
    /// </summary>
    public Task<bool> IsFederatedDomainAsync(User user, CancellationToken ct) => FederatedDomainAsync(user, ct);

    private async Task<bool> FederatedDomainAsync(User user, CancellationToken ct)
    {
        var domain = Identifiers.DomainOf(user.UserPrincipalName);
        return await (from d in db.Domains.IgnoreQueryFilters()
                      join p in db.IdentityProviders.IgnoreQueryFilters() on d.FederationId equals p.Id
                      where d.Domain == domain && d.TenantId == user.TenantId && d.DeletedAt == null && p.DeletedAt == null && p.Enabled
                      select d.Id).AnyAsync(ct);
    }

    /// <summary>The tenant of the name's (verified) domain when that tenant checks LDAP_SYNC passwords at its directory; else null.</summary>
    private async Task<Guid?> PassThroughDomainTenantAsync(string? userName, CancellationToken ct)
    {
        if (!Identifiers.TryNormalizeAddress(userName ?? "", out var upn))
        {
            return null;
        }

        var domain = Identifiers.DomainOf(upn);
        var tenant = await db.Domains.IgnoreQueryFilters().Where(d => d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null)
            .Select(d => (Guid?)d.TenantId).FirstOrDefaultAsync(ct);
        return tenant is { } t && await passThrough.ConfiguredAsync(t, ct) ? t : null;
    }

    /// <summary>The stronger of two acr_values requests: "phr" over "mfa" over nothing.</summary>
    public static string? Stronger(string? a, string? b) => a == "phr" || b == "phr" ? "phr" : a == "mfa" || b == "mfa" ? "mfa" : a ?? b;

    /// <summary>A refusal by conditional access outside the sign-in pages (authorize, refresh, device, app passwords): logged as BLOCKED.</summary>
    public async Task LogPolicyBlockAsync(User user, string? clientId, string? resource, string? ip, string? userAgent, Access.AccessDecision decision,
        CancellationToken ct, Domain.SignInKind kind = Domain.SignInKind.Interactive)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        await LogAsync(user.UserPrincipalName, clientId, resource, ip, userAgent, user, tenant, Domain.SignInResult.Blocked, "blocked_by_policy", false, ct,
            decision.ToLogJson(), kind);
    }

    /// <summary>
    /// docs/00 D90: tokens issued without the person (a refresh) or to an application acting as itself (client credentials). Successes are
    /// written once an hour per person (or application), application, resource and address: a refresh every few minutes is one row, not hundreds.
    /// </summary>
    public async Task LogTokenIssuedAsync(User? user, Guid tenantId, string clientId, string? resource, string? ip, string? userAgent, Domain.SignInKind kind,
        CancellationToken ct)
    {
        // A refresh is on the hot path (P12-08 budget): a row this node already wrote within the hour costs no SQL at all; otherwise one
        // INSERT that the database skips when another node wrote the same row within the hour.
        var now = clock.GetUtcNow();
        var userId = user?.Id;
        var key = string.Join('|', tenantId, kind, userId, clientId, resource, ip);
        if (RecentTokenLogs.TryGetValue(key, out var at) && now - at < TimeSpan.FromHours(1))
        {
            return;
        }

        if (RecentTokenLogs.Count > 50_000)
        {
            foreach (var old in RecentTokenLogs.Where(e => now - e.Value >= TimeSpan.FromHours(1)).Select(e => e.Key).ToList())
            {
                RecentTokenLogs.TryRemove(old, out _);
            }
        }

        RecentTokenLogs[key] = now;
        var since = now.AddHours(-1);
        var kindName = Infrastructure.Persistence.EnumConversions.ToUpperName(kind);
        var hash = Identifiers.HashForLog(user?.UserPrincipalName ?? clientId);
        var agent = userAgent is { Length: > 512 } ua ? ua[..512] : userAgent;
        const string empty = "{}";
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.sign_in_logs (tenant_id, user_id, upn_attempted_hash, client_id, resource, ip, user_agent, result, mfa_used,
                conditional_access, risk, occurred_at, kind)
            SELECT {tenantId}, {userId}, {hash}, {clientId}, {resource}, {ip}, {agent}, 'SUCCESS', false, {empty}::jsonb, {empty}::jsonb, {now}, {kindName}
            WHERE NOT EXISTS (SELECT 1 FROM auth.sign_in_logs WHERE tenant_id = {tenantId} AND kind = {kindName} AND result = 'SUCCESS'
                AND user_id IS NOT DISTINCT FROM {userId} AND client_id = {clientId} AND resource IS NOT DISTINCT FROM {resource}
                AND ip IS NOT DISTINCT FROM {ip} AND occurred_at > {since})
            """, ct);
    }

    /// <summary>Token sign-ins this node logged within the hour (docs/00 D90): (tenant, kind, user, client, resource, ip) → when.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> RecentTokenLogs = new(StringComparer.Ordinal);

    /// <summary>Contract 1.34 (B-29): a sign-in or token refused because the organisation blocked the application (reason <c>app_blocked</c>).</summary>
    public async Task LogAppBlockedAsync(User user, string? clientId, string? resource, string? ip, string? userAgent, CancellationToken ct,
        Domain.SignInKind kind = Domain.SignInKind.Interactive)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        await LogAsync(user.UserPrincipalName, clientId, resource, ip, userAgent, user, tenant, Domain.SignInResult.Blocked, OAuth.BlockedApps.LogReason, false, ct,
            null, kind);
    }

    /// <summary>Many different accounts failed from this IP recently (credential stuffing, password spraying).</summary>
    public async Task<bool> SuspiciousIpAsync(string ip, CancellationToken ct)
    {
        var since = clock.GetUtcNow() - MassGuessWindow;
        var key = GuessingKeyOf(ip);
        if (!key.EndsWith("/64", StringComparison.Ordinal))
        {
            var accounts = await db.SignInLogs.IgnoreQueryFilters()
                .Where(l => l.Ip == ip && l.Result == Domain.SignInResult.Failure && l.OccurredAt > since)
                .Select(l => l.UpnAttemptedHash).Distinct().CountAsync(ct);
            return accounts >= MassGuessAccounts;
        }

        // IPv6: every address of the /64 together (BUG-117), counted by the database (BUG-119: no rows loaded, nothing truncated).
        var count = await db.Database.SqlQuery<int>($"""
            SELECT count(DISTINCT upn_attempted_hash)::int AS value FROM auth.sign_in_logs
            WHERE occurred_at > {since} AND result = 'FAILURE' AND ip LIKE '%:%' AND family(ip::inet) = 6
              AND set_masklen(ip::inet, 64) = set_masklen({key[..^3]}::inet, 64)
            """).ToListAsync(ct);
        return count[0] >= MassGuessAccounts;
    }

    /// <summary>The same account and tenant rule for every way in (lesson 8); null = allowed.</summary>
    public static string? AccountGate(User user, Tenant? tenant) =>
        // Contract 1.19: a resource account (shared mailbox, room, equipment) never signs in, whatever the way.
        user.AccountType == AccountType.Resource ? "resource_account"
        : user.Status != UserStatus.Active || user.DeletedAt is not null ? "user_disabled"
        : tenant is null || tenant.Status is not (TenantStatus.Active or TenantStatus.Trial) ? "tenant_inactive"
        : null;

    /// <summary>
    /// Ends a successful sign-in: account gate again (the account may have changed between steps), session, known
    /// device (+ notice on a new one), "remember this device", success row in the sign-in log. Null = refused.
    /// </summary>
    public async Task<Session?> CompleteAsync(
        User user, IReadOnlyList<string> amr, string? ip, string? userAgent, byte[]? deviceHash, bool mfaUsed, bool rememberDevice, string? clientId,
        CancellationToken ct, Guid? parentSessionId = null, bool persistent = true)
    {
        var now = clock.GetUtcNow();
        var fresh = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == user.Id, ct);
        var tenant = fresh is null ? null : await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == fresh.TenantId, ct);
        if (fresh is null || AccountGate(fresh, tenant) is { } refused || fresh.SecurityStamp != user.SecurityStamp)
        {
            await LogAsync(user.UserPrincipalName, clientId, null, ip, userAgent, fresh, tenant, Domain.SignInResult.Failure,
                fresh is null || fresh.SecurityStamp != user.SecurityStamp ? "stamp_changed" : AccountGate(fresh, tenant), mfaUsed, ct);
            return null;
        }

        // Conditional access with the methods actually used (docs/00 D23): a block ends the sign-in here, logged with the policies.
        var decision = await access.EvaluateAsync(new Access.AccessContext(fresh, clientId, ip, Access.ClientTypes.Browser, amr), ct);
        // Guests (BUG-087): the guest pages have no step-up, so a policy asking for MFA or a phishing-resistant method the methods used do
        // not meet refuses the guest session instead of letting it through (members are stepped up before they get here).
        if (decision.Block || (fresh.AccountType is AccountType.Guest or AccountType.Partner && (!decision.SatisfiedExceptTerms || decision.PasswordChangeRequired)))
        {
            await LogAsync(user.UserPrincipalName, clientId, null, ip, userAgent, fresh, tenant, Domain.SignInResult.Blocked, "blocked_by_policy", mfaUsed, ct,
                decision.ToLogJson());
            LastRefusal = "blocked_by_policy";
            return null;
        }

        if ((fresh.AccountType == AccountType.Partner
                ? parentSessionId is null ? "partner_access_ended" : await Access.PartnerAccess.CheckAsync(db, fresh.Id, now, ct)
                : await guests.CheckAsync(fresh, ct)) is { } guestRefused)
        {
            await LogAsync(user.UserPrincipalName, clientId, null, ip, userAgent, fresh, tenant, Domain.SignInResult.Failure, guestRefused, mfaUsed, ct);
            return null;
        }

        PasswordChangeRequired = decision.PasswordChangeRequired;
        var firstSignIn = fresh.LastSignInAt is null;
        await db.Users.IgnoreQueryFilters().Where(u => u.Id == user.Id).ExecuteUpdateAsync(u => u.SetProperty(x => x.LastSignInAt, now), ct);
        user.LastSignInAt = now;
        // docs/00 D84: the person's "stay signed in" choice, unless an enforced policy says never; a guest session follows its home session.
        if (parentSessionId is { } home)
        {
            persistent = await db.Sessions.IgnoreQueryFilters().Where(s => s.Id == home).Select(s => s.Persistent).FirstOrDefaultAsync(ct);
        }

        var session = await sessions.CreateAsync(fresh, amr, ip, userAgent, ct, parentSessionId, persistent && !decision.NeverPersistentBrowser);
        var deviceNotified = false;
        if (deviceHash is not null)
        {
            var policy = await policies.MfaAsync(user.TenantId, ct);
            var remembered = rememberDevice && policy.RememberDeviceDays > 0 ? now.AddDays(policy.RememberDeviceDays) : (DateTimeOffset?)null;
            var ua = userAgent is { Length: > 512 } u2 ? u2[..512] : userAgent;
            var isNew = await db.Database.SqlQuery<bool>($"""
                INSERT INTO auth.known_devices (id, tenant_id, user_id, device_hash, last_seen_at, ip, user_agent, mfa_remembered_until, created_at, updated_at)
                VALUES ({Guid.CreateVersion7()}, {user.TenantId}, {user.Id}, {deviceHash}, {now}, {ip}, {ua}, {remembered}::timestamptz, {now}, {now})
                ON CONFLICT (user_id, device_hash) WHERE deleted_at IS NULL DO UPDATE
                    SET last_seen_at = {now}, ip = {ip}, user_agent = {ua}, updated_at = {now},
                        mfa_remembered_until = COALESCE({remembered}::timestamptz, auth.known_devices.mfa_remembered_until)
                RETURNING (xmax = 0) AS value
                """).ToListAsync(ct);
            if (isNew[0] && !firstSignIn)
            {
                await notices.NewSignInAsync(fresh, ip, userAgent, ct);
                deviceNotified = true;
            }
        }

        // PROMPT 3 "vị trí mới" without a GeoIP source (docs/00 D32): a network (/24, /48) none of the last 90 days' successful
        // sign-ins came from. One mail per sign-in at most: a new device already says it.
        if (!firstSignIn && !deviceNotified && NetworkOf(ip) is { } network && !await KnownNetworkAsync(user.Id, network, now, ct))
        {
            await notices.NewLocationAsync(fresh, ip!, network, userAgent, ct);
        }

        await LogAsync(user.UserPrincipalName, clientId, null, ip, userAgent, fresh, tenant, Domain.SignInResult.Success, null, mfaUsed, ct, decision.ToLogJson());
        // PROMPT 4 (audit.audit_logs): sign-ins of administrators also go into the tamper-evident audit chain, every way in.
        if (await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == user.Id && a.DeletedAt == null, ct))
        {
            await audit.WriteAsync(new Infrastructure.Audit.AuditEntry("admin.signed_in", AuditResult.Success, user.TenantId, user.Id, user.UserPrincipalName,
                ip, userAgent is { Length: > 512 } longUa ? longUa[..512] : userAgent, "session", session.Id.ToString("D"),
                NewValue: new { amr, clientId, guestOf = parentSessionId }), ct);
        }

        if (decision.EmergencyAccount)
        {
            await notices.EmergencyAccountSignInAsync(fresh, ip, userAgent, ct);
        }

        return session;
    }

    /// <summary>Records a failed second-factor or passkey attempt (the page still shows one generic message).</summary>
    public async Task LogFailureAsync(string attempted, User? user, string? ip, string? userAgent, string code, CancellationToken ct)
    {
        var tenant = user is null ? null : await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == user.TenantId, ct);
        await LogAsync(attempted, null, null, ip, userAgent, user, tenant, Domain.SignInResult.Failure, code, false, ct);
    }

    /// <summary>Delay after the free failures: 2^(n-free) seconds, capped at 15 minutes.</summary>
    public static TimeSpan DelayAfter(int failures, int free = FreeFailures) =>
        failures < free ? TimeSpan.Zero : TimeSpan.FromSeconds(Math.Min(MaxDelay.TotalSeconds, Math.Pow(2, Math.Min(20, failures - free))));

    /// <summary>SHA-256 of a device cookie value: only the hash is stored.</summary>
    public static byte[] DeviceHash(string cookieValue) => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(cookieValue));

    private async Task RecordFailureAsync(string key, Guid tenantId, int free, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        // Atomic increment: parallel wrong guesses must all count.
        var failures = await db.Database.SqlQuery<int>($"""
            INSERT INTO auth.lockouts (key, tenant_id, failures, until, updated_at) VALUES ({key}, {tenantId}, 1, NULL, {now})
            ON CONFLICT (key) DO UPDATE SET failures = auth.lockouts.failures + 1, updated_at = {now}
            RETURNING failures AS value
            """).ToListAsync(ct);
        var delay = DelayAfter(failures[0], free);
        if (delay > TimeSpan.Zero)
        {
            await db.Lockouts.Where(l => l.Key == key).ExecuteUpdateAsync(l => l.SetProperty(x => x.Until, now + delay), ct);
        }
    }

    private void DetachLockouts(params Lockout?[] rows)
    {
        foreach (var row in rows)
        {
            if (row is not null)
            {
                db.Entry(row).State = EntityState.Detached;
            }
        }
    }

    /// <summary>
    /// The key guessing is counted under (BUG-117): an IPv4 address, or the IPv6 /64 it belongs to — one machine holds a whole /64, so
    /// rotating addresses inside it must not reset the counters (rate limit, account and address lockout, mass-guessing detection).
    /// </summary>
    public static string GuessingKeyOf(string? ip)
    {
        if (!System.Net.IPAddress.TryParse(ip, out var a))
        {
            return ip ?? "unknown";
        }

        a = a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
        if (a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return a.ToString();
        }

        var bytes = a.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return new System.Net.IPAddress(bytes) + "/64";
    }

    /// <summary>The network a sign-in comes from: IPv4 /24, IPv6 /48 (IPv4-mapped addresses as IPv4); null when unknown.</summary>
    public static string? NetworkOf(string? ip)
    {
        if (!System.Net.IPAddress.TryParse(ip, out var a))
        {
            return null;
        }

        a = a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
        var bytes = a.GetAddressBytes();
        var prefix = bytes.Length == 4 ? 24 : 48;
        for (var i = prefix / 8; i < bytes.Length; i++)
        {
            bytes[i] = 0;
        }

        return new System.Net.IPAddress(bytes) + "/" + prefix;
    }

    private async Task<bool> KnownNetworkAsync(Guid userId, string network, DateTimeOffset now, CancellationToken ct)
    {
        var since = now.AddDays(-90);
        var ips = await db.SignInLogs.IgnoreQueryFilters().AsNoTracking()
            .Where(l => l.UserId == userId && l.Result == Domain.SignInResult.Success && l.Kind == Domain.SignInKind.Interactive && l.OccurredAt > since && l.Ip != null)
            .OrderByDescending(l => l.Id).Select(l => l.Ip).Take(500).Distinct().ToListAsync(ct);
        return ips.Any(i => NetworkOf(i) == network);
    }

    private async Task LogAsync(string attempted, string? clientId, string? resource, string? ip, string? userAgent, User? user, Tenant? tenant,
        Domain.SignInResult result, string? failure, bool mfaUsed, CancellationToken ct, string? conditionalAccess = null,
        Domain.SignInKind kind = Domain.SignInKind.Interactive)
    {
        // Attempts for unknown names are logged under the platform tenant so every row has a tenant_id (as in BlueMail D4).
        var tenantId = tenant?.Id ?? await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).FirstOrDefaultAsync(ct);
        db.SignInLogs.Add(new SignInLog
        {
            TenantId = tenantId,
            UserId = user?.Id,
            UpnAttemptedHash = Identifiers.HashForLog(attempted),
            ClientId = clientId,
            Resource = resource,
            Ip = ip,
            UserAgent = userAgent is { Length: > 512 } ua ? ua[..512] : userAgent,
            Result = result,
            FailureCode = failure,
            MfaUsed = mfaUsed,
            ConditionalAccess = conditionalAccess ?? "{}",
            OccurredAt = clock.GetUtcNow(),
            Kind = kind,
        });
        await db.SaveChangesAsync(ct);
    }
}
