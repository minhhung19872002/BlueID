using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Creates (id null) or replaces a conditional access policy; the caller has validated it (Features/Access).</summary>
    Task<AccessPolicy> SaveAccessPolicyAsync(Guid tenantId, Guid? id, string name, PolicyState state, string conditions, string grant, string session, Actor actor,
        CancellationToken ct);

    Task DeleteAccessPolicyAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    Task<NamedLocation> SaveNamedLocationAsync(Guid tenantId, Guid? id, string name, IReadOnlyList<string> ipRanges, bool trusted, Actor actor, CancellationToken ct);

    Task DeleteNamedLocationAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>Replaces the tenant's emergency accounts (1–5 active global administrators who are members).</summary>
    Task SetEmergencyAccountsAsync(Guid tenantId, IReadOnlyList<Guid> userIds, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D96: creates (id null) or changes terms of use; a changed text is a new version (everyone accepts again).</summary>
    Task<TermsOfUse> SaveTermsOfUseAsync(Guid tenantId, Guid? id, string? name, string? text, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D96: refused while a policy requires them (<c>terms_in_use</c>); acceptances stay as the record.</summary>
    Task DeleteTermsOfUseAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>
    /// docs/00 D99: raises the person's user risk (detection, system actor). A live risk is never lowered; a dismissed or remediated one is
    /// raised again as AT_RISK.
    /// </summary>
    Task RaiseUserRiskAsync(Guid tenantId, Guid userId, string level, string reason, CancellationToken ct);

    /// <summary>docs/00 D99: an administrator confirms the account compromised: HIGH, sessions and app passwords end, password must change.</summary>
    Task ConfirmUserCompromisedAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D99: an administrator dismisses a live user risk (<c>user_risk_not_found</c> when there is none).</summary>
    Task DismissUserRiskAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D98: creates (id null) or replaces a custom authentication strength.</summary>
    Task<AuthenticationStrength> SaveAuthenticationStrengthAsync(Guid tenantId, Guid? id, string? name, IReadOnlyList<string>? combinations, Actor actor,
        CancellationToken ct);

    /// <summary>docs/00 D98: refused while a policy requires it (<c>strength_in_use</c>).</summary>
    Task DeleteAuthenticationStrengthAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D96: the person accepts the given version (the one they were shown); an older version → <c>terms_changed</c>.</summary>
    Task AcceptTermsOfUseAsync(Guid tenantId, Guid userId, Guid termsId, int version, string? ip, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<AccessPolicy> SaveAccessPolicyAsync(Guid tenantId, Guid? id, string name, PolicyState state, string conditions, string grant, string session,
        Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            AccessPolicy? row = null;
            if (id is { } existing)
            {
                row = await db.AccessPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == existing && p.TenantId == tenantId && p.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("access_policy_not_found");
            }

            var before = row is null ? null : new { row.Name, State = EnumConversions.ToUpperName(row.State), row.Conditions, row.Grant, row.Session };
            if (row is null)
            {
                row = new AccessPolicy { TenantId = tenantId };
                db.AccessPolicies.Add(row);
            }

            row.Name = name;
            row.State = state;
            row.Conditions = conditions;
            row.Grant = grant;
            row.Session = session;
            await SaveUniqueAsync(ct, ("ux_access_policies_name", "access_policy_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "policy.access_created" : "policy.access_changed", "access_policy", row.Id, before,
                new { name, State = EnumConversions.ToUpperName(state), conditions, grant, session }), ct);
            return row;
        }, ct);

    public async Task DeleteAccessPolicyAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.AccessPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId && p.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("access_policy_not_found");
        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.access_deleted", "access_policy", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task<NamedLocation> SaveNamedLocationAsync(Guid tenantId, Guid? id, string name, IReadOnlyList<string> ipRanges, bool trusted, Actor actor,
        CancellationToken ct)
    {
        var clean = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        var errors = new List<FieldError>();
        if (clean.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "location_name_invalid"));
        }

        var ranges = new List<string>();
        foreach (var r in ipRanges ?? [])
        {
            if (System.Net.IPNetwork.TryParse(r.Trim(), out var n))
            {
                ranges.Add(n.ToString());
            }
            else
            {
                errors.Add(new FieldError("ipRanges", "ip_range_invalid", new Dictionary<string, object?> { ["value"] = r }));
            }
        }

        if (ranges.Count is 0 or > 500)
        {
            errors.Add(new FieldError("ipRanges", "ip_ranges_required"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            NamedLocation? row = null;
            if (id is { } existing)
            {
                row = await db.NamedLocations.IgnoreQueryFilters().FirstOrDefaultAsync(l => l.Id == existing && l.TenantId == tenantId && l.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("location_not_found");
            }

            var before = row is null ? null : new { row.Name, row.IpRanges, row.Trusted };
            if (row is null)
            {
                row = new NamedLocation { TenantId = tenantId };
                db.NamedLocations.Add(row);
            }

            row.Name = clean;
            row.IpRanges = JsonSerializer.Serialize(ranges.Distinct(StringComparer.Ordinal));
            row.Trusted = trusted;
            await SaveUniqueAsync(ct, ("ux_named_locations_name", "location_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.location_saved", "named_location", row.Id, before, new { row.Name, row.IpRanges, row.Trusted }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteNamedLocationAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.NamedLocations.IgnoreQueryFilters().FirstOrDefaultAsync(l => l.Id == id && l.TenantId == tenantId && l.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("location_not_found");
        // A location a policy names cannot disappear under it (the policy would silently change meaning).
        var key = id.ToString("D");
        var conditions = await db.AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId && p.DeletedAt == null).Select(p => p.Conditions).ToListAsync(ct);
        if (conditions.Any(c => c.Contains(key, StringComparison.OrdinalIgnoreCase)))
        {
            throw AppException.Conflict("location_in_use");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.location_deleted", "named_location", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    public async Task SetEmergencyAccountsAsync(Guid tenantId, IReadOnlyList<Guid> userIds, Actor actor, CancellationToken ct)
    {
        var ids = (userIds ?? []).Distinct().ToList();
        if (ids.Count is < 1 or > 5)
        {
            throw new ValidationFailedException([new FieldError("userIds", "emergency_accounts_count")]);
        }

        var admins = await (from u in db.Users.IgnoreQueryFilters()
                            join a in db.AdminRoleAssignments.IgnoreQueryFilters() on u.Id equals a.UserId
                            where u.TenantId == tenantId && ids.Contains(u.Id) && u.DeletedAt == null && u.Status == UserStatus.Active &&
                                  u.AccountType == AccountType.Member && a.RoleCode == Security.AdminRoles.GlobalAdmin && a.DeletedAt == null
                            select u.Id).Distinct().CountAsync(ct);
        if (admins != ids.Count)
        {
            throw new ValidationFailedException([new FieldError("userIds", "emergency_account_not_admin")]);
        }

        await InTransactionAsync(async () =>
        {
            var before = await db.EmergencyAccounts.IgnoreQueryFilters().Where(e => e.TenantId == tenantId && e.DeletedAt == null).Select(e => e.UserId).ToListAsync(ct);
            await db.EmergencyAccounts.IgnoreQueryFilters().Where(e => e.TenantId == tenantId && e.DeletedAt == null && !ids.Contains(e.UserId))
                .ExecuteUpdateAsync(e => e.SetProperty(x => x.DeletedAt, clock.GetUtcNow()), ct);
            foreach (var id in ids.Where(i => !before.Contains(i)))
            {
                db.EmergencyAccounts.Add(new EmergencyAccount { TenantId = tenantId, UserId = id });
            }

            await SaveUniqueAsync(ct, ("ux_emergency_accounts_user", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.emergency_accounts_set", "tenant", tenantId, before, ids), ct);
            return true;
        }, ct);
    }

    public async Task<TermsOfUse> SaveTermsOfUseAsync(Guid tenantId, Guid? id, string? name, string? text, Actor actor, CancellationToken ct)
    {
        var cleanName = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        var cleanText = (text ?? "").Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
        var errors = new List<FieldError>();
        if (cleanName.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "terms_name_invalid"));
        }

        if (cleanText.Length is 0 or > 50_000 || cleanText.Any(c => char.IsControl(c) && c is not ('\n' or '\t')))
        {
            errors.Add(new FieldError("text", "terms_text_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            TermsOfUse? row = null;
            if (id is { } existing)
            {
                row = await db.TermsOfUse.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == existing && t.TenantId == tenantId && t.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("terms_not_found");
            }

            var before = row is null ? null : new { row.Name, row.Version };
            if (row is null)
            {
                row = new TermsOfUse { TenantId = tenantId, Version = 1 };
                db.TermsOfUse.Add(row);
            }
            else if (!string.Equals(row.Text, cleanText, StringComparison.Ordinal))
            {
                row.Version++;
            }

            row.Name = cleanName;
            row.Text = cleanText;
            await SaveUniqueAsync(ct, ("ux_terms_of_use_name", "terms_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "policy.terms_created" : "policy.terms_changed", "terms_of_use", row.Id, before,
                new { row.Name, row.Version }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteTermsOfUseAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.TermsOfUse.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == id && t.TenantId == tenantId && t.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("terms_not_found");
        // Like a named location: terms a policy requires cannot disappear under it.
        var key = id.ToString("D");
        var grants = await db.AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId && p.DeletedAt == null).Select(p => p.Grant).ToListAsync(ct);
        if (grants.Any(g => g.Contains(key, StringComparison.OrdinalIgnoreCase)))
        {
            throw AppException.Conflict("terms_in_use");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.terms_deleted", "terms_of_use", id, new { row.Name, row.Version }, null), ct);
            return true;
        }, ct);
    }

    public async Task AcceptTermsOfUseAsync(Guid tenantId, Guid userId, Guid termsId, int version, string? ip, CancellationToken ct)
    {
        var terms = await db.TermsOfUse.IgnoreQueryFilters().AsNoTracking()
                        .FirstOrDefaultAsync(t => t.Id == termsId && t.TenantId == tenantId && t.DeletedAt == null, ct)
                    ?? throw AppException.NotFound("terms_not_found");
        if (terms.Version != version)
        {
            throw AppException.Conflict("terms_changed");
        }

        var now = clock.GetUtcNow();
        var cleanIp = ip is { Length: > 64 } ? ip[..64] : ip;
        await InTransactionAsync(async () =>
        {
            // Accepting twice (two tabs) is the same acceptance.
            var n = await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.terms_acceptances (id, tenant_id, terms_id, user_id, version, accepted_at, ip, created_at, updated_at)
                VALUES ({Guid.CreateVersion7()}, {tenantId}, {termsId}, {userId}, {version}, {now}, {cleanIp}, {now}, {now})
                ON CONFLICT (terms_id, user_id, version) WHERE deleted_at IS NULL DO NOTHING
                """, ct);
            if (n > 0)
            {
                await audit.WriteAsync(Audit(new Actor(userId, null, cleanIp, null), tenantId, "user.terms_accepted", "user", userId, null,
                    new { termsId, terms.Name, version }), ct);
            }

            return true;
        }, ct);
    }

    public async Task<AuthenticationStrength> SaveAuthenticationStrengthAsync(Guid tenantId, Guid? id, string? name, IReadOnlyList<string>? combinations, Actor actor,
        CancellationToken ct)
    {
        var cleanName = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        var combos = (combinations ?? []).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var errors = new List<FieldError>();
        if (cleanName.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "strength_name_invalid"));
        }

        if (combos.Count == 0 || combos.Any(c => !Access.AuthStrengths.Combinations.ContainsKey(c)))
        {
            errors.Add(new FieldError("combinations", "strength_combinations_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            AuthenticationStrength? row = null;
            if (id is { } existing)
            {
                row = await db.AuthenticationStrengths.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.Id == existing && s.TenantId == tenantId && s.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("strength_not_found");
            }

            var before = row is null ? null : new { row.Name, row.Combinations };
            if (row is null)
            {
                row = new AuthenticationStrength { TenantId = tenantId };
                db.AuthenticationStrengths.Add(row);
            }

            row.Name = cleanName;
            row.Combinations = JsonSerializer.Serialize(combos);
            await SaveUniqueAsync(ct, ("ux_authentication_strengths_name", "strength_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, before is null ? "policy.strength_created" : "policy.strength_changed", "authentication_strength", row.Id,
                before, new { row.Name, combinations = combos }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteAuthenticationStrengthAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.AuthenticationStrengths.IgnoreQueryFilters().FirstOrDefaultAsync(s => s.Id == id && s.TenantId == tenantId && s.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("strength_not_found");
        var key = id.ToString("D");
        var grants = await db.AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId && p.DeletedAt == null).Select(p => p.Grant).ToListAsync(ct);
        if (grants.Any(g => g.Contains(key, StringComparison.OrdinalIgnoreCase)))
        {
            throw AppException.Conflict("strength_in_use");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.strength_deleted", "authentication_strength", id, new { row.Name }, null), ct);
            return true;
        }, ct);
    }

    private static readonly string[] RiskOrder = ["LOW", "MEDIUM", "HIGH"];

    public async Task RaiseUserRiskAsync(Guid tenantId, Guid userId, string level, string reason, CancellationToken ct)
    {
        if (!RiskOrder.Contains(level, StringComparer.Ordinal))
        {
            throw new ArgumentOutOfRangeException(nameof(level));
        }

        await InTransactionAsync(async () =>
        {
            await LockUserAsync(userId, ct);
            var now = clock.GetUtcNow();
            var row = await db.UserRisks.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.UserId == userId && r.TenantId == tenantId && r.DeletedAt == null, ct);
            var live = row is not null && Access.UserRiskLevels.LiveStates.Contains(row.State);
            if (live && Array.IndexOf(RiskOrder, row!.Level) >= Array.IndexOf(RiskOrder, level))
            {
                return false;
            }

            if (row is null)
            {
                row = new UserRisk { TenantId = tenantId, UserId = userId };
                db.UserRisks.Add(row);
            }

            if (!live)
            {
                row.DetectedAt = now;
                row.State = "AT_RISK";
            }

            row.Level = level;
            row.Reason = reason;
            row.ChangedAt = now;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(Actor.System, tenantId, "user.risk_detected", "user", userId, null, new { level, reason }), ct);
            return true;
        }, ct);
    }

    public async Task ConfirmUserCompromisedAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            await LockUserAsync(userId, ct);
            var now = clock.GetUtcNow();
            var row = await db.UserRisks.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.UserId == userId && r.TenantId == tenantId && r.DeletedAt == null, ct);
            if (row is null)
            {
                row = new UserRisk { TenantId = tenantId, UserId = userId, DetectedAt = now };
                db.UserRisks.Add(row);
            }
            else if (!Access.UserRiskLevels.LiveStates.Contains(row.State))
            {
                row.DetectedAt = now;
            }

            row.Level = "HIGH";
            row.State = "CONFIRMED_COMPROMISED";
            row.Reason = "admin_confirmed";
            row.ChangedAt = now;
            // The attacker may know the password: the next password sign-in must change it, and nothing signed in so far stays.
            await db.Passwords.IgnoreQueryFilters().Where(p => p.UserId == userId && p.DeletedAt == null).ExecuteUpdateAsync(s => s.SetProperty(p => p.MustChange, true), ct);
            var user = await db.Users.IgnoreQueryFilters().FirstAsync(u => u.Id == userId, ct);
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            await db.SaveChangesAsync(ct);
            await EndSessionsAsync(userId, null, "user_compromised", ct);
            await RevokeAllAppPasswordsAsync(tenantId, userId, ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.risk_confirmed", "user", userId, null, new { level = row.Level }), ct);
            return true;
        }, ct);
    }

    public async Task DismissUserRiskAsync(Guid tenantId, Guid userId, Actor actor, CancellationToken ct)
    {
        await InTransactionAsync(async () =>
        {
            await LockUserAsync(userId, ct);
            var row = await db.UserRisks.IgnoreQueryFilters().FirstOrDefaultAsync(r => r.UserId == userId && r.TenantId == tenantId && r.DeletedAt == null &&
                                                                                       Access.UserRiskLevels.LiveStates.Contains(r.State), ct)
                      ?? throw AppException.NotFound("user_risk_not_found");
            var before = new { row.Level, row.State };
            row.State = "DISMISSED";
            row.ChangedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "user.risk_dismissed", "user", userId, before, new { row.State }), ct);
            return true;
        }, ct);
    }

    /// <summary>docs/00 D99: a password the person chose (not an administrator's temporary one) remediates a live user risk.</summary>
    private async Task RemediateUserRiskAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var n = await db.UserRisks.IgnoreQueryFilters().Where(r => r.UserId == userId && r.TenantId == tenantId && r.DeletedAt == null &&
                                                                   Access.UserRiskLevels.LiveStates.Contains(r.State))
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.State, "REMEDIATED").SetProperty(r => r.ChangedAt, now), ct);
        if (n > 0)
        {
            await audit.WriteAsync(Audit(Actor.System, tenantId, "user.risk_remediated", "user", userId, null, new { by = "password_change" }), ct);
        }
    }
}
