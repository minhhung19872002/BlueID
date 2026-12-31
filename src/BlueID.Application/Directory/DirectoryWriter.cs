using System.Globalization;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace BlueID.Application.Directory;

/// <summary>Who performs a directory change (for audit rows and event "actor").</summary>
public sealed record Actor(Guid? UserId, string? Name, string? Ip, string? UserAgent, string Type = "user")
{
    public static readonly Actor System = new(null, "system", null, null, "system");
}

public sealed record NewUser(
    string UserPrincipalName,
    string DisplayName,
    string? GivenName = null,
    string? FamilyName = null,
    string? JobTitle = null,
    string? Department = null,
    string? Locale = null,
    string? TimeZone = null,
    string? Password = null,
    bool MustChangePassword = false,
    UserSource Source = UserSource.Local,
    string? ExternalId = null,
    Guid? Id = null,
    AccountType AccountType = AccountType.Member,
    ResourceKind? ResourceKind = null,
    int? Capacity = null,
    string? Location = null,
    string? Office = null,
    string? MobilePhone = null,
    string? UsageLocation = null);

public sealed record UserPatch(
    string? DisplayName = null,
    string? GivenName = null,
    string? FamilyName = null,
    string? JobTitle = null,
    string? Department = null,
    string? Office = null,
    string? MobilePhone = null,
    string? BusinessPhone = null,
    string? Locale = null,
    string? TimeZone = null,
    string? HourCycle = null,
    string? EmployeeId = null,
    string? UsageLocation = null,
    int? Capacity = null,
    string? Location = null,
    string? Pronouns = null,
    string? NamePronunciation = null,
    /// <summary>Contract 1.41 (docs/00 D107): extension attribute values to set (null removes one); attributes not named are kept.</summary>
    IReadOnlyDictionary<string, System.Text.Json.JsonElement>? Extensions = null,
    /// <summary>Contract 1.42 (docs/00 D115): yyyy-MM-dd; empty clears.</summary>
    string? EmployeeHireDate = null,
    string? EmployeeLeaveDate = null);

/// <summary>
/// The only path that writes the directory (PROMPT 11). Every change writes directory.change_log and events.outbox in
/// the same transaction as the change, plus the audit row; nothing is published outside the transaction.
/// </summary>
public partial interface IDirectoryWriter
{
    Task<Tenant> CreateTenantAsync(string name, string slug, TenantType type, string defaultLocale, string defaultTimeZone, Actor actor, CancellationToken ct,
        string dataRegion = "default");
    /// <summary>A domain whose labels mix scripts (Latin + Cyrillic…) needs <paramref name="confirmMixedScript"/> (PROMPT 0.2).</summary>
    /// <param name="supportedServices">Contract 1.21 (D53): null = ["email"].</param>
    Task<TenantDomain> AddDomainAsync(Guid tenantId, string domain, bool verified, bool isDefault, Actor actor, CancellationToken ct, bool confirmMixedScript = false,
        IReadOnlyList<string>? supportedServices = null, bool platform = false);
    Task<User> CreateUserAsync(Guid tenantId, NewUser input, Actor actor, CancellationToken ct);

    /// <summary>Contract 1.19: a resource account and its owner (manager) in one transaction; returns its id.</summary>
    Task<Guid> CreateResourceAccountAsync(Guid tenantId, NewUser input, Guid? ownerId, Actor actor, CancellationToken ct);
    Task<User> UpdateUserAsync(Guid tenantId, Guid userId, UserPatch patch, Actor actor, CancellationToken ct);
    Task SetUserEnabledAsync(Guid tenantId, Guid userId, bool enabled, string reason, Actor actor, CancellationToken ct);
    Task AssignAdminRoleAsync(Guid tenantId, Guid userId, string roleCode, Actor actor, CancellationToken ct);

    /// <summary>Revokes the given sessions of a user (null = all) and raises user.sessions_revoked (docs/05 7.2).</summary>
    Task<int> RevokeSessionsAsync(Guid tenantId, Guid userId, IReadOnlyList<Guid>? sessionIds, string reason, Actor actor, CancellationToken ct);

    /// <summary>
    /// Suspends a customer tenant (every session of its people ends, products hear tenant.suspended and refuse its tokens) or
    /// resumes it (tenant.resumed). The platform tenant cannot be suspended. Idempotent.
    /// </summary>
    Task SetTenantSuspendedAsync(Guid tenantId, bool suspended, string? reason, Actor actor, CancellationToken ct);

    /// <summary>
    /// Sets a new password: every session ends and the security stamp changes (PROMPT 6.2); raises
    /// user.credentials_changed (kind = password). Returns the user with the new stamp.
    /// </summary>
    Task<User> ChangePasswordAsync(Guid tenantId, Guid userId, string newPassword, bool mustChange, string reason, Actor actor, CancellationToken ct);

    /// <summary>
    /// Confirms a second factor (a pending TOTP/e-mail row, or a new WebAuthn row) and raises user.credentials_changed
    /// (kind = mfa_added). With the person's first factor the given recovery codes become their set; returns whether it did.
    /// </summary>
    Task<bool> AddMfaMethodAsync(Guid tenantId, Guid userId, MfaMethod method, IReadOnlyList<byte[]> recoveryCodeHashes, Actor actor, CancellationToken ct);

    /// <summary>Removes a second factor (kind = mfa_removed); the recovery codes go with the last one.</summary>
    Task RemoveMfaMethodAsync(Guid tenantId, Guid userId, Guid methodId, Actor actor, CancellationToken ct);

    Task SetDefaultMfaMethodAsync(Guid tenantId, Guid userId, Guid methodId, Actor actor, CancellationToken ct);

    /// <summary>Replaces the recovery codes of a person who has a second factor.</summary>
    Task ReplaceRecoveryCodesAsync(Guid tenantId, Guid userId, IReadOnlyList<byte[]> recoveryCodeHashes, Actor actor, CancellationToken ct);

    /// <param name="bannedWords">Null = keep the current list (contract 1.40, D87).</param>
    Task<PasswordPolicy> SetPasswordPolicyAsync(Guid tenantId, PasswordPolicy values, Actor actor, CancellationToken ct, IReadOnlyList<string>? bannedWords = null);

    Task<MfaPolicy> SetMfaPolicyAsync(Guid tenantId, MfaPolicy values, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D92: the person puts off registering a second factor until <paramref name="until"/>.</summary>
    Task SnoozeRegistrationNudgeAsync(Guid tenantId, Guid userId, DateTimeOffset until, CancellationToken ct);

    Task<TokenPolicy> SetTokenPolicyAsync(Guid tenantId, int? accessTokenMinutes, int? refreshTokenDays, Actor actor, CancellationToken ct);

    /// <summary>
    /// Contract 1.25 (B-20, docs/00 D60): the tenant's self-service password reset. Every reset link of the tenant still waiting is
    /// cancelled — people ask again under the new rules.
    /// </summary>
    Task<SelfServiceResetPolicy> SetSelfServiceResetPolicyAsync(Guid tenantId, SelfServiceResetPolicy values, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter(
    BlueIdDbContext db, AuditWriter audit, PasswordService passwords, PasswordRules rules, PolicyReader policies, Mail.SecurityNotices notices,
    OAuth.BackchannelLogoutQueue backchannel, GroupGraph graph, Licensing licensing, Infrastructure.Net.IDnsTxtLookup dns, TimeProvider clock,
    Microsoft.Extensions.Logging.ILogger<DirectoryWriter> log)
    : IDirectoryWriter
{
    public async Task<Tenant> CreateTenantAsync(string name, string slug, TenantType type, string defaultLocale, string defaultTimeZone, Actor actor, CancellationToken ct,
        string dataRegion = "default")
    {
        var tenant = new Tenant
        {
            Name = Identifiers.CleanText(name),
            Slug = slug.Trim().ToLowerInvariant(),
            Type = type,
            DefaultLocale = defaultLocale,
            DefaultTimeZone = TimeZones.Require(defaultTimeZone),
            DataRegion = dataRegion,
        };
        tenant.TenantId = tenant.Id;
        return await InTransactionAsync(async () =>
        {
            db.Tenants.Add(tenant);
            db.TenantSlugs.Add(new TenantSlug { TenantId = tenant.Id, Slug = tenant.Slug });
            await SaveUniqueAsync(ct, [("ux_tenants_single_platform", "platform_tenant_exists"), .. SlugTaken]);
            await ChangeAsync(tenant.Id, "tenant", tenant.Id, "created", null, ct);
            await audit.WriteAsync(Audit(actor, tenant.Id, "tenant.created", "tenant", tenant.Id, null, new { tenant.Name, tenant.Slug, Type = tenant.Type.ToString(), tenant.DataRegion }), ct);
            return tenant;
        }, ct);
    }

    public async Task<TenantDomain> AddDomainAsync(Guid tenantId, string domain, bool verified, bool isDefault, Actor actor, CancellationToken ct,
        bool confirmMixedScript = false, IReadOnlyList<string>? supportedServices = null, bool platform = false)
    {
        if (!Identifiers.TryNormalizeDomain(domain, out var d))
        {
            throw new ValidationFailedException([new FieldError("domain", "domain_invalid")]);
        }

        if (!confirmMixedScript && Identifiers.DomainForDisplay(d).Split('.').Any(Confusables.MixesScripts))
        {
            throw AppException.Unprocessable("mixed_script_domain");
        }

        var row = new TenantDomain
        {
            TenantId = tenantId,
            Domain = d,
            VerificationToken = "blueid-verify=" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)),
            VerifiedAt = verified ? clock.GetUtcNow() : null,
            IsDefault = isDefault,
            SupportedServices = CleanServices(supportedServices ?? [DomainServices.Email]),
            IsPlatform = platform,
        };
        return await InTransactionAsync(async () =>
        {
            // Contract 1.55: the first platform domain is the fallback.
            row.IsFallback = platform && !await db.Domains.IgnoreQueryFilters().AnyAsync(x => x.TenantId == tenantId && x.IsFallback && x.DeletedAt == null, ct);
            db.Domains.Add(row);
            await SaveUniqueAsync(ct, ("ux_domains_domain", "domain_taken"), ("ux_domains_tenant_domain", "domain_exists"),
                ("ux_domains_one_default", "domain_default_exists"));
            if (verified)
            {
                await ChangeAsync(tenantId, "tenant", tenantId, "domain_verified", new { domain = d, supportedServices = row.SupportedServices }, ct,
                    "tenant.domain_verified");
            }

            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_added", "domain", row.Id, null, new { domain = d, verified, supportedServices = row.SupportedServices }),
                ct);
            return row;
        }, ct);
    }

    public async Task<User> CreateUserAsync(Guid tenantId, NewUser input, Actor actor, CancellationToken ct)
    {
        var errors = new List<FieldError>();
        if (!Identifiers.TryNormalizeAddress(input.UserPrincipalName, out var upn))
        {
            errors.Add(new FieldError("userPrincipalName", "upn_invalid"));
        }

        var displayName = Identifiers.CleanText(input.DisplayName);
        if (displayName.Length is 0 or > 256)
        {
            errors.Add(new FieldError("displayName", "display_name_invalid"));
        }

        if (input.TimeZone is { } tz && !TimeZones.IsValid(tz))
        {
            errors.Add(new FieldError("timeZone", "time_zone_invalid"));
        }

        var usageLocation = Clean(input.UsageLocation);
        if (usageLocation is not null && !IsCountryCode(usageLocation))
        {
            errors.Add(new FieldError("usageLocation", "usage_location_invalid"));
        }

        // Contract 1.19: a resource account (shared mailbox, room, equipment) has its kind, never a password; guests come by invitation only.
        if (input.AccountType is AccountType.Guest or AccountType.Partner)
        {
            throw new InvalidOperationException("Guests are created by invitation (DirectoryWriter.Guests).");
        }

        var resource = input.AccountType == AccountType.Resource;
        if (resource != input.ResourceKind.HasValue)
        {
            errors.Add(new FieldError("resource.kind", "resource_kind_invalid"));
        }

        if (resource && input.Password is not null)
        {
            errors.Add(new FieldError("password", "resource_account_no_sign_in"));
        }

        errors.AddRange(ResourceFieldErrors(input.ResourceKind, input.Capacity, input.Location));
        if (input.Password is { } pw && !resource)
        {
            var policy = await policies.PasswordAsync(tenantId, ct);
            errors.AddRange(PasswordRules.Check(pw, policy, new User { UserPrincipalName = input.UserPrincipalName, DisplayName = displayName }));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        // The sign-in name must be in a verified domain of the tenant (PROMPT 6.3).
        var domain = Identifiers.DomainOf(upn);
        var domainOk = await db.Domains.IgnoreQueryFilters()
            .AnyAsync(x => x.TenantId == tenantId && x.Domain == domain && x.VerifiedAt != null && x.DeletedAt == null, ct);
        if (!domainOk)
        {
            throw AppException.Unprocessable("domain_not_verified");
        }

        await EnsureNotConfusableAsync(tenantId, null, upn, displayName, ct);
        var user = new User
        {
            TenantId = tenantId,
            UserPrincipalName = upn,
            UpnSkeleton = Confusables.Skeleton(upn),
            DisplayName = displayName,
            DisplayNameSkeleton = Confusables.Skeleton(displayName),
            GivenName = Clean(input.GivenName),
            FamilyName = Clean(input.FamilyName),
            Mail = upn,
            JobTitle = Clean(input.JobTitle),
            Department = Clean(input.Department),
            Locale = input.Locale,
            TimeZone = input.TimeZone,
            Source = input.Source,
            ExternalId = input.ExternalId,
            AccountType = input.AccountType,
            ResourceKind = input.ResourceKind,
            Capacity = input.Capacity,
            Location = Clean(input.Location),
            Office = Clean(input.Office),
            MobilePhone = Clean(input.MobilePhone),
            UsageLocation = usageLocation,
        };
        if (input.Id is { } id)
        {
            user.Id = id;
        }

        return await InTransactionAsync(async () =>
        {
            db.Users.Add(user);
            db.UserAddresses.Add(new UserAddress { TenantId = tenantId, UserId = user.Id, Address = upn, Type = AddressType.Primary });
            await SaveUniqueAsync(ct, ("ux_users_upn", "upn_taken"), ("ux_user_addresses_address", "address_taken"),
                ("ux_users_external_id", "external_id_taken"));
            if (input.Password is { } password)
            {
                await passwords.SetAsync(user, password, input.MustChangePassword, ct);
            }

            var created = new Dictionary<string, object?>
            {
                ["upn"] = upn, ["mail"] = upn, ["displayName"] = displayName, ["accountType"] = EnumConversions.ToUpperName(user.AccountType).ToLowerInvariant(),
                ["source"] = EnumConversions.ToUpperName(user.Source).ToLowerInvariant(),
            };
            if (user.ResourceKind is { } kind)
            {
                // Contract 1.19 (7.2): what a resource account stands for, in the payload's lower case.
                created["resourceKind"] = EnumConversions.ToUpperName(kind).ToLowerInvariant();
            }

            await ChangeAsync(tenantId, "user", user.Id, "created", created, ct, "user.created");
            await audit.WriteAsync(Audit(actor, tenantId, "user.created", "user", user.Id, null, new { upn, displayName }), ct);
            await RecomputeDynamicForUserAsync(user, actor, ct);
            return user;
        }, ct);
    }

    public async Task<Guid> CreateResourceAccountAsync(Guid tenantId, NewUser input, Guid? ownerId, Actor actor, CancellationToken ct)
    {
        if (input.AccountType != AccountType.Resource)
        {
            throw new ValidationFailedException([new FieldError("resource.kind", "resource_kind_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            var user = await CreateUserAsync(tenantId, input, actor, ct);
            if (ownerId is { } owner)
            {
                await SetManagerAsync(tenantId, user.Id, owner, actor, ct);
            }

            return user.Id;
        }, ct);
    }

    private static bool IsCountryCode(string value) => value.Length == 2 && value.All(char.IsAsciiLetterUpper);

    public async Task<User> UpdateUserAsync(Guid tenantId, Guid userId, UserPatch patch, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        var before = Snapshot(user);
        var changed = new List<string>();
        void Set(string name, string? value, Func<string?> get, Action<string?> set)
        {
            if (value is null)
            {
                return;
            }

            var v = value.Length == 0 ? null : Identifiers.CleanText(value);
            if (!string.Equals(get(), v, StringComparison.Ordinal))
            {
                set(v);
                changed.Add(name);
            }
        }

        if (patch.DisplayName is { } dn && Identifiers.CleanText(dn).Length is 0 or > 256)
        {
            throw new ValidationFailedException([new FieldError("displayName", "display_name_invalid")]);
        }

        if (patch.TimeZone is { Length: > 0 } tz && !TimeZones.IsValid(tz))
        {
            throw new ValidationFailedException([new FieldError("timeZone", "time_zone_invalid")]);
        }

        if (patch.HourCycle is { Length: > 0 } hc && hc is not ("h12" or "h23"))
        {
            throw new ValidationFailedException([new FieldError("hourCycle", "hour_cycle_invalid")]);
        }

        if (patch.Locale is { Length: > 0 } loc && !Locales.IsValid(loc))
        {
            throw new ValidationFailedException([new FieldError("locale", "locale_invalid")]);
        }

        Set("displayName", patch.DisplayName, () => user.DisplayName, v => user.DisplayName = v!);
        Set("givenName", patch.GivenName, () => user.GivenName, v => user.GivenName = v);
        Set("familyName", patch.FamilyName, () => user.FamilyName, v => user.FamilyName = v);
        Set("jobTitle", patch.JobTitle, () => user.JobTitle, v => user.JobTitle = v);
        Set("department", patch.Department, () => user.Department, v => user.Department = v);
        Set("office", patch.Office, () => user.Office, v => user.Office = v);
        Set("mobilePhone", patch.MobilePhone, () => user.MobilePhone, v => user.MobilePhone = v);
        Set("businessPhone", patch.BusinessPhone, () => user.BusinessPhone, v => user.BusinessPhone = v);
        Set("locale", patch.Locale, () => user.Locale, v => user.Locale = v);
        Set("timeZone", patch.TimeZone, () => user.TimeZone, v => user.TimeZone = v);
        Set("hourCycle", patch.HourCycle, () => user.HourCycle, v => user.HourCycle = v);
        Set("employeeId", patch.EmployeeId, () => user.EmployeeId, v => user.EmployeeId = v);
        if (patch.UsageLocation is { Length: > 0 } ul && !IsCountryCode(ul))
        {
            throw new ValidationFailedException([new FieldError("usageLocation", "usage_location_invalid")]);
        }

        Set("usageLocation", patch.UsageLocation, () => user.UsageLocation, v => user.UsageLocation = v);
        // Contract 1.42 (D115): the dates lifecycle workflows count from.
        void SetDate(string name, string? value, Func<DateOnly?> get, Action<DateOnly?> set)
        {
            if (value is null)
            {
                return;
            }

            DateOnly? v = null;
            if (value.Length > 0)
            {
                if (!DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) || d.Year is < 1900 or > 2200)
                {
                    throw new ValidationFailedException([new FieldError(name, "employee_date_invalid")]);
                }

                v = d;
            }

            if (get() != v)
            {
                set(v);
                changed.Add(name);
            }
        }

        SetDate("employeeHireDate", patch.EmployeeHireDate, () => user.EmployeeHireDate, v => user.EmployeeHireDate = v);
        SetDate("employeeLeaveDate", patch.EmployeeLeaveDate, () => user.EmployeeLeaveDate, v => user.EmployeeLeaveDate = v);
        if (patch.Pronouns is not null || patch.NamePronunciation is not null)
        {
            // Contract 1.30 (B-24): only fields the tenant turned on; refused, not ignored, so a client learns it.
            var fields = await policies.ProfileFieldsAsync(tenantId, ct);
            var fieldErrors = new List<FieldError>();
            void Check(string field, string? value, bool enabled, int max)
            {
                if (value is null)
                {
                    return;
                }

                if (!enabled)
                {
                    fieldErrors.Add(new FieldError(field, "profile_field_disabled"));
                }
                else if (Identifiers.CleanText(value).Length > max)
                {
                    fieldErrors.Add(new FieldError(field, "profile_field_too_long"));
                }
            }

            Check("pronouns", patch.Pronouns, fields.Pronouns, 40);
            Check("namePronunciation", patch.NamePronunciation, fields.NamePronunciation, 100);
            if (fieldErrors.Count > 0)
            {
                throw new ValidationFailedException(fieldErrors);
            }
        }

        Set("pronouns", patch.Pronouns, () => user.Pronouns, v => user.Pronouns = v);
        Set("namePronunciation", patch.NamePronunciation, () => user.NamePronunciation, v => user.NamePronunciation = v);
        // Contract 1.19: capacity (rooms) and location (resource accounts); a capacity can be changed, not removed.
        // An empty location clears it on a resource account; on a person any location is refused.
        var resourceErrors = ResourceFieldErrors(user.ResourceKind, patch.Capacity, patch.Location).ToList();
        if (resourceErrors.Count > 0)
        {
            throw new ValidationFailedException(resourceErrors);
        }

        if (patch.Capacity is { } capacity && user.Capacity != capacity)
        {
            user.Capacity = capacity;
            changed.Add("capacity");
        }

        Set("location", patch.Location, () => user.Location, v => user.Location = v);
        if (patch.Extensions is { Count: > 0 } extensions && await ApplyExtensionsAsync(user, extensions, ct))
        {
            changed.Add("extensions");
        }

        if (changed.Count == 0)
        {
            return user;
        }

        if (changed.Contains("displayName"))
        {
            await EnsureNotConfusableAsync(tenantId, user.Id, null, user.DisplayName, ct);
            user.DisplayNameSkeleton = Confusables.Skeleton(user.DisplayName);
        }

        return await InTransactionAsync(async () =>
        {
            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", user.Id, "updated", new { changed }, ct, "user.updated");
            await audit.WriteAsync(Audit(actor, tenantId, "user.updated", "user", user.Id, before, Snapshot(user)), ct);
            await RecomputeDynamicForUserAsync(user, actor, ct);
            return user;
        }, ct);
    }

    public async Task SetUserEnabledAsync(Guid tenantId, Guid userId, bool enabled, string reason, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        var target = enabled ? UserStatus.Active : UserStatus.Disabled;
        if (user.Status == target)
        {
            return;
        }

        await InTransactionAsync(async () =>
        {
            if (!enabled)
            {
                // Under the tenant lock (BUG-119): parallel disables (a sync, two administrators) are checked one after the other.
                await LockTenantAsync(tenantId, ct);
                await EnsureNotLastGlobalAdminAsync(tenantId, userId, ct);
            }

            user.Status = target;
            if (!enabled)
            {
                // A disabled account loses every session at once; products are told by the event (docs/05 7.5).
                user.SecurityStamp = Guid.NewGuid().ToString("N");
                await EndSessionsAsync(userId, null, "user_disabled", ct);
            }

            await db.SaveChangesAsync(ct);
            await ChangeAsync(tenantId, "user", userId, enabled ? "enabled" : "disabled",
                enabled ? new { } : new { reason }, ct, enabled ? "user.enabled" : "user.disabled");
            await audit.WriteAsync(Audit(actor, tenantId, enabled ? "user.enabled" : "user.disabled", "user", userId, null, new { reason }), ct);
            await RecomputeDynamicForUserAsync(user, actor, ct);
            return true;
        }, ct);
    }

    public async Task AssignAdminRoleAsync(Guid tenantId, Guid userId, string roleCode, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            db.AdminRoleAssignments.Add(new AdminRoleAssignment { TenantId = tenantId, UserId = userId, RoleCode = roleCode });
            await SaveUniqueAsync(ct, ("ux_admin_role_assignments", "role_already_assigned"));
            await audit.WriteAsync(Audit(actor, tenantId, "admin_role.assigned", "user", userId, null, new { role = roleCode }), ct);
            await AdminRolesChangedAsync(tenantId, userId, ct);
            return true;
        }, ct);
    }

    public async Task SetTenantSuspendedAsync(Guid tenantId, bool suspended, string? reason, Actor actor, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct) ?? throw AppException.NotFound("tenant_not_found");
        if (tenant.Type == TenantType.Platform)
        {
            throw AppException.Unprocessable("platform_tenant_not_suspendable");
        }

        if ((tenant.Status == TenantStatus.Suspended) == suspended)
        {
            return;
        }

        var why = string.IsNullOrWhiteSpace(reason) ? "admin_action" : reason.Trim();
        if (suspended && why.Length > 200)
        {
            throw new ValidationFailedException([new FieldError("reason", "reason_too_long")]);
        }

        await InTransactionAsync(async () =>
        {
            var before = tenant.Status;
            // A resumed tenant is ACTIVE (a trial suspended and resumed is no longer a trial: docs/00 D28).
            tenant.Status = suspended ? TenantStatus.Suspended : TenantStatus.Active;
            await db.SaveChangesAsync(ct);
            if (suspended)
            {
                await EndTenantSessionsAsync(tenantId, "tenant_suspended", ct);
            }
            else
            {
                await GiveOpenReviewsTimeAsync(tenantId, ct);
            }

            await ChangeAsync(tenantId, "tenant", tenantId, suspended ? "suspended" : "resumed", suspended ? new { reason = why } : new { }, ct,
                suspended ? "tenant.suspended" : "tenant.resumed");
            await audit.WriteAsync(Audit(actor, tenantId, suspended ? "tenant.suspended" : "tenant.resumed", "tenant", tenantId, new { status = before.ToString() },
                new { status = tenant.Status.ToString(), reason = suspended ? why : null }), ct);
            return true;
        }, ct);
    }

    /// <summary>
    /// Ends every session in the tenant — its people's, and guest sessions opened from them in other tenants — and queues
    /// back-channel logout. No per-person event: tenant.suspended tells products to refuse every token of the tenant.
    /// </summary>
    private async Task EndTenantSessionsAsync(Guid tenantId, string reason, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var ids = await db.Sessions.IgnoreQueryFilters().Where(x => x.TenantId == tenantId && x.RevokedAt == null).Select(x => x.Id).ToListAsync(ct);
        if (ids.Count == 0)
        {
            return;
        }

        foreach (var chunk in ids.Chunk(1000))
        {
            await db.Sessions.IgnoreQueryFilters().Where(x => chunk.Contains(x.Id))
                .ExecuteUpdateAsync(x => x.SetProperty(v => v.RevokedAt, now).SetProperty(v => v.RevokeReason, reason), ct);
            await backchannel.EnqueueAsync(chunk, ct);
            var children = await db.Sessions.IgnoreQueryFilters()
                .Where(x => x.ParentSessionId != null && chunk.Contains(x.ParentSessionId.Value) && x.RevokedAt == null)
                .Select(x => new { x.Id, x.UserId, x.TenantId }).ToListAsync(ct);
            if (children.Count > 0)
            {
                var childIds = children.Select(c => c.Id).ToList();
                await db.Sessions.IgnoreQueryFilters().Where(x => childIds.Contains(x.Id))
                    .ExecuteUpdateAsync(x => x.SetProperty(v => v.RevokedAt, now).SetProperty(v => v.RevokeReason, reason), ct);
                await backchannel.EnqueueAsync(childIds, ct);
                foreach (var g in children.GroupBy(c => (c.TenantId, c.UserId)))
                {
                    await ChangeAsync(g.Key.TenantId, "user", g.Key.UserId, "sessions_revoked", new { reason, sessionIds = g.Select(c => c.Id).ToList() }, ct,
                        "user.sessions_revoked");
                }
            }
        }
    }

    public async Task<int> RevokeSessionsAsync(Guid tenantId, Guid userId, IReadOnlyList<Guid>? sessionIds, string reason, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        return await InTransactionAsync(async () =>
        {
            var ids = await EndSessionsAsync(userId, sessionIds, reason, ct);
            if (ids.Count == 0)
            {
                return 0;
            }

            if (sessionIds is null)
            {
                // All sessions: the stamp changes so a cookie issued a moment ago cannot slip through.
                user.SecurityStamp = Guid.NewGuid().ToString("N");
                await db.SaveChangesAsync(ct);
            }

            await ChangeAsync(tenantId, "user", userId, "sessions_revoked",
                new { reason, sessionIds = sessionIds is null ? null : ids }, ct, "user.sessions_revoked");
            await audit.WriteAsync(Audit(actor, tenantId, "user.sessions_revoked", "user", userId, null, new { reason, count = ids.Count, all = sessionIds is null }), ct);
            return ids.Count;
        }, ct);
    }

    public async Task<User> ChangePasswordAsync(Guid tenantId, Guid userId, string newPassword, bool mustChange, string reason, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        EnsureCanSignIn(user);
        var current = await passwords.CurrentAsync(userId, ct);
        if (current is not null && await passwords.VerifyAsync(user, current, newPassword, ct))
        {
            throw new ValidationFailedException([new FieldError("password", "password_same_as_current")]);
        }

        // Tenant policy: length, classes, common/breached list, own name, last N passwords (PROMPT 6.1).
        await rules.ValidateAsync(user, newPassword, ct);

        return await InTransactionAsync(async () =>
        {
            await passwords.SetAsync(user, newPassword, mustChange, ct);
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            await db.SaveChangesAsync(ct);
            await EndSessionsAsync(userId, null, "password_changed", ct);
            await ChangeAsync(tenantId, "user", userId, "credentials_changed", new { kind = "password" }, ct, "user.credentials_changed");
            await RevokeAllAppPasswordsAsync(tenantId, userId, ct);
            if (!mustChange)
            {
                await RemediateUserRiskAsync(tenantId, userId, ct);
            }

            await audit.WriteAsync(Audit(actor, tenantId, "user.password_changed", "user", userId, null, new { reason, mustChange }), ct);
            await notices.PasswordChangedAsync(user, ct);
            return user;
        }, ct);
    }

    public async Task<bool> AddMfaMethodAsync(Guid tenantId, Guid userId, MfaMethod method, IReadOnlyList<byte[]> recoveryCodeHashes, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        EnsureCanSignIn(user);
        if (method.UserId != userId || method.TenantId != tenantId || method.Type == MfaMethodType.RecoveryCodes)
        {
            throw AppException.Unprocessable("mfa_method_invalid");
        }

        return await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            // Serialises the enrolments of one person (first factor and recovery codes, default flag).
            await LockUserAsync(userId, ct);
            method.ConfirmedAt = now;
            method.IsDefault = !await db.MfaMethods.IgnoreQueryFilters().AnyAsync(m => m.UserId == userId && m.IsDefault && m.DeletedAt == null && m.Id != method.Id, ct);
            if (db.Entry(method).State == EntityState.Detached)
            {
                db.MfaMethods.Add(method);
            }

            var createdCodes = false;
            // No hashes = no recovery set now (an administrator's import, D94): the person's next own method makes it.
            if (recoveryCodeHashes.Count > 0 &&
                !await db.MfaMethods.IgnoreQueryFilters().AnyAsync(m => m.UserId == userId && m.Type == MfaMethodType.RecoveryCodes && m.DeletedAt == null, ct))
            {
                AddRecoverySet(tenantId, userId, recoveryCodeHashes, now);
                createdCodes = true;
            }

            await SaveUniqueAsync(ct, ("ux_mfa_methods_credential_id", "mfa_credential_registered"), ("ux_mfa_methods_one_email", "mfa_email_exists"),
                ("ux_mfa_methods_hardware_serial", "oath_serial_taken"));
            await ChangeAsync(tenantId, "user", userId, "credentials_changed", new { kind = "mfa_added" }, ct, "user.credentials_changed");
            await audit.WriteAsync(Audit(actor, tenantId, "user.mfa_added", "user", userId, null,
                new { methodId = method.Id, type = EnumConversions.ToUpperName(method.Type), method.Name, method.AttestationFormat }), ct);
            await notices.MfaAddedAsync(user, method.Type, ct);
            return createdCodes;
        }, ct);
    }

    public async Task RemoveMfaMethodAsync(Guid tenantId, Guid userId, Guid methodId, Actor actor, CancellationToken ct)
    {
        var user = await FindUserAsync(tenantId, userId, ct);
        var method = await FindFactorAsync(tenantId, userId, methodId, ct);
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            await LockUserAsync(userId, ct);
            method.DeletedAt = now;
            method.IsDefault = false;
            await db.SaveChangesAsync(ct);
            var left = await db.MfaMethods.IgnoreQueryFilters()
                .Where(m => m.UserId == userId && m.DeletedAt == null && m.ConfirmedAt != null && m.Type != MfaMethodType.RecoveryCodes)
                .OrderBy(m => m.CreatedAt).ThenBy(m => m.Id).ToListAsync(ct);
            if (left.Count == 0)
            {
                await DropRecoverySetAsync(userId, now, ct);
            }
            else if (!left.Any(m => m.IsDefault))
            {
                left[0].IsDefault = true;
                await db.SaveChangesAsync(ct);
            }

            await ChangeAsync(tenantId, "user", userId, "credentials_changed", new { kind = "mfa_removed" }, ct, "user.credentials_changed");
            await audit.WriteAsync(Audit(actor, tenantId, "user.mfa_removed", "user", userId, null,
                new { methodId, type = EnumConversions.ToUpperName(method.Type), method.Name }), ct);
            await notices.MfaRemovedAsync(user, method.Type, ct);
            return true;
        }, ct);
    }

    public async Task SetDefaultMfaMethodAsync(Guid tenantId, Guid userId, Guid methodId, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        var method = await FindFactorAsync(tenantId, userId, methodId, ct);
        if (method.IsDefault)
        {
            return;
        }

        await InTransactionAsync(async () =>
        {
            await LockUserAsync(userId, ct);
            await db.MfaMethods.IgnoreQueryFilters().Where(m => m.UserId == userId && m.IsDefault)
                .ExecuteUpdateAsync(m => m.SetProperty(x => x.IsDefault, false), ct);
            method.IsDefault = true;
            await SaveUniqueAsync(ct, ("ux_mfa_methods_one_default", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "user.mfa_default_changed", "user", userId, null, new { methodId }), ct);
            return true;
        }, ct);
    }

    public async Task ReplaceRecoveryCodesAsync(Guid tenantId, Guid userId, IReadOnlyList<byte[]> recoveryCodeHashes, Actor actor, CancellationToken ct)
    {
        await FindUserAsync(tenantId, userId, ct);
        await InTransactionAsync(async () =>
        {
            var now = clock.GetUtcNow();
            await LockUserAsync(userId, ct);
            if (!await db.MfaMethods.IgnoreQueryFilters().AnyAsync(m => m.UserId == userId && m.DeletedAt == null && m.ConfirmedAt != null && m.Type != MfaMethodType.RecoveryCodes, ct))
            {
                throw AppException.Unprocessable("mfa_none");
            }

            await DropRecoverySetAsync(userId, now, ct);
            AddRecoverySet(tenantId, userId, recoveryCodeHashes, now);
            await SaveUniqueAsync(ct, ("ux_mfa_methods_one_recovery_set", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "user.recovery_codes_replaced", "user", userId, null, new { count = recoveryCodeHashes.Count }), ct);
            return true;
        }, ct);
    }

    public async Task<PasswordPolicy> SetPasswordPolicyAsync(Guid tenantId, PasswordPolicy values, Actor actor, CancellationToken ct, IReadOnlyList<string>? bannedWords = null)
    {
        var errors = new List<FieldError>();
        void Range(string field, int? value, int min, int max)
        {
            if (value is { } v && (v < min || v > max))
            {
                errors.Add(new FieldError(field, "policy_value_out_of_range", new Dictionary<string, object?> { ["min"] = min, ["max"] = max }));
            }
        }

        Range("minLength", values.MinLength, PasswordPolicy.FloorMinLength, 128);
        Range("requireClasses", values.RequireClasses, 0, 4);
        Range("maxAgeDays", values.MaxAgeDays, 1, 3650);
        Range("history", values.History, 0, 24);
        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.PasswordPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.MinLength, row.RequireClasses, row.BlocklistEnabled, row.MaxAgeDays, row.History, bannedWords = row.BannedWords.Length };
            if (row is null)
            {
                row = new PasswordPolicy { TenantId = tenantId };
                db.PasswordPolicies.Add(row);
            }

            row.MinLength = values.MinLength;
            row.RequireClasses = values.RequireClasses;
            row.BlocklistEnabled = values.BlocklistEnabled;
            row.MaxAgeDays = values.MaxAgeDays;
            row.History = values.History;
            if (bannedWords is not null)
            {
                row.BannedWords = [.. bannedWords];
            }

            await SaveUniqueAsync(ct, ("ux_password_policies_tenant", "conflict"));
            // The audit records how many words, not the words: they may name things the organisation keeps private.
            await audit.WriteAsync(Audit(actor, tenantId, "policy.password_changed", "password_policy", row.Id, before,
                new { row.MinLength, row.RequireClasses, row.BlocklistEnabled, row.MaxAgeDays, row.History, bannedWords = row.BannedWords.Length }), ct);
            return row;
        }, ct);
    }

    public async Task SnoozeRegistrationNudgeAsync(Guid tenantId, Guid userId, DateTimeOffset until, CancellationToken ct) =>
        await db.Users.IgnoreQueryFilters().Where(u => u.Id == userId && u.TenantId == tenantId)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.MfaNudgeSnoozedUntil, until), ct);

    public async Task<MfaPolicy> SetMfaPolicyAsync(Guid tenantId, MfaPolicy values, Actor actor, CancellationToken ct)
    {
        if (values.RememberDeviceDays is < 0 or > 90)
        {
            throw new ValidationFailedException([new FieldError("rememberDeviceDays", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = 0, ["max"] = 90 })]);
        }

        if (values.AllowedAaguids.Count > 0 && values.PasskeyAttestation != PasskeyAttestation.Packed)
        {
            // An AAGUID without verified attestation is whatever the authenticator claims: no allow-list on it.
            throw new ValidationFailedException([new FieldError("allowedAaguids", "aaguid_allowlist_needs_packed")]);
        }

        if (values.AllowedAaguids.Count > 100 || values.AllowedAaguids.Contains(Guid.Empty))
        {
            throw new ValidationFailedException([new FieldError("allowedAaguids", "policy_value_invalid")]);
        }

        if (values.RegistrationNudgeDays is < 0 or > 14)
        {
            throw new ValidationFailedException([new FieldError("registrationNudgeDays", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = 0, ["max"] = 14 })]);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.MfaPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.Required, row.EmailOtpAllowed, row.RememberDeviceDays, Attestation = EnumConversions.ToUpperName(row.PasskeyAttestation), row.AppPasswordsAllowed, row.AllowedAaguids, row.RegistrationNudgeDays };
            if (row is null)
            {
                row = new MfaPolicy { TenantId = tenantId };
                db.MfaPolicies.Add(row);
            }

            var rememberWasOn = row.RememberDeviceDays > 0;
            row.Required = values.Required;
            row.EmailOtpAllowed = values.EmailOtpAllowed;
            row.RememberDeviceDays = values.RememberDeviceDays;
            row.PasskeyAttestation = values.PasskeyAttestation;
            row.AppPasswordsAllowed = values.AppPasswordsAllowed;
            row.AllowedAaguids = [.. values.AllowedAaguids.Distinct().Order()];
            row.RegistrationNudgeDays = values.RegistrationNudgeDays;
            await SaveUniqueAsync(ct, ("ux_mfa_policies_tenant", "conflict"));
            if (rememberWasOn && values.RememberDeviceDays == 0)
            {
                // Turning "remember this device" off takes effect at once (lesson 5).
                await db.KnownDevices.IgnoreQueryFilters().Where(d => d.TenantId == tenantId && d.MfaRememberedUntil != null)
                    .ExecuteUpdateAsync(d => d.SetProperty(x => x.MfaRememberedUntil, (DateTimeOffset?)null), ct);
            }

            await audit.WriteAsync(Audit(actor, tenantId, "policy.mfa_changed", "mfa_policy", row.Id, before,
                new { row.Required, row.EmailOtpAllowed, row.RememberDeviceDays, Attestation = EnumConversions.ToUpperName(row.PasskeyAttestation), row.AppPasswordsAllowed, row.AllowedAaguids, row.RegistrationNudgeDays }), ct);
            return row;
        }, ct);
    }

    public const int MaxResetGroups = 20;

    public async Task<SelfServiceResetPolicy> SetSelfServiceResetPolicyAsync(Guid tenantId, SelfServiceResetPolicy values, Actor actor, CancellationToken ct)
    {
        var groups = values.GroupIds.Distinct().ToList();
        var errors = new List<FieldError>();
        if (values.Audience == ResetAudience.All && groups.Count > 0 ||
            values.Audience == ResetAudience.Groups && groups.Count is 0 or > MaxResetGroups)
        {
            errors.Add(new FieldError("groupIds", "policy_value_invalid"));
        }
        else if (groups.Count > 0 &&
                 await db.Groups.IgnoreQueryFilters().CountAsync(g => g.TenantId == tenantId && g.DeletedAt == null && groups.Contains(g.Id), ct) != groups.Count)
        {
            errors.Add(new FieldError("groupIds", "group_not_found"));
        }

        if (values.Enabled && !values.AlternateEmail && !values.PrimaryEmail)
        {
            // Nowhere to send the link: that is "off", said explicitly.
            errors.Add(new FieldError("emailMethods", "policy_value_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.SelfServiceResetPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : ResetSnapshot(row);
            if (row is null)
            {
                row = new SelfServiceResetPolicy { TenantId = tenantId };
                db.SelfServiceResetPolicies.Add(row);
            }

            row.Enabled = values.Enabled;
            row.Audience = values.Audience;
            row.GroupIds = groups;
            row.AlternateEmail = values.AlternateEmail;
            row.PrimaryEmail = values.PrimaryEmail;
            row.SecondFactor = values.SecondFactor;
            await SaveUniqueAsync(ct, ("ux_self_service_reset_policies_tenant", "conflict"));
            var now = clock.GetUtcNow();
            var cancelled = await db.EmailTokens.IgnoreQueryFilters()
                .Where(t => t.TenantId == tenantId && t.Purpose == EmailTokenPurpose.Reset && t.UsedAt == null && t.ExpiresAt > now)
                .ExecuteUpdateAsync(t => t.SetProperty(x => x.ExpiresAt, now), ct);
            await audit.WriteAsync(Audit(actor, tenantId, "policy.self_service_reset_changed", "self_service_reset_policy", row.Id, before,
                new { after = ResetSnapshot(row), cancelledLinks = cancelled }), ct);
            return row;
        }, ct);
    }

    private static object ResetSnapshot(SelfServiceResetPolicy p) => new
    {
        p.Enabled, Audience = p.Audience.ToString(), p.GroupIds, p.AlternateEmail, p.PrimaryEmail, SecondFactor = p.SecondFactor.ToString(),
    };

    public async Task<TokenPolicy> SetTokenPolicyAsync(Guid tenantId, int? accessTokenMinutes, int? refreshTokenDays, Actor actor, CancellationToken ct)
    {
        OAuth.TokenLifetimes.Check(accessTokenMinutes, refreshTokenDays);
        return await InTransactionAsync(async () =>
        {
            var row = await db.TokenPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.AccessTokenMinutes, row.RefreshTokenDays };
            if (row is null)
            {
                row = new TokenPolicy { TenantId = tenantId };
                db.TokenPolicies.Add(row);
            }

            row.AccessTokenMinutes = accessTokenMinutes;
            row.RefreshTokenDays = refreshTokenDays;
            await SaveUniqueAsync(ct, ("ux_token_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.tokens_changed", "token_policy", row.Id, before,
                new { row.AccessTokenMinutes, row.RefreshTokenDays }), ct);
            return row;
        }, ct);
    }

    private Task LockUserAsync(Guid userId, CancellationToken ct) =>
        db.Database.SqlQuery<int>($"SELECT 1 AS value FROM directory.users WHERE id = {userId} FOR UPDATE").ToListAsync(ct);

    private async Task<MfaMethod> FindFactorAsync(Guid tenantId, Guid userId, Guid methodId, CancellationToken ct) =>
        await db.MfaMethods.IgnoreQueryFilters().FirstOrDefaultAsync(m => m.Id == methodId && m.UserId == userId && m.TenantId == tenantId &&
                                                                         m.DeletedAt == null && m.ConfirmedAt != null && m.Type != MfaMethodType.RecoveryCodes, ct)
        ?? throw AppException.NotFound("mfa_method_not_found");

    private void AddRecoverySet(Guid tenantId, Guid userId, IReadOnlyList<byte[]> hashes, DateTimeOffset now)
    {
        var set = new MfaMethod { TenantId = tenantId, UserId = userId, Type = MfaMethodType.RecoveryCodes, Name = "Recovery codes", ConfirmedAt = now };
        db.MfaMethods.Add(set);
        foreach (var h in hashes)
        {
            db.RecoveryCodes.Add(new RecoveryCode { TenantId = tenantId, UserId = userId, MethodId = set.Id, CodeHash = h });
        }
    }

    private async Task DropRecoverySetAsync(Guid userId, DateTimeOffset now, CancellationToken ct)
    {
        await db.MfaMethods.IgnoreQueryFilters().Where(m => m.UserId == userId && m.Type == MfaMethodType.RecoveryCodes && m.DeletedAt == null)
            .ExecuteUpdateAsync(m => m.SetProperty(x => x.DeletedAt, now), ct);
        await db.RecoveryCodes.IgnoreQueryFilters().Where(c => c.UserId == userId && c.DeletedAt == null)
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.DeletedAt, now), ct);
    }

    /// <summary>Ends sessions of a user (all, or the given ones) and queues back-channel logout for their applications.</summary>
    private async Task<IReadOnlyList<Guid>> EndSessionsAsync(Guid userId, IReadOnlyList<Guid>? only, string reason, CancellationToken ct)
    {
        var q = db.Sessions.IgnoreQueryFilters().Where(x => x.UserId == userId && x.RevokedAt == null);
        if (only is not null)
        {
            q = q.Where(x => only.Contains(x.Id));
        }

        var ids = await q.Select(x => x.Id).ToListAsync(ct);
        if (ids.Count > 0)
        {
            await db.Sessions.IgnoreQueryFilters().Where(x => ids.Contains(x.Id))
                .ExecuteUpdateAsync(x => x.SetProperty(v => v.RevokedAt, clock.GetUtcNow()).SetProperty(v => v.RevokeReason, reason), ct);
            await backchannel.EnqueueAsync(ids, ct);
            // Guest sessions opened from these sessions end with them (docs/00 D21), and the guest's products hear it.
            var children = await db.Sessions.IgnoreQueryFilters()
                .Where(x => x.ParentSessionId != null && ids.Contains(x.ParentSessionId.Value) && x.RevokedAt == null)
                .Select(x => new { x.Id, x.UserId, x.TenantId }).ToListAsync(ct);
            if (children.Count > 0)
            {
                var childIds = children.Select(c => c.Id).ToList();
                await db.Sessions.IgnoreQueryFilters().Where(x => childIds.Contains(x.Id))
                    .ExecuteUpdateAsync(x => x.SetProperty(v => v.RevokedAt, clock.GetUtcNow()).SetProperty(v => v.RevokeReason, reason), ct);
                await backchannel.EnqueueAsync(childIds, ct);
                foreach (var g in children.GroupBy(c => (c.TenantId, c.UserId)))
                {
                    await ChangeAsync(g.Key.TenantId, "user", g.Key.UserId, "sessions_revoked", new { reason, sessionIds = g.Select(c => c.Id).ToList() }, ct,
                        "user.sessions_revoked");
                }
            }
        }

        return ids;
    }

    /// <summary>
    /// Refuses a sign-in name (system-wide) or display name (in the tenant) that looks like an existing one but is
    /// spelt differently — "аdmin" with a Cyrillic а next to "admin" (PROMPT 0.2). Identical names are not "confusable".
    /// </summary>
    private async Task EnsureNotConfusableAsync(Guid tenantId, Guid? self, string? upn, string? displayName, CancellationToken ct)
    {
        if (upn is not null)
        {
            var skeleton = Confusables.Skeleton(upn);
            if (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UpnSkeleton == skeleton && u.UserPrincipalName != upn && u.Id != self &&
                                                                  (u.DeletedAt == null || u.DeletedRestoreUntil != null), ct))
            {
                throw AppException.Unprocessable("confusable_name");
            }
        }

        if (displayName is not null)
        {
            var skeleton = Confusables.Skeleton(displayName);
            if (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.TenantId == tenantId && u.DisplayNameSkeleton == skeleton && u.DisplayName != displayName &&
                                                                  u.Id != self && u.DeletedAt == null, ct))
            {
                throw AppException.Unprocessable("confusable_name");
            }
        }
    }

    private async Task<User> FindUserAsync(Guid tenantId, Guid userId, CancellationToken ct) =>
        // Contract 1.87 (D170): a partner's account is not one of the organisation's people; only DirectoryWriter.Partners.cs changes it.
        await db.Users.IgnoreQueryFilters().FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == tenantId && u.DeletedAt == null && u.AccountType != AccountType.Partner, ct)
        ?? throw AppException.NotFound("user_not_found");

    /// <summary>change_log row (per-tenant sequence) and, when given, the outbox event (per-subject sequence).</summary>
    private async Task ChangeAsync(Guid tenantId, string objectType, Guid objectId, string change, object? payload, CancellationToken ct, string? eventType = null,
        Guid? resourceId = null, object? logPayload = null)
    {
        var now = clock.GetUtcNow();
        var seq = await db.Database.SqlQuery<long>($"""
            INSERT INTO directory.tenant_sequences (tenant_id, last_seq) VALUES ({tenantId}, 1)
            ON CONFLICT (tenant_id) DO UPDATE SET last_seq = directory.tenant_sequences.last_seq + 1
            RETURNING last_seq AS value
            """).ToListAsync(ct);
        db.ChangeLog.Add(new ChangeLogEntry
        {
            TenantId = tenantId, ObjectType = objectType, ObjectId = objectId, Change = change, ChangeSeq = seq[0], OccurredAt = now,
            Payload = logPayload is null ? null : JsonSerializer.Serialize(logPayload),
        });
        if (eventType is not null)
        {
            var subjectSeq = await db.Database.SqlQuery<long>($"""
                INSERT INTO events.subject_sequences (subject_type, subject_id, last_seq) VALUES ({objectType}, {objectId}, 1)
                ON CONFLICT (subject_type, subject_id) DO UPDATE SET last_seq = events.subject_sequences.last_seq + 1
                RETURNING last_seq AS value
                """).ToListAsync(ct);
            var outbox = new OutboxEvent
            {
                TenantId = tenantId,
                ResourceId = resourceId,
                SubjectType = objectType,
                SubjectId = objectId,
                EventType = eventType,
                Payload = JsonSerializer.Serialize(payload ?? new { }),
                SubjectSeq = subjectSeq[0],
                Txn = CurrentTxn,
                CreatedAt = now,
            };
            db.Outbox.Add(outbox);
            await db.SaveChangesAsync(ct);
            // One delivery per interested resource, in this same transaction (PROMPT 2.4): an event exists for a product
            // exactly when the change does. Interested = events on, type wanted, and the resource is a platform product
            // (serves every tenant) or the tenant's own.
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO events.deliveries (outbox_id, resource_id, tenant_id, subject_type, subject_id, subject_seq, jti, status, attempts, next_attempt_at, created_at)
                SELECT {outbox.Id}, r.id, {tenantId}, {objectType}, {objectId}, {outbox.SubjectSeq}, gen_random_uuid(), 'PENDING', 0, {now}, {now}
                FROM apps.resources r
                WHERE r.deleted_at IS NULL AND r.events_enabled
                  AND ({resourceId}::uuid IS NULL OR r.id = {resourceId}::uuid)
                  AND (r.tenant_id = {tenantId} OR r.tenant_id IN (SELECT id FROM tenant.tenants WHERE type = 'PLATFORM'))
                  AND (jsonb_array_length(r.event_types) = 0 OR r.event_types ? {eventType}
                       OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(r.event_types) p
                                  WHERE right(p, 2) = '.*' AND starts_with({eventType}, left(p, -1))))
                """, ct);
            return;
        }

        await db.SaveChangesAsync(ct);
    }

    private Guid CurrentTxn { get; set; }

    /// <summary>Contract 1.19: a resource account never signs in, so it gets nothing to sign in with (password, second factor, IdP link, roles).</summary>
    private static void EnsureCanSignIn(User user)
    {
        if (user.AccountType == AccountType.Resource)
        {
            throw AppException.Unprocessable("resource_account_no_sign_in");
        }

        if (user.AccountType == AccountType.Partner)
        {
            throw AppException.Forbidden("partner_account_managed");
        }
    }

    /// <summary>Contract 1.19: capacity only for rooms (1–100 000); location only for resource accounts, at most 256 characters.</summary>
    private static IEnumerable<FieldError> ResourceFieldErrors(ResourceKind? kind, int? capacity, string? location)
    {
        if (capacity is { } c && (kind != ResourceKind.Room || c is < 1 or > 100_000))
        {
            yield return new FieldError("resource.capacity", "resource_capacity_invalid");
        }

        if (location is not null && (kind is null || Identifiers.CleanText(location).Length > 256))
        {
            yield return new FieldError("resource.location", "resource_location_invalid");
        }
    }

    /// <summary>
    /// One item of background work that spans organisations (BUG-171): what goes wrong with it is logged, and the others are served all the same. The item
    /// stays due, so the next pass tries it again.
    /// </summary>
    private async Task DueItemAsync(string what, Guid tenantId, Guid id, Func<Task> work, CancellationToken ct)
    {
        try
        {
            await work();
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            db.ChangeTracker.Clear();
            log.LogError(e, "{What} {Id} of tenant {TenantId} failed; tried again on the next pass", what, id, tenantId);
        }
    }

    private async Task<T> InTransactionAsync<T>(Func<Task<T>> work, CancellationToken ct)
    {
        if (CurrentTxn == Guid.Empty || db.Database.CurrentTransaction is null)
        {
            // One txn id per database transaction: events of one operation share it (docs/05 7.1).
            CurrentTxn = Guid.CreateVersion7();
        }

        if (db.Database.CurrentTransaction is not null)
        {
            return await work();
        }

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        try
        {
            var result = await work();
            await tx.CommitAsync(ct);
            return result;
        }
        catch
        {
            db.ChangeTracker.Clear();
            throw;
        }
    }

    /// <summary>Maps unique-index violations to stable conflict codes (the database is the judge, lesson 1).</summary>
    private async Task SaveUniqueAsync(CancellationToken ct, params (string Index, string Code)[] map)
    {
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } pg)
        {
            foreach (var (index, code) in map)
            {
                if (string.Equals(pg.ConstraintName, index, StringComparison.Ordinal))
                {
                    throw AppException.Conflict(code);
                }
            }

            throw AppException.Conflict("conflict");
        }
    }

    private static string? Clean(string? v) => v is null ? null : Identifiers.CleanText(v) is { Length: > 0 } s ? s : null;

    private static object Snapshot(User u) => new
    {
        u.DisplayName, u.GivenName, u.FamilyName, u.JobTitle, u.Department, u.Office, u.MobilePhone, u.BusinessPhone, u.Locale, u.TimeZone, u.HourCycle,
        u.EmployeeId, u.UsageLocation, u.Pronouns, u.NamePronunciation, u.Extensions, u.EmployeeHireDate, u.EmployeeLeaveDate,
    };

    private static AuditEntry Audit(Actor a, Guid tenantId, string action, string entity, Guid id, object? oldValue, object? newValue) =>
        new(action, AuditResult.Success, tenantId, a.UserId, a.Name, a.Ip, a.UserAgent, entity, id.ToString("D", CultureInfo.InvariantCulture), oldValue, newValue);
}

public static class TimeZones
{
    public static bool IsValid(string id) => id == "UTC" || (TimeZoneInfo.TryFindSystemTimeZoneById(id, out var tz) && tz.HasIanaId);

    public static string Require(string id) => IsValid(id) ? id : throw new ValidationFailedException([new FieldError("timeZone", "time_zone_invalid")]);
}

public static class Locales
{
    public static bool IsValid(string tag)
    {
        try
        {
            var c = CultureInfo.GetCultureInfo(tag, predefinedOnly: true);
            return !string.IsNullOrEmpty(c.Name);
        }
        catch (CultureNotFoundException)
        {
            return false;
        }
    }
}
