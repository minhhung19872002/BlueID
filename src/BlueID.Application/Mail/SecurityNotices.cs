using System.Globalization;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Mail;

/// <summary>
/// Mail to a person about their own account (PROMPT 6.1): sign-in from a new device, password changed, second factor
/// added or removed, recovery code used. Sent to the primary address, in the person's language, times in their zone
/// and hour cycle (lesson 11). Never contains a secret.
/// </summary>
public sealed class SecurityNotices(BlueIdDbContext db, MailQueue queue, TimeProvider clock, BidSettings settings)
{
    public Task NewSignInAsync(User user, string? ip, string? userAgent, CancellationToken ct) =>
        SendAsync(user, "security_new_sign_in", ct, ("ip", ip ?? "-"), ("device", Device(userAgent)));

    public Task NewLocationAsync(User user, string ip, string network, string? userAgent, CancellationToken ct) =>
        SendAsync(user, "security_new_location", ct, ("ip", ip), ("network", network), ("device", Device(userAgent)));

    public Task PasswordChangedAsync(User user, CancellationToken ct) => SendAsync(user, "security_password_changed", ct);

    public Task MfaAddedAsync(User user, MfaMethodType type, CancellationToken ct) => SendAsync(user, "security_mfa_added", ct, ("method", type));

    public Task MfaRemovedAsync(User user, MfaMethodType type, CancellationToken ct) => SendAsync(user, "security_mfa_removed", ct, ("method", type));

    public Task RecoveryCodeUsedAsync(User user, int left, CancellationToken ct) => SendAsync(user, "security_recovery_code_used", ct, ("left", left));

    /// <summary>
    /// PROMPT 3 "tài khoản khẩn cấp … đăng nhập bị cảnh báo": every sign-in of an emergency account is mailed to the global
    /// administrators of its tenant (platform administrators for the platform tenant), other than the account itself, in their
    /// own language. Never throttled: each use of a break-glass account must be noticed.
    /// </summary>
    public async Task EmergencyAccountSignInAsync(User account, string? ip, string? userAgent, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == account.TenantId, ct);
        var role = tenant.Type == TenantType.Platform ? Security.AdminRoles.PlatformAdmin : Security.AdminRoles.GlobalAdmin;
        var admins = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                            where a.TenantId == tenant.Id && a.RoleCode == role && a.DeletedAt == null && u.DeletedAt == null && u.Mail != null &&
                                  u.Status == UserStatus.Active && u.Id != account.Id
                            select u).AsNoTracking().Distinct().ToListAsync(ct);
        foreach (var admin in admins)
        {
            var language = LanguageOf(admin, tenant);
            await queue.EnqueueAsync(tenant.Id, admin.Id, "emergency_account_sign_in", admin.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = admin.DisplayName,
                ["account"] = account.UserPrincipalName,
                ["time"] = FormatTime(clock.GetUtcNow(), admin, tenant, language),
                ["ip"] = ip ?? "-",
                ["device"] = Device(userAgent),
            }, ct);
        }
    }

    /// <summary>Contract 1.87 (docs/00 D170): a partner's access ends soon; the customer's global administrators decide whether to be invited again.</summary>
    public async Task PartnerEndingAsync(PartnerRelationship relationship, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == relationship.CustomerTenantId, ct);
        var partner = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == relationship.TenantId).Select(t => t.Name).FirstAsync(ct);
        var admins = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                            where a.TenantId == tenant.Id && a.RoleCode == Security.AdminRoles.GlobalAdmin && a.DeletedAt == null && u.DeletedAt == null && u.Mail != null &&
                                  u.Status == UserStatus.Active
                            select u).AsNoTracking().Distinct().ToListAsync(ct);
        foreach (var admin in admins)
        {
            var language = LanguageOf(admin, tenant);
            await queue.EnqueueAsync(tenant.Id, admin.Id, "partner_ending", admin.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = admin.DisplayName,
                ["tenant"] = tenant.Name,
                ["partner"] = partner,
                ["relationship"] = relationship.Name,
                ["ends"] = FormatTime(relationship.EndsAt!.Value, admin, tenant, language),
                ["link"] = settings.Issuer + "/portal/admin/partners",
            }, ct);
        }
    }

    /// <summary>
    /// A subscription ends within SubscriptionMonitor.WarnBefore: the tenant's global administrators and the platform operators hear it
    /// once, each in their language and time zone (docs/00 D37).
    /// </summary>
    public async Task SubscriptionExpiringAsync(Subscription sub, CancellationToken ct)
    {
        var (tenant, recipients) = await SubscriptionPeopleAsync(sub.TenantId, ct);
        foreach (var (person, home) in recipients)
        {
            var language = LanguageOf(person, home);
            await queue.EnqueueAsync(home.Id, person.Id, sub.IsTrial ? "trial_expiring" : "subscription_expiring", person.Mail!, language,
                new Dictionary<string, object?>
                {
                    ["name"] = person.DisplayName,
                    ["tenant"] = tenant.Name,
                    ["sku"] = sub.ProductSku,
                    ["seats"] = sub.Seats,
                    ["time"] = FormatTime(sub.ValidTo!.Value, person, home, language),
                }, ct);
        }
    }

    /// <summary>Contract 1.50 (B-41): a scheduled change could not take effect; the same people hear it, with the reason.</summary>
    public async Task SubscriptionChangeFailedAsync(SubscriptionChange change, CancellationToken ct)
    {
        var (tenant, recipients) = await SubscriptionPeopleAsync(change.TenantId, ct);
        foreach (var (person, home) in recipients)
        {
            var language = LanguageOf(person, home);
            await queue.EnqueueAsync(home.Id, person.Id, "subscription_change_failed", person.Mail!, language,
                new Dictionary<string, object?>
                {
                    ["name"] = person.DisplayName,
                    ["tenant"] = tenant.Name,
                    ["sku"] = change.ProductSku,
                    ["time"] = FormatTime(change.EffectiveAt, person, home, language),
                    ["reason"] = JsonStringLocalizerFactory.Get("error." + change.FailureCode, System.Globalization.CultureInfo.GetCultureInfo(language)),
                }, ct);
        }
    }

    private async Task<(Tenant Tenant, List<(User Person, Tenant Home)> People)> SubscriptionPeopleAsync(Guid tenantId, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == tenantId, ct);
        var platform = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Type == TenantType.Platform, ct);
        var recipients = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                                join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                                where a.DeletedAt == null && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active &&
                                      ((a.TenantId == tenant.Id && a.RoleCode == Security.AdminRoles.GlobalAdmin) ||
                                       (a.TenantId == platform.Id && a.RoleCode == Security.AdminRoles.PlatformAdmin))
                                select u).AsNoTracking().Distinct().ToListAsync(ct);
        return (tenant, [.. recipients.Select(p => (p, p.TenantId == tenant.Id ? tenant : platform))]);
    }

    /// <summary>
    /// Contract 1.28 (B-22): a group expires soon. Its active owners hear it, each in their language and zone; a group without owners is
    /// reported to the tenant's global administrators (it still expires). The link opens the portal, where owners renew.
    /// </summary>
    public async Task GroupExpiringAsync(Group expiring, DateTimeOffset expiresAt, int daysLeft, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == expiring.TenantId, ct);
        var recipients = await (from o in db.GroupOwners.IgnoreQueryFilters()
                                join u in db.Users.IgnoreQueryFilters() on o.UserId equals u.Id
                                where o.GroupId == expiring.Id && o.DeletedAt == null && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active
                                select u).AsNoTracking().Distinct().ToListAsync(ct);
        var template = "group_expiring";
        if (recipients.Count == 0)
        {
            template = "group_expiring_no_owner";
            recipients = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                                join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                                where a.TenantId == tenant.Id && Access.EmergencyAccess.Roles.Contains(a.RoleCode) && a.DeletedAt == null && u.DeletedAt == null &&
                                      u.Mail != null && u.Status == UserStatus.Active
                                select u).AsNoTracking().Distinct().ToListAsync(ct);
        }

        foreach (var person in recipients)
        {
            var language = LanguageOf(person, tenant);
            await queue.EnqueueAsync(tenant.Id, person.Id, template, person.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["group"] = expiring.DisplayName,
                ["days"] = daysLeft,
                ["time"] = FormatTime(expiresAt, person, tenant, language),
                ["link"] = settings.Issuer + "/portal/",
            }, ct);
        }
    }

    /// <summary>
    /// Contract 1.72 (docs/00 D154): credentials that end soon. Administrators who may renew them hear of all, owners of an application of its own secret
    /// and certificates. Returns the number of mails.
    /// </summary>
    public async Task<int> CredentialsExpiringAsync(Guid tenantId, IReadOnlyList<Features.Admin.ExpiringSecretDto> due, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == tenantId, ct);
        var holders = await ConnectionAdminsAsync(tenantId, ct);
        var admins = holders.Select(h => h.UserId).ToHashSet();
        var readsReports = holders.Where(h => h.Role != Security.AdminRoles.AppAdmin).Select(h => h.UserId).ToHashSet();
        var applications = due.Where(c => c.Kind is "client_secret" or "client_certificate").Select(c => c.ApplicationId).ToList();
        var owners = (await db.AppOwners.IgnoreQueryFilters().Where(o => o.DeletedAt == null && applications.Contains(o.ApplicationId))
            .Select(o => new { o.UserId, o.ApplicationId }).ToListAsync(ct)).ToLookup(o => o.UserId, o => o.ApplicationId);
        var ids = admins.Concat(owners.Select(o => o.Key)).Distinct().ToList();
        var people = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => ids.Contains(u.Id) && u.TenantId == tenantId && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active).ToListAsync(ct);
        foreach (var person in people)
        {
            var admin = admins.Contains(person.Id);
            var language = LanguageOf(person, tenant);
            var culture = CultureInfo.GetCultureInfo(language);
            var mine = admin ? due : [.. due.Where(c => c.Kind is "client_secret" or "client_certificate" && owners[person.Id].Contains(c.ApplicationId))];
            await queue.EnqueueAsync(tenantId, person.Id, "credentials_expiring", person.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["tenant"] = tenant.Name,
                ["count"] = mine.Count,
                ["items"] = string.Join("\n", mine.Select(c =>
                    $"- {JsonStringLocalizerFactory.Get("mail.credentials_expiring.kind_" + c.Kind, culture)}: {c.Name} — {FormatTime(c.ExpiresAt, person, tenant, language)}")),
                ["link"] = settings.Issuer + (readsReports.Contains(person.Id) ? "/portal/admin/reports" : "/portal/"),
            }, ct);
        }

        return people.Count;
    }

    /// <summary>Who may repair applications and connections of the tenant, with the role that lets them.</summary>
    private async Task<List<(Guid UserId, string Role)>> ConnectionAdminsAsync(Guid tenantId, CancellationToken ct)
    {
        string[] roles = [Security.AdminRoles.GlobalAdmin, Security.AdminRoles.PlatformAdmin, Security.AdminRoles.AppAdmin];
        var active = await db.AdminRoleAssignments.IgnoreQueryFilters()
            .Where(a => a.TenantId == tenantId && a.DeletedAt == null && a.UserId != null && a.Scope == AdminScope.Tenant && roles.Contains(a.RoleCode))
            .Select(a => new { UserId = a.UserId!.Value, a.RoleCode }).ToListAsync(ct);
        // Those who activate the role only when needed must hear it too: they may be the only administrators.
        var eligible = await db.AdminRoleEligibilities.IgnoreQueryFilters()
            .Where(a => a.TenantId == tenantId && a.DeletedAt == null && a.Scope == AdminScope.Tenant && roles.Contains(a.RoleCode))
            .Select(a => new { a.UserId, a.RoleCode }).ToListAsync(ct);
        return [.. active.Concat(eligible).Select(a => (a.UserId, a.RoleCode))];
    }

    /// <summary>
    /// Contract 1.73 (docs/00 D155): connections that stopped working. Application administrators hear of pushes into applications, the others of all.
    /// Returns the number of mails.
    /// </summary>
    public async Task<int> ConnectionsBrokenAsync(Guid tenantId, IReadOnlyList<Features.Admin.ConnectionProblemDto> broken, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == tenantId, ct);
        var holders = await ConnectionAdminsAsync(tenantId, ct);
        var ids = holders.Select(h => h.UserId).Distinct().ToList();
        var people = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => ids.Contains(u.Id) && u.TenantId == tenantId && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active).ToListAsync(ct);
        var mails = 0;
        foreach (var person in people)
        {
            var all = holders.Any(h => h.UserId == person.Id && h.Role != Security.AdminRoles.AppAdmin);
            var mine = all ? broken : [.. broken.Where(b => b.Kind == Monitoring.ConnectionHealth.App)];
            if (mine.Count == 0)
            {
                continue;
            }

            var language = LanguageOf(person, tenant);
            var culture = CultureInfo.GetCultureInfo(language);
            await queue.EnqueueAsync(tenantId, person.Id, "connections_broken", person.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["tenant"] = tenant.Name,
                ["count"] = mine.Count,
                ["items"] = string.Join("\n", mine.Select(b => "- " + b.Name + ": " + JsonStringLocalizerFactory.Format(
                    JsonStringLocalizerFactory.Get($"mail.connections_broken.{b.Kind}_{b.Problem}", culture), culture,
                    new Dictionary<string, object?> { ["time"] = FormatTime(b.Since, person, tenant, language) }))),
                ["link"] = settings.Issuer + "/portal/",
            }, ct);
            mails++;
        }

        return mails;
    }

    /// <summary>Contract 1.47 (docs/00 D125): an operator asks for a support session; every global administrator of the tenant may answer.</summary>
    public async Task SupportRequestedAsync(SupportRequest request, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == request.TenantId, ct);
        var account = await db.Users.IgnoreQueryFilters().Where(u => u.Id == request.UserId).Select(u => u.UserPrincipalName).FirstAsync(ct);
        var admins = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                            where a.TenantId == tenant.Id && a.RoleCode == Security.AdminRoles.GlobalAdmin && a.DeletedAt == null && u.DeletedAt == null &&
                                  u.Mail != null && u.Status == UserStatus.Active
                            select u).AsNoTracking().Distinct().ToListAsync(ct);
        foreach (var admin in admins)
        {
            var language = LanguageOf(admin, tenant);
            await queue.EnqueueAsync(tenant.Id, admin.Id, "support_request", admin.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = admin.DisplayName, ["operator"] = request.OperatorName, ["account"] = account, ["reason"] = request.Reason, ["minutes"] = request.Minutes,
                ["time"] = FormatTime(request.ExpiresAt, admin, tenant, language),
            }, ct);
        }
    }

    /// <summary>The organisation's answer, to the operator who asked.</summary>
    public async Task SupportDecidedAsync(SupportRequest request, CancellationToken ct)
    {
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == request.OperatorId && u.DeletedAt == null && u.Mail != null && u.Status == UserStatus.Active, ct);
        if (person is null)
        {
            return;
        }

        var home = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == person.TenantId, ct);
        var language = LanguageOf(person, home);
        await queue.EnqueueAsync(home.Id, person.Id, request.Status == SupportRequestStatus.Approved ? "support_request_approved" : "support_request_denied", person.Mail!,
            language, new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["organisation"] = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == request.TenantId).Select(t => t.Name).FirstAsync(ct),
                ["account"] = await db.Users.IgnoreQueryFilters().Where(u => u.Id == request.UserId).Select(u => u.UserPrincipalName).FirstOrDefaultAsync(ct) ?? "-",
                ["time"] = FormatTime(request.ExpiresAt, person, home, language),
            }, ct);
    }

    /// <summary>
    /// A platform operator was granted a support session for a person of the tenant (docs/00 D41): every global administrator of the
    /// tenant hears who, for whom, why and until when — the person concerned too, when they are not one of them.
    /// </summary>
    public async Task SupportGrantedAsync(SupportGrant grant, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == grant.TenantId, ct);
        var subject = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.Id == grant.UserId, ct);
        var recipients = await (from a in db.AdminRoleAssignments.IgnoreQueryFilters()
                                join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id
                                where a.TenantId == tenant.Id && a.RoleCode == Security.AdminRoles.GlobalAdmin && a.DeletedAt == null && u.DeletedAt == null &&
                                      u.Mail != null && u.Status == UserStatus.Active
                                select u).AsNoTracking().Distinct().ToListAsync(ct);
        if (subject.Mail is not null && recipients.All(r => r.Id != subject.Id))
        {
            recipients.Add(subject);
        }

        foreach (var person in recipients)
        {
            var language = LanguageOf(person, tenant);
            await queue.EnqueueAsync(tenant.Id, person.Id, "support_session_granted", person.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["operator"] = grant.OperatorName,
                ["account"] = subject.UserPrincipalName,
                ["reason"] = grant.Reason,
                ["time"] = FormatTime(grant.EndsAt, person, tenant, language),
            }, ct);
        }
    }

    /// <summary>docs/00 D103: an access review started; each reviewer hears what to review and until when.</summary>
    public async Task AccessReviewStartedAsync(AccessReview review, IReadOnlyCollection<Guid> reviewerIds, CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == review.TenantId, ct);
        var people = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => reviewerIds.Contains(u.Id) && u.TenantId == review.TenantId && u.DeletedAt == null && u.Status == UserStatus.Active && u.Mail != null)
            .ToListAsync(ct);
        foreach (var person in people)
        {
            var language = LanguageOf(person, tenant);
            await queue.EnqueueAsync(tenant.Id, person.Id, "access_review_started", person.Mail!, language, new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["review"] = review.Name,
                ["time"] = FormatTime(review.EndsAt, person, tenant, language),
                ["link"] = settings.Issuer + "/portal/",
            }, ct);
        }
    }

    /// <summary>docs/00 D104: someone asks for an access package; each person who may approve hears who, what and why.</summary>
    public async Task AccessPackageRequestedAsync(AccessPackage package, User requester, string? justification, IReadOnlyCollection<Guid> approverIds,
        CancellationToken ct)
    {
        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == package.TenantId, ct);
        var people = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => approverIds.Contains(u.Id) && u.TenantId == package.TenantId && u.DeletedAt == null && u.Status == UserStatus.Active && u.Mail != null)
            .ToListAsync(ct);
        foreach (var person in people)
        {
            await queue.EnqueueAsync(tenant.Id, person.Id, "access_package_requested", person.Mail!, LanguageOf(person, tenant), new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["requester"] = requester.DisplayName + " (" + requester.UserPrincipalName + ")",
                ["package"] = package.Name,
                ["reason"] = justification ?? "—",
                ["link"] = settings.Issuer + "/portal/",
            }, ct);
        }
    }

    /// <summary>docs/00 D104: the requester hears the decision (and, when approved, until when the access lasts).</summary>
    public async Task AccessPackageDecidedAsync(AccessPackage package, AccessPackageAssignment assignment, CancellationToken ct)
    {
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == assignment.UserId && u.DeletedAt == null && u.Mail != null, ct);
        if (person is null)
        {
            return;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == package.TenantId, ct);
        var language = LanguageOf(person, tenant);
        var delivered = assignment.Status == "DELIVERED";
        await queue.EnqueueAsync(tenant.Id, person.Id, delivered ? "access_package_approved" : "access_package_denied", person.Mail!, language,
            new Dictionary<string, object?>
            {
                ["name"] = person.DisplayName,
                ["package"] = package.Name,
                ["note"] = assignment.DecisionNote ?? "—",
                ["time"] = assignment.ExpiresAt is { } end ? FormatTime(end, person, tenant, language) : "—",
            }, ct);
    }

    /// <summary>Language of a user's mail: their own setting, else English (docs/00 D80).</summary>
    public static string LanguageOf(User user, Tenant tenant) =>
        JsonStringLocalizerFactory.Resolve(CultureInfo.GetCultureInfo(user.Locale ?? JsonStringLocalizerFactory.Fallback));

    /// <summary>A moment as the person reads it: their time zone, their language, their 12/24-hour choice.</summary>
    public static string FormatTime(DateTimeOffset at, User user, Tenant tenant, string language)
    {
        var zoneId = user.TimeZone ?? tenant.DefaultTimeZone;
        var zone = TimeZoneInfo.TryFindSystemTimeZoneById(zoneId, out var z) ? z : TimeZoneInfo.Utc;
        var local = TimeZoneInfo.ConvertTime(at, zone);
        var culture = CultureInfo.GetCultureInfo(language);
        var h12 = user.HourCycle == "h12" || (user.HourCycle is null && culture.DateTimeFormat.ShortTimePattern.Contains('t', StringComparison.Ordinal));
        return local.ToString(culture.DateTimeFormat.ShortDatePattern + (h12 ? " h:mm tt" : " HH:mm"), culture) + " (" + zoneId + ")";
    }

    private async Task SendAsync(User user, string template, CancellationToken ct, params (string Key, object? Value)[] extra)
    {
        if (string.IsNullOrEmpty(user.Mail))
        {
            return;
        }

        var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(t => t.Id == user.TenantId, ct);
        var language = LanguageOf(user, tenant);
        var culture = CultureInfo.GetCultureInfo(language);
        var args = new Dictionary<string, object?>
        {
            ["name"] = user.DisplayName,
            ["account"] = user.UserPrincipalName,
            ["time"] = FormatTime(clock.GetUtcNow(), user, tenant, language),
        };
        foreach (var (k, v) in extra)
        {
            args[k] = v is MfaMethodType t ? JsonStringLocalizerFactory.Get("mfa.type." + EnumConversions.ToUpperName(t).ToLowerInvariant(), culture) : v;
        }

        await queue.EnqueueAsync(user.TenantId, user.Id, template, user.Mail, language, args, ct);
    }

    /// <summary>A short, readable device label from the user agent (no parsing library: browser and system names only).</summary>
    public static string Device(string? userAgent)
    {
        if (string.IsNullOrEmpty(userAgent))
        {
            return "-";
        }

        string browser = userAgent.Contains("Edg/", StringComparison.Ordinal) ? "Edge"
            : userAgent.Contains("Firefox/", StringComparison.Ordinal) ? "Firefox"
            : userAgent.Contains("Chrome/", StringComparison.Ordinal) ? "Chrome"
            : userAgent.Contains("Safari/", StringComparison.Ordinal) ? "Safari"
            : "Browser";
        string os = userAgent.Contains("Windows", StringComparison.Ordinal) ? "Windows"
            : userAgent.Contains("Android", StringComparison.Ordinal) ? "Android"
            : userAgent.Contains("iPhone", StringComparison.Ordinal) || userAgent.Contains("iPad", StringComparison.Ordinal) ? "iOS"
            : userAgent.Contains("Mac OS X", StringComparison.Ordinal) ? "macOS"
            : userAgent.Contains("Linux", StringComparison.Ordinal) ? "Linux"
            : "-";
        return browser + " / " + os;
    }
}
