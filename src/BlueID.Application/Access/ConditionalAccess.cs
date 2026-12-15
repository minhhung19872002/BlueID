using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Access;

// PROMPT 6.6 / docs/00 D23: conditional access. One evaluator for every way in (lesson 8): interactive sign-in, the
// authorize endpoint, token refresh, device authorization, app passwords. Policies in state ReportOnly are evaluated and
// logged but never enforced.

public static class ClientTypes
{
    public const string Browser = "browser";
    public const string MobileDesktop = "mobileDesktop";
    /// <summary>Protocols that cannot do a second step (IMAP, SMTP… through app passwords): MFA requirements block them.</summary>
    public const string Legacy = "legacy";
    public static readonly string[] All = [Browser, MobileDesktop, Legacy];
}

public static class SignInRisks
{
    public const string Low = "low";
    public const string Medium = "medium";
    public const string High = "high";
    public static readonly string[] All = [Low, Medium, High];
}

/// <summary>The application BlueID itself (portal, account pages) in application conditions.</summary>
public static class AccessApps
{
    public const string BlueId = "blueid";
}

public sealed record PrincipalSet
{
    public Guid[]? Users { get; init; }
    public Guid[]? Groups { get; init; }
    /// <summary>Admin role codes, plus "GUESTS" for every guest.</summary>
    public string[]? Roles { get; init; }

    [JsonIgnore]
    public bool IsEmpty => (Users?.Length ?? 0) + (Groups?.Length ?? 0) + (Roles?.Length ?? 0) == 0;
}

public sealed record UserCondition
{
    public bool All { get; init; }
    public PrincipalSet? Include { get; init; }
    public PrincipalSet? Exclude { get; init; }
}

public sealed record AppCondition
{
    public bool All { get; init; }
    /// <summary>client_id values, or "blueid" for BlueID's own pages.</summary>
    public string[]? Include { get; init; }
    public string[]? Exclude { get; init; }
}

public sealed record LocationCondition
{
    /// <summary>"any", "trusted", or named location ids.</summary>
    public string[]? Include { get; init; }
    public string[]? Exclude { get; init; }
}

public sealed record PolicyConditions
{
    public UserCondition Users { get; init; } = new();
    public AppCondition Applications { get; init; } = new();
    public LocationCondition? Locations { get; init; }
    /// <summary>Empty or null = every client type.</summary>
    public string[]? ClientTypes { get; init; }
    /// <summary>Empty or null = every risk level.</summary>
    public string[]? SignInRisk { get; init; }
}

public sealed record PolicyGrant
{
    public bool Block { get; init; }
    public bool RequireMfa { get; init; }
    public bool RequirePhishingResistant { get; init; }
}

public sealed record PolicySession
{
    public int? SignInFrequencyHours { get; init; }
    public bool DisableRememberDevice { get; init; }
    /// <summary>Entra "persistent browser session: never" (docs/00 D84): the session cookie ends when the browser closes.</summary>
    public bool NeverPersistentBrowser { get; init; }
}

/// <summary>What is known about a sign-in or token request.</summary>
public sealed record AccessContext(User User, string? ClientId, string? Ip, string ClientType, IReadOnlyList<string>? SessionAmr = null,
    DateTimeOffset? SessionCreatedAt = null);

/// <summary>One policy's verdict: notApplied, granted, blocked, mfaRequired, phishingResistantRequired, reauthenticationRequired.</summary>
public sealed record PolicyResult(Guid Id, string Name, string State, string Result);

public sealed record AccessDecision(
    bool Block, string? RequiredAcr, TimeSpan? SignInFrequency, bool DisableRememberDevice, bool ReauthenticationRequired, string Risk,
    IReadOnlyList<PolicyResult> Policies, bool EmergencyAccount)
{
    /// <summary>The sign-in log's conditional_access column.</summary>
    public string ToLogJson() => JsonSerializer.Serialize(new { risk = Risk, emergencyAccount = EmergencyAccount, policies = Policies }, ConditionalAccess.Json);

    /// <summary>Whether the enforced policies are satisfied by the methods of the session.</summary>
    public bool Satisfied => !Block && RequiredAcr is null && !ReauthenticationRequired;

    /// <summary>An enforced policy says the browser must not keep the session after it closes (docs/00 D84).</summary>
    public bool NeverPersistentBrowser { get; init; }
}

public sealed class ConditionalAccess(BlueIdDbContext db, GroupGraph graph, TimeProvider clock)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    /// <summary>
    /// <paramref name="only"/>: evaluate these (unsaved) policies instead of the tenant's — the anti-lockout check.
    /// <paramref name="riskWithoutPolicies"/>: false where the decision is only enforced, never logged (token refresh): with no
    /// policy the risk decides nothing, so its sign-in-log count is skipped and the decision says "low".
    /// </summary>
    public async Task<AccessDecision> EvaluateAsync(AccessContext c, CancellationToken ct, IReadOnlyList<AccessPolicy>? only = null,
        bool riskWithoutPolicies = true)
    {
        var tenantId = c.User.TenantId;
        var policies = only?.Where(p => p.State != PolicyState.Off).ToList() ?? await db.AccessPolicies.IgnoreQueryFilters().AsNoTracking()
            .Where(p => p.TenantId == tenantId && p.DeletedAt == null && p.State != PolicyState.Off).OrderBy(p => p.Name).ThenBy(p => p.Id).ToListAsync(ct);
        if (policies.Count == 0)
        {
            return new AccessDecision(false, null, null, false, false, riskWithoutPolicies ? await RiskAsync(c.User, ct) : SignInRisks.Low, [], false);
        }

        var risk = await RiskAsync(c.User, ct);

        if (await db.EmergencyAccounts.IgnoreQueryFilters().AnyAsync(e => e.TenantId == tenantId && e.UserId == c.User.Id && e.DeletedAt == null, ct))
        {
            // PROMPT 6.6: emergency accounts are outside every policy, whatever the policy says.
            return new AccessDecision(false, null, null, false, false, risk,
                policies.Select(p => new PolicyResult(p.Id, p.Name, State(p), "notApplied")).ToList(), true);
        }

        var groups = (await graph.GroupsOfUserAsync(c.User.Id, ct)).ToHashSet();
        var roles = (await db.AdminRoleAssignments.IgnoreQueryFilters()
            .Where(a => a.TenantId == tenantId && a.DeletedAt == null && (a.UserId == c.User.Id || (a.GroupId != null && groups.Contains(a.GroupId.Value))))
            .Select(a => a.RoleCode).ToListAsync(ct)).ToHashSet(StringComparer.Ordinal);
        if (c.User.AccountType == AccountType.Guest)
        {
            roles.Add("GUESTS");
        }

        var locations = await db.NamedLocations.IgnoreQueryFilters().AsNoTracking().Where(l => l.TenantId == tenantId && l.DeletedAt == null).ToListAsync(ct);
        var ip = IPAddress.TryParse(c.Ip, out var parsed) ? parsed : null;
        var matched = locations.Where(l => ip is not null && Ranges(l).Any(r => r.Contains(ip))).ToList();
        var amr = c.SessionAmr ?? [];
        var now = clock.GetUtcNow();

        var results = new List<PolicyResult>();
        bool block = false, disableRemember = false, reauth = false, neverPersistent = false;
        string? acr = null;
        TimeSpan? frequency = null;
        foreach (var p in policies)
        {
            var conditions = Parse<PolicyConditions>(p.Conditions);
            var applies = UsersMatch(conditions.Users, c.User.Id, groups, roles) && AppsMatch(conditions.Applications, c.ClientId ?? AccessApps.BlueId) &&
                          LocationsMatch(conditions.Locations, matched) && InList(conditions.ClientTypes, c.ClientType) && InList(conditions.SignInRisk, risk);
            if (!applies)
            {
                results.Add(new PolicyResult(p.Id, p.Name, State(p), "notApplied"));
                continue;
            }

            var grant = Parse<PolicyGrant>(p.Grant);
            var session = Parse<PolicySession>(p.Session);
            var hours = session.SignInFrequencyHours is > 0 and <= 8760 ? TimeSpan.FromHours(session.SignInFrequencyHours.Value) : (TimeSpan?)null;
            var tooOld = hours is { } h && c.SessionCreatedAt is { } created && now - created > h;
            // Legacy protocols cannot do a second step: an MFA requirement blocks them (as in Entra ID).
            var needsPhr = grant.RequirePhishingResistant && !OAuth.TokenClaims.Satisfies(amr, OAuth.TokenClaims.AcrPhishingResistant);
            var needsMfa = grant.RequireMfa && !OAuth.TokenClaims.Satisfies(amr, OAuth.TokenClaims.AcrMultiFactor);
            var result = grant.Block || (c.ClientType == ClientTypes.Legacy && (grant.RequireMfa || grant.RequirePhishingResistant)) ? "blocked"
                : needsPhr ? "phishingResistantRequired"
                : needsMfa ? "mfaRequired"
                : tooOld ? "reauthenticationRequired"
                : "granted";
            results.Add(new PolicyResult(p.Id, p.Name, State(p), result));
            if (p.State != PolicyState.On)
            {
                continue;
            }

            block |= result == "blocked";
            acr = needsPhr ? "phr" : acr ?? (needsMfa ? "mfa" : null);
            reauth |= tooOld;
            disableRemember |= session.DisableRememberDevice;
            neverPersistent |= session.NeverPersistentBrowser;
            frequency = hours is { } hh && (frequency is null || hh < frequency) ? hh : frequency;
        }

        return new AccessDecision(block, block ? null : acr, frequency, disableRemember, reauth && !block, risk, results, false)
        {
            NeverPersistentBrowser = neverPersistent,
        };
    }

    /// <summary>
    /// Basic sign-in risk (docs/00 D23): high after 10 failed sign-ins of the account in the last hour, medium after 3, else
    /// low. Without a reputation feed or GeoIP this is deliberately simple; it never lowers anything.
    /// </summary>
    public async Task<string> RiskAsync(User user, CancellationToken ct)
    {
        var since = clock.GetUtcNow().AddHours(-1);
        var failures = await db.SignInLogs.IgnoreQueryFilters().CountAsync(l => l.UserId == user.Id && l.Result == SignInResult.Failure && l.OccurredAt > since, ct);
        return failures >= 10 ? SignInRisks.High : failures >= 3 ? SignInRisks.Medium : SignInRisks.Low;
    }

    public static T Parse<T>(string json) where T : new()
    {
        try
        {
            return JsonSerializer.Deserialize<T>(json, Json) ?? new T();
        }
        catch (JsonException)
        {
            return new T();
        }
    }

    public static IReadOnlyList<IPNetwork> Ranges(NamedLocation l)
    {
        var list = new List<IPNetwork>();
        foreach (var r in Parse<List<string>>(l.IpRanges))
        {
            if (IPNetwork.TryParse(r, out var n))
            {
                list.Add(n);
            }
        }

        return list;
    }

    private static string State(AccessPolicy p) => p.State == PolicyState.On ? "ON" : p.State == PolicyState.ReportOnly ? "REPORT_ONLY" : "OFF";

    private static bool UsersMatch(UserCondition u, Guid userId, HashSet<Guid> groups, HashSet<string> roles)
    {
        bool In(PrincipalSet? s) => s is not null &&
                                    ((s.Users?.Contains(userId) ?? false) || (s.Groups?.Any(groups.Contains) ?? false) || (s.Roles?.Any(roles.Contains) ?? false));
        return (u.All || In(u.Include)) && !In(u.Exclude);
    }

    private static bool AppsMatch(AppCondition a, string clientId) =>
        (a.All || (a.Include?.Contains(clientId, StringComparer.Ordinal) ?? false)) && !(a.Exclude?.Contains(clientId, StringComparer.Ordinal) ?? false);

    private static bool LocationsMatch(LocationCondition? l, IReadOnlyList<NamedLocation> matched)
    {
        if (l is null)
        {
            return true;
        }

        bool Hit(string[]? items) => items is not null && items.Any(i => i == "any" || (i == "trusted" && matched.Any(m => m.Trusted)) ||
                                                                         matched.Any(m => m.Id.ToString("D") == i));
        return (l.Include is null || l.Include.Length == 0 || Hit(l.Include)) && !Hit(l.Exclude);
    }

    private static bool InList(string[]? list, string value) => list is null || list.Length == 0 || list.Contains(value, StringComparer.Ordinal);
}
