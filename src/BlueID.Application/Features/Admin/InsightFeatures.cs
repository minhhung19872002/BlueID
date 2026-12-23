using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// PROMPT 6.8: sign-in logs (filter, detail of the policies applied), audit log, reports, tenant overview. All of them
// read the administrator's own tenant; lists page by id, newest first (lesson 9: a unique key ends the order).

public sealed record AdminSignInDto(long Id, DateTimeOffset OccurredAt, Guid? UserId, string? UserPrincipalName, string? DisplayName, string Result,
    string? FailureCode, string? ClientId, string? Application, string? Resource, string? Ip, string? UserAgent, string? Country, bool MfaUsed,
    JsonElement ConditionalAccess, JsonElement Risk, string Kind = "INTERACTIVE");

/// <summary>Kind (contract 1.40, docs/00 D90): INTERACTIVE (default, as before), NON_INTERACTIVE, APPLICATION or ALL.</summary>
public sealed record ListSignInLogs(Guid? UserId = null, string? Result = null, string? ClientId = null, string? FailureCode = null,
    DateTimeOffset? From = null, DateTimeOffset? To = null, long? Before = null, int Top = 50, string? Kind = null) : IRequest<IReadOnlyList<AdminSignInDto>>;

public static class SignInKinds
{
    /// <summary>The kinds a filter value names; null/empty = interactive only (what the list showed before 1.40).</summary>
    public static SignInKind[] Parse(string? value) => value?.Trim().ToUpperInvariant() switch
    {
        null or "" or "INTERACTIVE" => [SignInKind.Interactive],
        "NON_INTERACTIVE" => [SignInKind.NonInteractive],
        "APPLICATION" => [SignInKind.Application],
        "ALL" => [SignInKind.Interactive, SignInKind.NonInteractive, SignInKind.Application],
        _ => throw new ValidationFailedException([new FieldError("kind", "filter_invalid")]),
    };
}

public sealed record AuditDto(long Id, DateTimeOffset OccurredAt, Guid? ActorId, string? ActorName, string? Ip, string Action, string Result, string? Entity,
    string? EntityId, JsonElement? OldValue, JsonElement? NewValue);

/// <summary>Action is a prefix ("user." = every user action).</summary>
public sealed record ListAuditLogs(string? Action = null, Guid? ActorId = null, string? EntityId = null, DateTimeOffset? From = null, DateTimeOffset? To = null,
    long? Before = null, int Top = 50) : IRequest<IReadOnlyList<AuditDto>>;

public sealed record PersonRef(Guid Id, string UserPrincipalName, string DisplayName, DateTimeOffset? LastSignInAt);

public sealed record MfaCoverageDto(int Members, int WithMfa, double Percent, bool Required, IReadOnlyList<PersonRef> Without);

public sealed record GetMfaCoverage : IRequest<MfaCoverageDto>;

public sealed record ListInactiveUsers(int Days = 90) : IRequest<IReadOnlyList<PersonRef>>;

public sealed record FailedSignInsDto(Guid? UserId, string? UserPrincipalName, int Failures, DateTimeOffset Last, int DistinctIps);

/// <summary>Accounts (and unknown names, grouped by the hash of what was typed) with many failed sign-ins.</summary>
public sealed record ListFailedSignIns(int Days = 7, int Minimum = 5) : IRequest<IReadOnlyList<FailedSignInsDto>>;

/// <summary>
/// Contract 1.58 (docs/00 D136): use of one application in the period. Kind "oidc" or "saml" (ClientId = the entity id). People = different people who
/// opened it or refreshed its tokens; LastUsedAt the latest of that; LastOwnUseAt = it acted as itself (client credentials); Refused = attempts turned away.
/// </summary>
public sealed record ApplicationUsageDto(string ClientId, string? Name, string Kind, int People, DateTimeOffset? LastUsedAt, DateTimeOffset? LastOwnUseAt, int Refused);

/// <summary>Applications people of the tenant used, and the tenant's own ones nobody did; most people first, at most 500.</summary>
public sealed record ListApplicationUsage(int Days = 30) : IRequest<IReadOnlyList<ApplicationUsageDto>>;

/// <summary>Method: PASSKEY, SECURITY_KEY, TOTP, EMAIL_OTP, RECOVERY_CODES. UsedRecently = people who used it in the last 30 days.</summary>
public sealed record MethodUseDto(string Method, int People, int UsedRecently);

/// <summary>Contract 1.58 (docs/00 D136): active members by the confirmed methods they hold. PhishingResistant = at least a passkey or security key.</summary>
public sealed record AuthenticationMethodsReportDto(int Members, int PhishingResistant, int None, IReadOnlyList<MethodUseDto> Methods);

public sealed record GetAuthenticationMethodsReport : IRequest<AuthenticationMethodsReportDto>;

/// <summary>
/// Something with an end date the tenant must renew in time (PROMPT 6.5): Kind "client_secret" (ApplicationId = the application),
/// "saml_signing_certificate" (BlueID as the tenant's SAML IdP; ClientId = thumbprint), "idp_signing_certificate" (a customer SAML IdP's
/// signing certificate; ApplicationId = the provider, Name = its name, ClientId = thumbprint).
/// </summary>
public sealed record ExpiringSecretDto(Guid ApplicationId, string ClientId, string Name, DateTimeOffset ExpiresAt, bool Expired, string Kind = "client_secret");

public sealed record ListExpiringSecrets(int Days = 30) : IRequest<IReadOnlyList<ExpiringSecretDto>>;

public sealed record OverviewDto(string Name, int Members, int Guests, int Disabled, int Groups, int Domains, int VerifiedDomains, double MfaPercent,
    int SignInsLast7Days, int FailedSignInsLast7Days, int ExpiringSecrets, IReadOnlyList<SeatUseDto> Licences);

public sealed record SeatUseDto(string Sku, int Seats, int Used);

public sealed record GetOverview : IRequest<OverviewDto>;

public sealed class InsightHandlers(BlueIdDbContext db, ICurrentUser me, Auth.PolicyReader policies, BlueID.Application.Directory.Licensing licensing, TimeProvider clock)
    : IRequestHandler<ListSignInLogs, IReadOnlyList<AdminSignInDto>>, IRequestHandler<ListAuditLogs, IReadOnlyList<AuditDto>>,
      IRequestHandler<GetMfaCoverage, MfaCoverageDto>, IRequestHandler<ListInactiveUsers, IReadOnlyList<PersonRef>>,
      IRequestHandler<ListFailedSignIns, IReadOnlyList<FailedSignInsDto>>, IRequestHandler<ListExpiringSecrets, IReadOnlyList<ExpiringSecretDto>>,
      IRequestHandler<GetOverview, OverviewDto>, IRequestHandler<ListApplicationUsage, IReadOnlyList<ApplicationUsageDto>>,
      IRequestHandler<GetAuthenticationMethodsReport, AuthenticationMethodsReportDto>
{
    private static readonly string[] MethodNames = ["PASSKEY", "SECURITY_KEY", "TOTP", "EMAIL_OTP", "RECOVERY_CODES"];
    private static readonly JsonElement EmptyObject = JsonDocument.Parse("{}").RootElement.Clone();

    public async Task<IReadOnlyList<AdminSignInDto>> Handle(ListSignInLogs r, CancellationToken ct)
    {
        SignInResult? result = r.Result is null ? null
            : Enum.TryParse<SignInResult>(r.Result, true, out var parsed) ? parsed
            : throw new ValidationFailedException([new FieldError("result", "filter_invalid")]);
        var kinds = SignInKinds.Parse(r.Kind);
        var q = db.SignInLogs.AsNoTracking().Where(l => l.TenantId == me.TenantId && kinds.Contains(l.Kind));
        if (r.UserId is { } uid) q = q.Where(l => l.UserId == uid);
        if (result is { } res) q = q.Where(l => l.Result == res);
        if (r.ClientId is { Length: > 0 } cid) q = q.Where(l => l.ClientId == cid);
        if (r.FailureCode is { Length: > 0 } fc) q = q.Where(l => l.FailureCode == fc);
        if (r.From is { } from) q = q.Where(l => l.OccurredAt >= from);
        if (r.To is { } to) q = q.Where(l => l.OccurredAt < to);
        if (r.Before is { } before) q = q.Where(l => l.Id < before);
        var rows = await (from l in q
                          join u in db.Users.IgnoreQueryFilters() on l.UserId equals u.Id into users
                          from u in users.DefaultIfEmpty()
                          join a in db.ClientApplications.IgnoreQueryFilters() on l.ClientId equals a.ClientId into apps
                          from a in apps.DefaultIfEmpty()
                          orderby l.Id descending
                          select new { l, Upn = u == null ? null : u.UserPrincipalName, Name = u == null ? null : u.DisplayName, App = a == null ? null : a.Name })
            .Take(Math.Clamp(r.Top, 1, 500)).ToListAsync(ct);
        return rows.Select(x => new AdminSignInDto(x.l.Id, x.l.OccurredAt, x.l.UserId, x.Upn, x.Name, EnumConversions.ToUpperName(x.l.Result), x.l.FailureCode,
            x.l.ClientId, x.App, x.l.Resource, x.l.Ip, x.l.UserAgent, x.l.Country, x.l.MfaUsed, Json(x.l.ConditionalAccess), Json(x.l.Risk),
            EnumConversions.ToUpperName(x.l.Kind))).ToList();
    }

    public async Task<IReadOnlyList<AuditDto>> Handle(ListAuditLogs r, CancellationToken ct)
    {
        var q = db.AuditLogs.AsNoTracking().Where(l => l.TenantId == me.TenantId);
        if (r.Action is { Length: > 0 } action) q = q.Where(l => l.Action.StartsWith(action));
        if (r.ActorId is { } actor) q = q.Where(l => l.ActorId == actor);
        if (r.EntityId is { Length: > 0 } entity) q = q.Where(l => l.EntityId == entity);
        if (r.From is { } from) q = q.Where(l => l.OccurredAt >= from);
        if (r.To is { } to) q = q.Where(l => l.OccurredAt < to);
        if (r.Before is { } before) q = q.Where(l => l.Id < before);
        var rows = await q.OrderByDescending(l => l.Id).Take(Math.Clamp(r.Top, 1, 500)).ToListAsync(ct);
        return rows.Select(l => new AuditDto(l.Id, l.OccurredAt, l.ActorId, l.ActorName, l.Ip, l.Action, EnumConversions.ToUpperName(l.Result), l.Entity, l.EntityId,
            l.OldValue is null ? null : Json(l.OldValue), l.NewValue is null ? null : Json(l.NewValue))).ToList();
    }

    public async Task<MfaCoverageDto> Handle(GetMfaCoverage r, CancellationToken ct)
    {
        var members = db.Users.AsNoTracking().Where(u => u.TenantId == me.TenantId && u.AccountType == AccountType.Member && u.Status == UserStatus.Active);
        var withMfa = members.Where(u => db.MfaMethods.Any(m => m.UserId == u.Id && m.ConfirmedAt != null && m.DeletedAt == null && m.Type != MfaMethodType.RecoveryCodes));
        var total = await members.CountAsync(ct);
        var covered = await withMfa.CountAsync(ct);
        var without = await members.Where(u => !withMfa.Select(w => w.Id).Contains(u.Id)).OrderBy(u => u.DisplayName).ThenBy(u => u.Id).Take(200)
            .Select(u => new PersonRef(u.Id, u.UserPrincipalName, u.DisplayName, u.LastSignInAt)).ToListAsync(ct);
        return new MfaCoverageDto(total, covered, total == 0 ? 100 : Math.Round(100.0 * covered / total, 1), (await policies.MfaAsync(me.TenantId, ct)).Required, without);
    }

    public async Task<IReadOnlyList<ApplicationUsageDto>> Handle(ListApplicationUsage r, CancellationToken ct)
    {
        var since = clock.GetUtcNow().AddDays(-Math.Clamp(r.Days, 1, 90));
        var used = await db.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.TenantId == me.TenantId && l.OccurredAt >= since && l.ClientId != null)
            .GroupBy(l => l.ClientId!)
            .Select(g => new
            {
                ClientId = g.Key,
                People = g.Where(l => l.Result == SignInResult.Success && l.UserId != null).Select(l => l.UserId).Distinct().Count(),
                Last = g.Where(l => l.Result == SignInResult.Success && l.UserId != null).Max(l => (DateTimeOffset?)l.OccurredAt),
                Own = g.Where(l => l.Result == SignInResult.Success && l.Kind == SignInKind.Application).Max(l => (DateTimeOffset?)l.OccurredAt),
                Refused = g.Count(l => l.Result == SignInResult.Failure || l.Result == SignInResult.Blocked),
            }).ToDictionaryAsync(x => x.ClientId, ct);
        var ids = used.Keys.ToList();
        var oidc = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => ids.Contains(a.ClientId) || (a.TenantId == me.TenantId && !a.FirstParty && a.DeletedAt == null))
            .Select(a => new { a.ClientId, a.Name, a.DeletedAt }).ToListAsync(ct);
        var saml = await db.SamlApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == me.TenantId && (ids.Contains(a.EntityId) || a.DeletedAt == null))
            .Select(a => new { ClientId = a.EntityId, a.Name, a.DeletedAt }).ToListAsync(ct);
        // A SAML application registered again under the same entity id: the live name wins.
        var known = oidc.Select(a => (a.ClientId, a.Name, Kind: "oidc", Live: a.DeletedAt == null)).Concat(saml.Select(a => (a.ClientId, a.Name, Kind: "saml", Live: a.DeletedAt == null)))
            .GroupBy(a => a.ClientId).ToDictionary(g => g.Key, g => g.OrderByDescending(a => a.Live).First());
        return ids.Union(known.Keys).Select(id =>
            {
                var u = used.GetValueOrDefault(id);
                var app = known.TryGetValue(id, out var k) ? k : (ClientId: id, Name: null!, Kind: "oidc", Live: false);
                return new ApplicationUsageDto(id, app.Name, app.Kind, u?.People ?? 0, u?.Last, u?.Own, u?.Refused ?? 0);
            })
            .OrderByDescending(a => a.People).ThenByDescending(a => a.LastUsedAt ?? a.LastOwnUseAt).ThenBy(a => a.ClientId, StringComparer.Ordinal).Take(500).ToList();
    }

    public async Task<AuthenticationMethodsReportDto> Handle(GetAuthenticationMethodsReport r, CancellationToken ct)
    {
        var since = clock.GetUtcNow().AddDays(-30);
        var members = db.Users.IgnoreQueryFilters().AsNoTracking()
            .Where(u => u.TenantId == me.TenantId && u.DeletedAt == null && u.AccountType == AccountType.Member && u.Status == UserStatus.Active);
        var held = await (from m in db.MfaMethods.IgnoreQueryFilters().AsNoTracking()
                          join u in members on m.UserId equals u.Id
                          where m.ConfirmedAt != null && m.DeletedAt == null
                          group m by new { m.UserId, m.Type, m.IsPasskey } into g
                          select new { g.Key.UserId, g.Key.Type, g.Key.IsPasskey, Last = g.Max(x => x.LastUsedAt) }).ToListAsync(ct);
        string NameOf(MfaMethodType type, bool passkey) => type switch
        {
            MfaMethodType.Webauthn => passkey ? "PASSKEY" : "SECURITY_KEY",
            MfaMethodType.Totp => "TOTP",
            MfaMethodType.EmailOtp => "EMAIL_OTP",
            _ => "RECOVERY_CODES",
        };
        var rows = held.Select(x => (x.UserId, Method: NameOf(x.Type, x.IsPasskey), Recent: x.Last >= since)).ToList();
        var total = await members.CountAsync(ct);
        return new AuthenticationMethodsReportDto(total,
            held.Where(x => x.Type == MfaMethodType.Webauthn).Select(x => x.UserId).Distinct().Count(),
            total - held.Where(x => x.Type != MfaMethodType.RecoveryCodes).Select(x => x.UserId).Distinct().Count(),
            MethodNames.Select(m => new MethodUseDto(m,
                rows.Where(x => x.Method == m).Select(x => x.UserId).Distinct().Count(),
                rows.Where(x => x.Method == m && x.Recent).Select(x => x.UserId).Distinct().Count())).ToList());
    }

    public async Task<IReadOnlyList<PersonRef>> Handle(ListInactiveUsers r, CancellationToken ct)
    {
        var since = clock.GetUtcNow().AddDays(-Math.Clamp(r.Days, 1, 3650));
        return await db.Users.AsNoTracking()
            .Where(u => u.TenantId == me.TenantId && u.Status == UserStatus.Active && u.CreatedAt < since && (u.LastSignInAt == null || u.LastSignInAt < since))
            .OrderBy(u => u.LastSignInAt).ThenBy(u => u.Id).Take(500)
            .Select(u => new PersonRef(u.Id, u.UserPrincipalName, u.DisplayName, u.LastSignInAt)).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<FailedSignInsDto>> Handle(ListFailedSignIns r, CancellationToken ct)
    {
        var since = clock.GetUtcNow().AddDays(-Math.Clamp(r.Days, 1, 90));
        var failures = await db.SignInLogs.AsNoTracking()
            .Where(l => l.TenantId == me.TenantId && l.OccurredAt >= since && l.Result != SignInResult.Success)
            .Select(l => new { l.UserId, l.UpnAttemptedHash, l.OccurredAt, l.Ip }).ToListAsync(ct);
        var groups = failures.GroupBy(f => f.UserId is { } id ? id.ToString() : Convert.ToHexString(f.UpnAttemptedHash))
            .Where(g => g.Count() >= Math.Max(1, r.Minimum)).OrderByDescending(g => g.Count()).Take(200).ToList();
        var ids = groups.Select(g => g.First().UserId).OfType<Guid>().ToList();
        var names = await db.Users.AsNoTracking().Where(u => ids.Contains(u.Id)).ToDictionaryAsync(u => u.Id, u => u.UserPrincipalName, ct);
        return groups.Select(g => new FailedSignInsDto(g.First().UserId, g.First().UserId is { } id && names.TryGetValue(id, out var n) ? n : null, g.Count(),
            g.Max(f => f.OccurredAt), g.Select(f => f.Ip).Distinct().Count())).ToList();
    }

    public async Task<IReadOnlyList<ExpiringSecretDto>> Handle(ListExpiringSecrets r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var until = now.AddDays(Math.Clamp(r.Days, 1, 365));
        var secrets = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == me.TenantId && a.DeletedAt == null && a.SecretExpiresAt != null && a.SecretExpiresAt <= until)
            .Select(a => new ExpiringSecretDto(a.Id, a.ClientId, a.Name, a.SecretExpiresAt!.Value, a.SecretExpiresAt <= now, "client_secret")).ToListAsync(ct);
        // The certificate BlueID signs the tenant's SAML responses with (the active one: the old one stays only for rollover).
        var saml = await db.SamlCertificates.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.TenantId == me.TenantId && c.DeletedAt == null && c.Active && c.NotAfter <= until)
            .Select(c => new ExpiringSecretDto(c.Id, c.Thumbprint, "SAML", c.NotAfter, c.NotAfter <= now, "saml_signing_certificate")).ToListAsync(ct);
        // Certificates the tenant's applications authenticate with (docs/00 D81): an expired one is refused like an expired secret.
        var appCertificates = await (from c in db.AppCertificates.IgnoreQueryFilters().AsNoTracking()
                                     join a in db.ClientApplications.IgnoreQueryFilters().AsNoTracking() on c.ApplicationId equals a.Id
                                     where c.TenantId == me.TenantId && c.DeletedAt == null && a.DeletedAt == null && c.NotAfter <= until
                                     select new ExpiringSecretDto(a.Id, c.Thumbprint, a.Name, c.NotAfter, c.NotAfter <= now, "client_certificate")).ToListAsync(ct);
        secrets.AddRange(appCertificates);
        // Certificates others registered with BlueID (base64 DER): an expired one breaks sign-in or single logout with that party.
        var registered = new List<ExpiringSecretDto>();
        void Add(Guid id, string name, string? der, string kind)
        {
            if (der is null)
            {
                return;
            }

            try
            {
                using var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(der));
                var end = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                if (end <= until)
                {
                    registered.Add(new ExpiringSecretDto(id, cert.Thumbprint, name, end, end <= now, kind));
                }
            }
            catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
            {
                // A certificate that does not parse is refused when it is saved; nothing to report here.
            }
        }

        // Customer IdPs' signing certificates: an expired one breaks federated sign-in for the whole domain.
        foreach (var p in await db.IdentityProviders.IgnoreQueryFilters().AsNoTracking()
                     .Where(x => x.TenantId == me.TenantId && x.DeletedAt == null && x.Enabled && x.Type == IdentityProviderType.Saml).ToListAsync(ct))
        {
            foreach (var der in BlueID.Application.Federation.FederatedSignIn.Saml(p).SigningCertificates)
            {
                Add(p.Id, p.Name, der, "idp_signing_certificate");
            }
        }

        // SAML applications' own certificates (docs/00 D51, BUG-135): signing (their requests stop being accepted) and encryption
        // (assertions to them can no longer be encrypted).
        foreach (var app in await db.SamlApplications.IgnoreQueryFilters().AsNoTracking()
                     .Where(x => x.TenantId == me.TenantId && x.DeletedAt == null && x.Enabled && (x.SigningCertificate != null || x.EncryptionCertificate != null))
                     .Select(x => new { x.Id, x.Name, x.SigningCertificate, x.EncryptionCertificate }).ToListAsync(ct))
        {
            Add(app.Id, app.Name, app.SigningCertificate, "saml_app_signing_certificate");
            Add(app.Id, app.Name, app.EncryptionCertificate, "saml_app_encryption_certificate");
        }

        return [.. secrets.Concat(saml).Concat(registered).OrderBy(x => x.ExpiresAt).ThenBy(x => x.ApplicationId)];
    }

    public async Task<OverviewDto> Handle(GetOverview r, CancellationToken ct)
    {
        var t = me.TenantId;
        var tenant = await db.Tenants.AsNoTracking().FirstAsync(x => x.Id == t, ct);
        var users = db.Users.AsNoTracking().Where(u => u.TenantId == t);
        var since = clock.GetUtcNow().AddDays(-7);
        var logs = db.SignInLogs.AsNoTracking().Where(l => l.TenantId == t && l.OccurredAt >= since && l.Kind == SignInKind.Interactive);
        var subs = await db.Subscriptions.AsNoTracking().Where(s => s.TenantId == t && s.Status == SubscriptionStatus.Active).ToListAsync(ct);
        var seats = new List<SeatUseDto>();
        foreach (var s in subs.OrderBy(s => s.ProductSku, StringComparer.Ordinal))
        {
            seats.Add(new SeatUseDto(s.ProductSku, s.Seats, await licensing.SeatsUsedAsync(t, s.ProductSku, ct)));
        }

        return new OverviewDto(tenant.Name,
            await users.CountAsync(u => u.AccountType == AccountType.Member, ct),
            await users.CountAsync(u => u.AccountType == AccountType.Guest, ct),
            await users.CountAsync(u => u.Status != UserStatus.Active, ct),
            await db.Groups.AsNoTracking().CountAsync(g => g.TenantId == t, ct),
            await db.Domains.AsNoTracking().CountAsync(d => d.TenantId == t, ct),
            await db.Domains.AsNoTracking().CountAsync(d => d.TenantId == t && d.VerifiedAt != null, ct),
            (await Handle(new GetMfaCoverage(), ct)).Percent,
            await logs.CountAsync(l => l.Result == SignInResult.Success, ct),
            await logs.CountAsync(l => l.Result != SignInResult.Success, ct),
            (await Handle(new ListExpiringSecrets(), ct)).Count,
            seats);
    }

    private static JsonElement Json(string raw)
    {
        try
        {
            return JsonDocument.Parse(raw).RootElement.Clone();
        }
        catch (JsonException)
        {
            return EmptyObject;
        }
    }
}
