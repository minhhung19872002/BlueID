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
    JsonElement ConditionalAccess, JsonElement Risk);

public sealed record ListSignInLogs(Guid? UserId = null, string? Result = null, string? ClientId = null, string? FailureCode = null,
    DateTimeOffset? From = null, DateTimeOffset? To = null, long? Before = null, int Top = 50) : IRequest<IReadOnlyList<AdminSignInDto>>;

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

public sealed record ExpiringSecretDto(Guid ApplicationId, string ClientId, string Name, DateTimeOffset ExpiresAt, bool Expired);

public sealed record ListExpiringSecrets(int Days = 30) : IRequest<IReadOnlyList<ExpiringSecretDto>>;

public sealed record OverviewDto(string Name, int Members, int Guests, int Disabled, int Groups, int Domains, int VerifiedDomains, double MfaPercent,
    int SignInsLast7Days, int FailedSignInsLast7Days, int ExpiringSecrets, IReadOnlyList<SeatUseDto> Licences);

public sealed record SeatUseDto(string Sku, int Seats, int Used);

public sealed record GetOverview : IRequest<OverviewDto>;

public sealed class InsightHandlers(BlueIdDbContext db, ICurrentUser me, Auth.PolicyReader policies, BlueID.Application.Directory.Licensing licensing, TimeProvider clock)
    : IRequestHandler<ListSignInLogs, IReadOnlyList<AdminSignInDto>>, IRequestHandler<ListAuditLogs, IReadOnlyList<AuditDto>>,
      IRequestHandler<GetMfaCoverage, MfaCoverageDto>, IRequestHandler<ListInactiveUsers, IReadOnlyList<PersonRef>>,
      IRequestHandler<ListFailedSignIns, IReadOnlyList<FailedSignInsDto>>, IRequestHandler<ListExpiringSecrets, IReadOnlyList<ExpiringSecretDto>>,
      IRequestHandler<GetOverview, OverviewDto>
{
    private static readonly JsonElement EmptyObject = JsonDocument.Parse("{}").RootElement.Clone();

    public async Task<IReadOnlyList<AdminSignInDto>> Handle(ListSignInLogs r, CancellationToken ct)
    {
        SignInResult? result = r.Result is null ? null
            : Enum.TryParse<SignInResult>(r.Result, true, out var parsed) ? parsed
            : throw new ValidationFailedException([new FieldError("result", "filter_invalid")]);
        var q = db.SignInLogs.AsNoTracking().Where(l => l.TenantId == me.TenantId);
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
            x.l.ClientId, x.App, x.l.Resource, x.l.Ip, x.l.UserAgent, x.l.Country, x.l.MfaUsed, Json(x.l.ConditionalAccess), Json(x.l.Risk))).ToList();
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
        return await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == me.TenantId && a.DeletedAt == null && a.SecretExpiresAt != null && a.SecretExpiresAt <= until)
            .OrderBy(a => a.SecretExpiresAt).ThenBy(a => a.Id)
            .Select(a => new ExpiringSecretDto(a.Id, a.ClientId, a.Name, a.SecretExpiresAt!.Value, a.SecretExpiresAt <= now)).ToListAsync(ct);
    }

    public async Task<OverviewDto> Handle(GetOverview r, CancellationToken ct)
    {
        var t = me.TenantId;
        var tenant = await db.Tenants.AsNoTracking().FirstAsync(x => x.Id == t, ct);
        var users = db.Users.AsNoTracking().Where(u => u.TenantId == t);
        var since = clock.GetUtcNow().AddDays(-7);
        var logs = db.SignInLogs.AsNoTracking().Where(l => l.TenantId == t && l.OccurredAt >= since);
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
