using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Audit;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Features.Admin;

// Contract 1.40 (docs/00 D88, docs/13 rows 13d, 13e): sign-in and audit logs as CSV, and how long the organisation keeps its sign-in logs.

/// <summary>The sign-in logs matching the list's filters as CSV, newest first, at most <see cref="LogExports.MaxRows"/> rows.</summary>
public sealed record ExportSignInLogs(Guid? UserId = null, string? Result = null, string? ClientId = null, string? FailureCode = null,
    DateTimeOffset? From = null, DateTimeOffset? To = null, string? Kind = null) : IRequest<string>;

/// <summary>The audit log matching the list's filters as CSV (values as JSON text), newest first, at most <see cref="LogExports.MaxRows"/> rows.</summary>
public sealed record ExportAuditLogs(string? Action = null, Guid? ActorId = null, string? EntityId = null, DateTimeOffset? From = null, DateTimeOffset? To = null)
    : IRequest<string>;

/// <summary>Days = null: kept until the person or the organisation is erased (the default).</summary>
public sealed record SignInLogRetentionDto(int? Days);

public sealed record GetSignInLogRetention : IRequest<SignInLogRetentionDto>;

public sealed record SetSignInLogRetention(int? Days) : IRequest<SignInLogRetentionDto>;

public static class LogExports
{
    public const int MaxRows = 100_000;
    public const int MinRetentionDays = 30;
    public const int MaxRetentionDays = 3650;
}

public sealed class LogHandlers(BlueIdDbContext db, ICurrentUser me, AuditWriter audit)
    : IRequestHandler<ExportSignInLogs, string>, IRequestHandler<ExportAuditLogs, string>, IRequestHandler<GetSignInLogRetention, SignInLogRetentionDto>,
      IRequestHandler<SetSignInLogRetention, SignInLogRetentionDto>
{
    private static readonly string[] SignInHeader =
        ["id", "occurredAt", "kind", "userId", "userPrincipalName", "result", "failureCode", "clientId", "application", "resource", "ip", "country", "userAgent", "mfaUsed",
         "conditionalAccess"];

    private static readonly string[] AuditHeader = ["id", "occurredAt", "actorId", "actorName", "ip", "action", "result", "entity", "entityId", "oldValue", "newValue"];

    public async Task<string> Handle(ExportSignInLogs r, CancellationToken ct)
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
        var rows = await (from l in q
                          join u in db.Users.IgnoreQueryFilters() on l.UserId equals u.Id into users
                          from u in users.DefaultIfEmpty()
                          join a in db.ClientApplications.IgnoreQueryFilters() on l.ClientId equals a.ClientId into apps
                          from a in apps.DefaultIfEmpty()
                          orderby l.Id descending
                          select new { l, Upn = u == null ? null : u.UserPrincipalName, App = a == null ? null : a.Name }).Take(LogExports.MaxRows).ToListAsync(ct);
        var lines = new List<IReadOnlyList<string?>>
        {
            SignInHeader,
        };
        lines.AddRange(rows.Select(x => (IReadOnlyList<string?>)
        [
            x.l.Id.ToString(System.Globalization.CultureInfo.InvariantCulture), x.l.OccurredAt.ToString("O"), EnumConversions.ToUpperName(x.l.Kind), x.l.UserId?.ToString("D"), x.Upn,
            EnumConversions.ToUpperName(x.l.Result), x.l.FailureCode, x.l.ClientId, x.App, x.l.Resource, x.l.Ip, x.l.Country, x.l.UserAgent,
            x.l.MfaUsed ? "true" : "false", x.l.ConditionalAccess,
        ]));
        await AuditExportAsync("sign_in_logs", rows.Count, ct);
        return Csv.Write(lines);
    }

    public async Task<string> Handle(ExportAuditLogs r, CancellationToken ct)
    {
        var q = db.AuditLogs.AsNoTracking().Where(l => l.TenantId == me.TenantId);
        if (r.Action is { Length: > 0 } action) q = q.Where(l => l.Action.StartsWith(action));
        if (r.ActorId is { } actor) q = q.Where(l => l.ActorId == actor);
        if (r.EntityId is { Length: > 0 } entity) q = q.Where(l => l.EntityId == entity);
        if (r.From is { } from) q = q.Where(l => l.OccurredAt >= from);
        if (r.To is { } to) q = q.Where(l => l.OccurredAt < to);
        var rows = await q.OrderByDescending(l => l.Id).Take(LogExports.MaxRows).ToListAsync(ct);
        var lines = new List<IReadOnlyList<string?>>
        {
            AuditHeader,
        };
        lines.AddRange(rows.Select(l => (IReadOnlyList<string?>)
        [
            l.Id.ToString(System.Globalization.CultureInfo.InvariantCulture), l.OccurredAt.ToString("O"), l.ActorId?.ToString("D"), l.ActorName, l.Ip, l.Action,
            EnumConversions.ToUpperName(l.Result), l.Entity, l.EntityId, l.OldValue, l.NewValue,
        ]));
        await AuditExportAsync("audit_logs", rows.Count, ct);
        return Csv.Write(lines);
    }

    public async Task<SignInLogRetentionDto> Handle(GetSignInLogRetention r, CancellationToken ct) =>
        new(await db.Tenants.AsNoTracking().Where(t => t.Id == me.TenantId).Select(t => t.SignInLogRetentionDays).FirstAsync(ct));

    public async Task<SignInLogRetentionDto> Handle(SetSignInLogRetention r, CancellationToken ct)
    {
        if (r.Days is { } d && d is < LogExports.MinRetentionDays or > LogExports.MaxRetentionDays)
        {
            throw new ValidationFailedException([new FieldError("days", "policy_value_out_of_range",
                new Dictionary<string, object?> { ["min"] = LogExports.MinRetentionDays, ["max"] = LogExports.MaxRetentionDays })]);
        }

        var tenant = await db.Tenants.FirstAsync(t => t.Id == me.TenantId, ct);
        var before = tenant.SignInLogRetentionDays;
        tenant.SignInLogRetentionDays = r.Days;
        await db.SaveChangesAsync(ct);
        var a = me.Actor;
        await audit.WriteAsync(new AuditEntry("policy.sign_in_log_retention_changed", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "tenant",
            me.TenantId.ToString("D"), new { days = before }, new { days = r.Days }), ct);
        return new SignInLogRetentionDto(r.Days);
    }

    /// <summary>Who took a copy of the logs, and how much (exports leave BlueID's access control).</summary>
    private Task AuditExportAsync(string what, int rows, CancellationToken ct)
    {
        var a = me.Actor;
        return audit.WriteAsync(new AuditEntry("logs.exported", AuditResult.Success, me.TenantId, a.UserId, a.Name, a.Ip, a.UserAgent, "tenant",
            me.TenantId.ToString("D"), null, new { what, rows }), ct);
    }
}

/// <summary>
/// docs/00 D88: removes sign-in logs older than each organisation's retention (only organisations that set one), in batches, every hour on the
/// nodes with background work. The audit log is never trimmed here: it is a hash chain (D10) and keeps who changed what.
/// </summary>
public sealed class SignInLogRetention(IServiceScopeFactory scopes, TimeProvider clock, ILogger<SignInLogRetention> log) : BackgroundService
{
    private const int Batch = 5_000;

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var tenants = await db.Tenants.IgnoreQueryFilters().AsNoTracking().Where(t => t.SignInLogRetentionDays != null && t.DeletedAt == null)
            .Select(t => new { t.Id, Days = t.SignInLogRetentionDays!.Value }).ToListAsync(ct);
        var removed = 0;
        foreach (var t in tenants)
        {
            var cutoff = clock.GetUtcNow() - TimeSpan.FromDays(Math.Max(LogExports.MinRetentionDays, t.Days));
            int n;
            do
            {
                n = await db.SignInLogs.IgnoreQueryFilters()
                    .Where(l => db.SignInLogs.IgnoreQueryFilters().Where(o => o.TenantId == t.Id && o.OccurredAt < cutoff).OrderBy(o => o.Id).Take(Batch)
                        .Select(o => o.Id).Contains(l.Id))
                    .ExecuteDeleteAsync(ct);
                removed += n;
            }
            while (n == Batch);
        }

        return removed;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), clock);
        do
        {
            try
            {
                var removed = await RunOnceAsync(stoppingToken);
                if (removed > 0)
                {
                    log.LogInformation("Sign-in log retention: {Removed} rows removed", removed);
                }
                Monitoring.JobHealth.Ran("LOG_RETENTION");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("LOG_RETENTION", ex);
                log.LogWarning(ex, "Sign-in log retention run failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
