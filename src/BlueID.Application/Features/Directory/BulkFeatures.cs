using System.Globalization;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Features.Directory;

public sealed record RowError(int Row, string? UserPrincipalName, string? Field, string Code, string Message);

public sealed record ImportResult(int Created, int Updated, IReadOnlyList<RowError> Errors);

/// <summary>
/// CSV import (PROMPT 6.3): one row = one person, created when the sign-in name is new, updated otherwise. Each row
/// stands alone (its own transaction), so the result lists exactly the rows to fix — the portal shows them in an
/// editable table and sends only those again.
/// </summary>
public sealed record ImportUsers(string Csv) : IRequest<ImportResult>;

public sealed record ExportUsers : IRequest<string>;

public sealed record BulkResult(Guid Id, bool Ok, string? Code, string? Message);

/// <summary>Bulk action on at most <see cref="BulkHandlers.MaxBulk"/> people: disable, enable, delete, revokeSessions, assignLicense, removeLicense.</summary>
public sealed record BulkUsers(string Action, IReadOnlyList<Guid> Ids, string? Sku) : IRequest<IReadOnlyList<BulkResult>>;

public sealed class BulkHandlers(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, DirectoryQueries queries, BlueIdDbContext db, PermissionService permissions) :
    IRequestHandler<ImportUsers, ImportResult>, IRequestHandler<ExportUsers, string>, IRequestHandler<BulkUsers, IReadOnlyList<BulkResult>>
{
    public const int MaxImportRows = 1000;
    public const int MaxBulk = 500;

    public static readonly string[] Columns =
    [
        "userPrincipalName", "displayName", "givenName", "familyName", "jobTitle", "department", "office", "mobilePhone", "businessPhone",
        "employeeId", "usageLocation", "locale", "timeZone", "password",
    ];

    public async Task<ImportResult> Handle(ImportUsers r, CancellationToken ct)
    {
        var rows = Csv.Parse(r.Csv ?? "", MaxImportRows);
        if (rows.Count == 0)
        {
            throw new AppException(System.Net.HttpStatusCode.BadRequest, "csv_invalid");
        }

        var header = rows[0].Select(h => h.Trim()).ToList();
        if (header.FirstOrDefault(h => !Columns.Contains(h, StringComparer.Ordinal)) is { } unknown)
        {
            throw new AppException(System.Net.HttpStatusCode.BadRequest, "csv_unknown_column", new Dictionary<string, object?> { ["column"] = unknown });
        }

        if (!header.Contains("userPrincipalName"))
        {
            throw new AppException(System.Net.HttpStatusCode.BadRequest, "csv_upn_column_required");
        }

        var scope = await reach.UsersAsync(Permissions.UsersWrite, ct);
        var tenantWide = scope is null;
        int created = 0, updated = 0;
        var errors = new List<RowError>();
        for (var i = 1; i < rows.Count; i++)
        {
            var v = header.Select((h, k) => (h, k)).ToDictionary(x => x.h, x => x.k < rows[i].Count ? rows[i][x.k].Trim() : "", StringComparer.Ordinal);
            string? Get(string name) => v.TryGetValue(name, out var s) && s.Length > 0 ? s : null;
            var upn = Get("userPrincipalName");
            try
            {
                var existing = upn is null ? null : await queries.FindUserAsync(me.TenantId, "upn:" + upn, ct);
                if (existing is not null)
                {
                    if (scope is not null && !scope.Compile()(existing))
                    {
                        throw AppException.NotFound("user_not_found");
                    }

                    await reach.EnsureMayManageAsync(existing.Id, ct);

                    await writer.UpdateUserAsync(me.TenantId, existing.Id, new UserPatch(Get("displayName"), Get("givenName"), Get("familyName"), Get("jobTitle"),
                        Get("department"), Get("office"), Get("mobilePhone"), Get("businessPhone"), Get("locale"), Get("timeZone"), null, Get("employeeId"),
                        Get("usageLocation")), me.Actor, ct);
                    updated++;
                }
                else
                {
                    if (!tenantWide)
                    {
                        // An org-unit administrator creates people one by one, into a unit (CreateUser).
                        throw AppException.Forbidden("org_unit_outside_scope");
                    }

                    if (Get("password") is null)
                    {
                        throw new ValidationFailedException([new FieldError("password", "csv_password_required")]);
                    }

                    var user = await writer.CreateUserAsync(me.TenantId, new NewUser(upn ?? "", Get("displayName") ?? "", Get("givenName"), Get("familyName"),
                        Get("jobTitle"), Get("department"), Get("locale"), Get("timeZone"), Get("password"), MustChangePassword: true), me.Actor, ct);
                    if (Get("office") is not null || Get("mobilePhone") is not null || Get("businessPhone") is not null || Get("employeeId") is not null ||
                        Get("usageLocation") is not null)
                    {
                        await writer.UpdateUserAsync(me.TenantId, user.Id, new UserPatch(Office: Get("office"), MobilePhone: Get("mobilePhone"),
                            BusinessPhone: Get("businessPhone"), EmployeeId: Get("employeeId"), UsageLocation: Get("usageLocation")), me.Actor, ct);
                    }

                    created++;
                }
            }
            catch (AppException ex)
            {
                db.ChangeTracker.Clear();
                var (code, field, args) = ex is ValidationFailedException vf && vf.Errors.Count > 0 ? (vf.Errors[0].Code, vf.Errors[0].Field, vf.Errors[0].Args) : (ex.Code, null, ex.Args);
                errors.Add(new RowError(i + 1, upn, field, code, Message(code, args)));
            }
        }

        return new ImportResult(created, updated, errors);
    }

    public async Task<string> Handle(ExportUsers r, CancellationToken ct)
    {
        var q = db.Users.AsNoTracking();
        if (await reach.UsersAsync(Permissions.UsersRead, ct) is { } scope)
        {
            q = q.Where(scope);
        }

        var users = await q.OrderBy(u => u.DisplayName).ThenBy(u => u.Id).Take(100_000).ToListAsync(ct);
        var rows = new List<IReadOnlyList<string?>> { Columns.Take(Columns.Length - 1).Append("status").ToList() };
        rows.AddRange(users.Select(u => (IReadOnlyList<string?>)
        [
            u.UserPrincipalName, u.DisplayName, u.GivenName, u.FamilyName, u.JobTitle, u.Department, u.Office, u.MobilePhone, u.BusinessPhone, u.EmployeeId,
            u.UsageLocation, u.Locale, u.TimeZone, Infrastructure.Persistence.EnumConversions.ToUpperName(u.Status),
        ]));
        return Csv.Write(rows);
    }

    public async Task<IReadOnlyList<BulkResult>> Handle(BulkUsers r, CancellationToken ct)
    {
        var ids = (r.Ids ?? []).Distinct().ToList();
        if (ids.Count == 0 || ids.Count > MaxBulk)
        {
            throw new ValidationFailedException([new FieldError("ids", "bulk_size_invalid", new Dictionary<string, object?> { ["max"] = MaxBulk })]);
        }

        var (permission, needsTenantWide) = r.Action switch
        {
            "disable" or "enable" or "delete" => (Permissions.UsersWrite, false),
            "revokeSessions" => (Permissions.UsersSecurity, false),
            "assignLicense" or "removeLicense" => (Permissions.LicensesWrite, true),
            _ => throw new ValidationFailedException([new FieldError("action", "bulk_action_invalid")]),
        };
        if (needsTenantWide && !(await permissions.TenantWideAsync(me.UserId, ct)).Contains(permission))
        {
            throw AppException.Forbidden();
        }

        var results = new List<BulkResult>();
        foreach (var id in ids)
        {
            try
            {
                await reach.UserAsync(needsTenantWide ? Permissions.UsersRead : permission, id, ct);
                if (id == me.UserId && r.Action is "disable" or "delete")
                {
                    throw AppException.Unprocessable("cannot_disable_self");
                }

                switch (r.Action)
                {
                    case "disable":
                        await writer.SetUserEnabledAsync(me.TenantId, id, false, "admin_action", me.Actor, ct);
                        break;
                    case "enable":
                        await writer.SetUserEnabledAsync(me.TenantId, id, true, "admin_action", me.Actor, ct);
                        break;
                    case "delete":
                        await writer.DeleteUserAsync(me.TenantId, id, me.Actor, ct);
                        break;
                    case "revokeSessions":
                        await writer.RevokeSessionsAsync(me.TenantId, id, null, "admin_action", me.Actor, ct);
                        break;
                    case "assignLicense":
                        await writer.AssignLicenseAsync(me.TenantId, id, null, r.Sku ?? "", me.Actor, ct);
                        break;
                    case "removeLicense":
                        await writer.RemoveLicenseAsync(me.TenantId, id, null, r.Sku ?? "", me.Actor, ct);
                        break;
                }

                results.Add(new BulkResult(id, true, null, null));
            }
            catch (AppException ex)
            {
                db.ChangeTracker.Clear();
                var (code, args) = ex is ValidationFailedException vf && vf.Errors.Count > 0 ? (vf.Errors[0].Code, vf.Errors[0].Args) : (ex.Code, ex.Args);
                results.Add(new BulkResult(id, false, code, Message(code, args)));
            }
        }

        return results;
    }

    private static string Message(string code, IReadOnlyDictionary<string, object?>? args) =>
        JsonStringLocalizerFactory.Format(JsonStringLocalizerFactory.Get("error." + code, CultureInfo.CurrentUICulture), CultureInfo.CurrentUICulture, args);
}

/// <summary>
/// People deleted more than 30 days ago are purged for good (PROMPT 6.3). Runs on every Web node each hour; a person
/// already purged by another node is skipped.
/// </summary>
public sealed class DeletedUserPurger(IServiceScopeFactory scopes, TimeProvider clock, ILogger<DeletedUserPurger> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), clock);
        do
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("USER_PURGE");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("USER_PURGE", ex);
                log.LogWarning(ex, "Purge of deleted users failed");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = clock.GetUtcNow();
        // Past the restore window; or kept minimal under a legal hold that has now ended.
        var due = await db.Users.IgnoreQueryFilters().Where(u => u.DeletedAt != null &&
                (u.DeletedRestoreUntil < now && (u.LegalHoldUntil == null || u.LegalHoldUntil < now || u.DeletedRestoreUntil != null)) ||
                (u.DeletedAt != null && u.DeletedRestoreUntil == null && u.LegalHoldUntil < now))
            // BUG-119: people still active at an application with live provisioning wait for its run (PurgeUserAsync refuses them);
            // left in the batch they would fill it on every pass and stall everyone else.
            .Where(u => !(from o in db.ProvisionedObjects.IgnoreQueryFilters()
                          join p in db.OutboundProvisionings.IgnoreQueryFilters() on o.ProvisioningId equals p.Id
                          where o.UserId == u.Id && o.Active && o.DeletedAt == null && p.Enabled && p.DeletedAt == null
                          select o.Id).Any())
            .OrderBy(u => u.DeletedAt)
            .Select(u => new { u.Id, u.TenantId }).Take(500).ToListAsync(ct);
        var purged = 0;
        foreach (var u in due)
        {
            await using var one = scopes.CreateAsyncScope();
            try
            {
                await one.ServiceProvider.GetRequiredService<IDirectoryWriter>().PurgeUserAsync(u.TenantId, u.Id, Actor.System, ct);
                purged++;
            }
            catch (AppException)
            {
                // Purged meanwhile by another node.
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // BUG-168: oldest first, so one that cannot be purged would hold up everyone after it for ever.
                log.LogError(ex, "Account {Id} could not be purged; tried again on the next pass", u.Id);
            }
        }

        // Contract 1.25 (B-19): groups past their restore window are deleted for good (group.deleted, permanent = true).
        var groups = await db.Groups.IgnoreQueryFilters().Where(g => g.DeletedAt != null && g.RestoreUntil < now).OrderBy(g => g.DeletedAt)
            .Select(g => new { g.Id, g.TenantId }).Take(500).ToListAsync(ct);
        foreach (var g in groups)
        {
            await using var one = scopes.CreateAsyncScope();
            try
            {
                await one.ServiceProvider.GetRequiredService<IDirectoryWriter>().PurgeGroupAsync(g.TenantId, g.Id, Actor.System, ct);
                purged++;
            }
            catch (AppException)
            {
                // Purged meanwhile by another node.
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // BUG-168: oldest first, so one that cannot be purged would hold up everyone after it for ever.
                log.LogError(ex, "Group {Id} could not be purged; tried again on the next pass", g.Id);
            }
        }

        return purged;
    }
}
