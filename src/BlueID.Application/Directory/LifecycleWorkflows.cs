using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Directory;

/// <summary>
/// Runs lifecycle workflows (contract 1.42, docs/00 D115, docs/13 row 18g). A JOINER workflow is due for a member on hire date + offset, a LEAVER
/// workflow on leave date + offset, counted in the tenant's time zone; a run that a stopped worker missed still happens within
/// <see cref="CatchUpDays"/> days, never later. Each scheduled run happens once per workflow, person and date. Every task goes through the
/// writer (events, audit) as the system; a failed task does not stop the next one. People holding an admin role are never touched.
/// </summary>
public sealed class LifecycleWorkflows(BlueIdDbContext db, IDirectoryWriter writer, DirectoryQueries queries, PrivilegedGroups privileged, MailQueue mail,
    BidSettings settings, TimeProvider clock, ILogger<LifecycleWorkflows> log)
{
    public const int CatchUpDays = 7;
    /// <summary>A run that recorded nothing for this long was interrupted (a restart, a lost database): somebody else takes it over (BUG-171).</summary>
    public static readonly TimeSpan InterruptedAfter = TimeSpan.FromHours(1);

    /// <summary>Runs every due workflow of every tenant; returns the number of runs.</summary>
    public async Task<int> RunDueAsync(CancellationToken ct)
    {
        var workflows = await db.LifecycleWorkflows.IgnoreQueryFilters().AsNoTracking().Where(w => w.Enabled && w.DeletedAt == null).ToListAsync(ct);
        var count = await ResumeInterruptedAsync(ct);
        foreach (var w in workflows)
        {
            var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(t => t.Id == w.TenantId && t.DeletedAt == null, ct);
            if (tenant is not { Status: TenantStatus.Active or TenantStatus.Trial })
            {
                continue;
            }

            var today = TodayIn(tenant);
            // due = date + offset, and today - CatchUpDays <= due <= today.
            var from = today.AddDays(-CatchUpDays - w.OffsetDays);
            var to = today.AddDays(-w.OffsetDays);
            var people = db.Users.IgnoreQueryFilters().AsNoTracking()
                .Where(u => u.TenantId == w.TenantId && u.DeletedAt == null && u.AccountType == AccountType.Member);
            people = w.Kind == LifecycleTasks.Joiner
                ? people.Where(u => u.EmployeeHireDate != null && u.EmployeeHireDate >= from && u.EmployeeHireDate <= to)
                : people.Where(u => u.EmployeeLeaveDate != null && u.EmployeeLeaveDate >= from && u.EmployeeLeaveDate <= to);
            if (w.OrgUnitIds.Count > 0)
            {
                var units = await queries.OrgUnitSubtreeAsync(w.TenantId, w.OrgUnitIds, ct);
                people = people.Where(u => u.OrgUnitId != null && units.Contains(u.OrgUnitId.Value));
            }

            var done = db.LifecycleRuns.IgnoreQueryFilters().Where(r => r.WorkflowId == w.Id && !r.OnDemand);
            var due = await people.Where(u => !done.Any(r => r.UserId == u.Id &&
                                                            r.TriggerDate == (w.Kind == LifecycleTasks.Joiner ? u.EmployeeHireDate : u.EmployeeLeaveDate)))
                .Select(u => new { u.Id, Date = w.Kind == LifecycleTasks.Joiner ? u.EmployeeHireDate : u.EmployeeLeaveDate }).ToListAsync(ct);
            foreach (var p in due)
            {
                try
                {
                    if (await RunAsync(w, p.Id, p.Date, ct) is not null)
                    {
                        count++;
                    }
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    Interrupted(e, w.Id, p.Id);
                }
            }
        }

        return count;
    }

    // One person's trouble never keeps the others (or other organisations) waiting; the run stays open and is resumed.
    private void Interrupted(Exception e, Guid workflowId, Guid userId)
    {
        db.ChangeTracker.Clear();
        log.LogError(e, "Lifecycle workflow {WorkflowId} was interrupted for {UserId}; it is resumed later", workflowId, userId);
    }

    /// <summary>
    /// BUG-171: a leaver whose run was cut short by a restart must still be switched off. Finished tasks are not repeated; runs older than the
    /// catch-up window are left alone, like days missed altogether.
    /// </summary>
    private async Task<int> ResumeInterruptedAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var (silentSince, oldest) = (now - InterruptedAfter, now.AddDays(-CatchUpDays));
        var open = await (from r in db.LifecycleRuns.IgnoreQueryFilters().AsNoTracking()
                          join w in db.LifecycleWorkflows.IgnoreQueryFilters().AsNoTracking() on r.WorkflowId equals w.Id
                          join t in db.Tenants.IgnoreQueryFilters().AsNoTracking() on r.TenantId equals t.Id
                          join u in db.Users.IgnoreQueryFilters().AsNoTracking() on r.UserId equals u.Id
                          where r.Status == "RUNNING" && r.DeletedAt == null && r.UpdatedAt <= silentSince && r.CreatedAt >= oldest && w.DeletedAt == null && (w.Enabled || r.OnDemand) &&
                                t.DeletedAt == null && (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial) &&
                                // The date was moved meanwhile: that day no longer applies to the person.
                                (r.OnDemand || r.TriggerDate == (w.Kind == LifecycleTasks.Joiner ? u.EmployeeHireDate : u.EmployeeLeaveDate))
                          orderby r.Id
                          select new { Run = r, Workflow = w }).Take(500).ToListAsync(ct);
        var count = 0;
        foreach (var x in open)
        {
            try
            {
                if (await writer.ResumeLifecycleRunAsync(x.Run, ct) is { } run)
                {
                    await CarryOutAsync(x.Workflow, run, ct);
                    count++;
                }
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                Interrupted(e, x.Workflow.Id, x.Run.UserId);
            }
        }

        return count;
    }

    /// <summary>Runs the workflow now for one person, whatever their dates ("run on demand").</summary>
    public async Task<LifecycleRun> RunNowAsync(Guid tenantId, Guid workflowId, Guid userId, CancellationToken ct)
    {
        var w = await db.LifecycleWorkflows.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == workflowId && x.TenantId == tenantId && x.DeletedAt == null, ct)
                ?? throw AppException.NotFound("lifecycle_workflow_not_found");
        if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == userId && u.TenantId == tenantId && u.DeletedAt == null && u.AccountType == AccountType.Member, ct))
        {
            throw AppException.NotFound("user_not_found");
        }

        return (await RunAsync(w, userId, null, ct))!;
    }

    private async Task<LifecycleRun?> RunAsync(LifecycleWorkflow w, Guid userId, DateOnly? triggerDate, CancellationToken ct)
    {
        var run = await writer.StartLifecycleRunAsync(w.TenantId, w.Id, userId, triggerDate, triggerDate is null, ct);
        return run is null ? null : await CarryOutAsync(w, run, ct);
    }

    private async Task<LifecycleRun> CarryOutAsync(LifecycleWorkflow w, LifecycleRun run, CancellationToken ct)
    {
        var userId = run.UserId;
        var actor = new Actor(null, "lifecycle: " + w.Name, null, null, "system");
        // An administrator is managed only by a global administrator (BUG-094): no workflow disables, deletes or re-groups one.
        if (await db.AdminRoleAssignments.IgnoreQueryFilters().AnyAsync(a => a.UserId == userId && a.DeletedAt == null, ct))
        {
            return await writer.FinishLifecycleRunAsync(w.TenantId, run.Id, "SKIPPED", [new LifecycleTaskResult("RUN", "SKIPPED", "admin_role_holder")], actor, ct);
        }

        var results = JsonSerializer.Deserialize<List<LifecycleTaskResult>>(run.Results, LifecycleTasks.Json) ?? [];
        var tasks = LifecycleTasks.Read(w.Tasks);
        if (!results.Select(r => r.Type).SequenceEqual(tasks.Take(results.Count).Select(t => t.Type)))
        {
            // The workflow was changed since: from the start (every task leaves alone what is done already).
            results = [];
        }

        foreach (var task in tasks.Skip(results.Count))
        {
            db.ChangeTracker.Clear();
            try
            {
                results.Add(await DoAsync(w, task, userId, actor, ct));
            }
            catch (AppException e)
            {
                results.Add(new LifecycleTaskResult(task.Type, "FAILED", e.Code));
            }

            await writer.RecordLifecycleProgressAsync(w.TenantId, run.Id, results, ct);
        }

        db.ChangeTracker.Clear();
        var status = results.Any(r => r.Status == "FAILED") ? "FAILED" : "COMPLETED";
        return await writer.FinishLifecycleRunAsync(w.TenantId, run.Id, status, results, actor, ct);
    }

    private async Task<LifecycleTaskResult> DoAsync(LifecycleWorkflow w, LifecycleTask task, Guid userId, Actor actor, CancellationToken ct)
    {
        var t = w.TenantId;
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId && u.TenantId == t && u.DeletedAt == null, ct);
        if (user is null)
        {
            return new LifecycleTaskResult(task.Type, "SKIPPED", "user_not_found");
        }

        switch (task.Type)
        {
            case LifecycleTasks.EnableAccount or LifecycleTasks.DisableAccount:
            {
                var enable = task.Type == LifecycleTasks.EnableAccount;
                if ((user.Status == UserStatus.Active) == enable)
                {
                    return new LifecycleTaskResult(task.Type, "SKIPPED", enable ? "already_enabled" : "already_disabled");
                }

                await writer.SetUserEnabledAsync(t, userId, enable, "policy", actor, ct);
                return Done(task);
            }

            case LifecycleTasks.AddToGroups:
            {
                var current = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == userId && m.DeletedAt == null).Select(m => m.GroupId).ToListAsync(ct);
                string? failed = null;
                foreach (var g in task.GroupIds ?? [])
                {
                    if (current.Contains(g))
                    {
                        continue;
                    }

                    // A group that became privileged since the workflow was saved is left out, never forced (as for sign-up, D113).
                    if (await privileged.IsPrivilegedAsync(t, g, ct))
                    {
                        failed ??= "lifecycle_group_privileged";
                        continue;
                    }

                    try
                    {
                        await writer.AddMemberAsync(t, g, userId, null, actor, ct);
                    }
                    catch (AppException e)
                    {
                        failed ??= e.Code;
                        db.ChangeTracker.Clear();
                    }
                }

                return failed is null ? Done(task) : new LifecycleTaskResult(task.Type, "FAILED", failed);
            }

            case LifecycleTasks.RemoveFromGroups:
            {
                // Only memberships BlueID manages: static groups of the organisation, not dynamic or synchronised ones.
                var groups = await (from m in db.GroupMembers.IgnoreQueryFilters()
                                    join g in db.Groups.IgnoreQueryFilters() on m.GroupId equals g.Id
                                    where m.MemberUserId == userId && m.DeletedAt == null && g.DeletedAt == null && g.TenantId == t &&
                                          g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local
                                    select g.Id).Distinct().ToListAsync(ct);
                foreach (var g in groups)
                {
                    await writer.RemoveMemberAsync(t, g, userId, actor, ct);
                }

                return groups.Count == 0 ? new LifecycleTaskResult(task.Type, "SKIPPED", "nothing_to_do") : Done(task);
            }

            case LifecycleTasks.AssignLicenses:
            {
                string? failed = null;
                foreach (var sku in task.Skus ?? [])
                {
                    try
                    {
                        await writer.AssignLicenseAsync(t, userId, null, sku, actor, ct, "lifecycle");
                    }
                    catch (AppException e) when (e.Code == "license_already_assigned")
                    {
                        db.ChangeTracker.Clear();
                    }
                    catch (AppException e)
                    {
                        failed ??= e.Code;
                        db.ChangeTracker.Clear();
                    }
                }

                return failed is null ? Done(task) : new LifecycleTaskResult(task.Type, "FAILED", failed);
            }

            case LifecycleTasks.RemoveLicenses:
            {
                var skus = await db.LicenseAssignments.IgnoreQueryFilters().Where(a => a.UserId == userId && a.TenantId == t && a.DeletedAt == null)
                    .Select(a => a.ProductSku).Distinct().ToListAsync(ct);
                foreach (var sku in skus)
                {
                    await writer.RemoveLicenseAsync(t, userId, null, sku, actor, ct);
                }

                return skus.Count == 0 ? new LifecycleTaskResult(task.Type, "SKIPPED", "nothing_to_do") : Done(task);
            }

            case LifecycleTasks.DeleteAccount:
                await writer.DeleteUserAsync(t, userId, actor, ct);
                return Done(task);

            case LifecycleTasks.SendWelcomeMail:
            {
                if (string.IsNullOrEmpty(user.Mail))
                {
                    return new LifecycleTaskResult(task.Type, "SKIPPED", "no_mail");
                }

                var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(x => x.Id == t, ct);
                await mail.EnqueueAsync(t, user.Id, "lifecycle_welcome", user.Mail, SecurityNotices.LanguageOf(user, tenant), new Dictionary<string, object?>
                {
                    ["name"] = user.DisplayName,
                    ["organisation"] = tenant.Name,
                    ["account"] = user.UserPrincipalName,
                    ["link"] = settings.Issuer + "/portal/",
                }, ct);
                return Done(task);
            }

            case LifecycleTasks.NotifyManager:
            {
                var manager = user.ManagerId is { } mid
                    ? await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == mid && u.TenantId == t && u.DeletedAt == null, ct)
                    : null;
                if (manager is null || string.IsNullOrEmpty(manager.Mail))
                {
                    return new LifecycleTaskResult(task.Type, "SKIPPED", "no_manager");
                }

                var tenant = await db.Tenants.IgnoreQueryFilters().AsNoTracking().FirstAsync(x => x.Id == t, ct);
                var date = w.Kind == LifecycleTasks.Joiner ? user.EmployeeHireDate : user.EmployeeLeaveDate;
                await mail.EnqueueAsync(t, manager.Id, w.Kind == LifecycleTasks.Joiner ? "lifecycle_manager_joiner" : "lifecycle_manager_leaver", manager.Mail,
                    SecurityNotices.LanguageOf(manager, tenant), new Dictionary<string, object?>
                    {
                        ["name"] = manager.DisplayName,
                        ["person"] = user.DisplayName,
                        ["account"] = user.UserPrincipalName,
                        ["date"] = date?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? "-",
                        ["organisation"] = tenant.Name,
                    }, ct);
                return Done(task);
            }

            default:
                return new LifecycleTaskResult(task.Type, "SKIPPED", "unknown_task");
        }
    }

    private static LifecycleTaskResult Done(LifecycleTask task) => new(task.Type, "DONE");

    /// <summary>Today in the tenant's time zone (a hire date is a calendar day where the organisation is).</summary>
    public DateOnly TodayIn(Tenant tenant)
    {
        var zone = TimeZoneInfo.TryFindSystemTimeZoneById(tenant.DefaultTimeZone, out var z) ? z : TimeZoneInfo.Utc;
        return DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(clock.GetUtcNow(), zone).DateTime);
    }
}

/// <summary>D115: runs due lifecycle workflows every hour (worker role).</summary>
public sealed class LifecycleWorkflowMonitor(IServiceScopeFactory scopes, TimeProvider clock, ILogger<LifecycleWorkflowMonitor> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<LifecycleWorkflows>().RunDueAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("LIFECYCLE_WORKFLOWS");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("LIFECYCLE_WORKFLOWS", e);
                log.LogError(e, "Lifecycle workflow run failed");
            }

            await Task.Delay(Interval, clock, stoppingToken);
        }
    }
}
