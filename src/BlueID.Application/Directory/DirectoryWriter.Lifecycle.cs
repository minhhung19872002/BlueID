using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>Contract 1.42 (docs/00 D115): one task of a lifecycle workflow.</summary>
public sealed record LifecycleTask(string Type, IReadOnlyList<Guid>? GroupIds = null, IReadOnlyList<string>? Skus = null);

/// <summary>Contract 1.42 (docs/00 D115): what an administrator sends for a lifecycle workflow (the whole of it).</summary>
public sealed record LifecycleWorkflowInput(string? Name, string? Description, string? Kind, bool Enabled, int OffsetDays, IReadOnlyList<Guid>? OrgUnitIds,
    IReadOnlyList<LifecycleTask>? Tasks);

/// <summary>The outcome of one task in a run.</summary>
public sealed record LifecycleTaskResult(string Type, string Status, string? Code = null);

public static class LifecycleTasks
{
    public const string Joiner = "JOINER";
    public const string Leaver = "LEAVER";
    public const string EnableAccount = "ENABLE_ACCOUNT";
    public const string AddToGroups = "ADD_TO_GROUPS";
    public const string AssignLicenses = "ASSIGN_LICENSES";
    public const string SendWelcomeMail = "SEND_WELCOME_MAIL";
    public const string NotifyManager = "NOTIFY_MANAGER";
    public const string DisableAccount = "DISABLE_ACCOUNT";
    public const string RemoveFromGroups = "REMOVE_FROM_GROUPS";
    public const string RemoveLicenses = "REMOVE_LICENSES";
    public const string DeleteAccount = "DELETE_ACCOUNT";

    /// <summary>Tasks each kind may use. None of them hands out a credential (D115: no access pass by mail).</summary>
    public static readonly IReadOnlyDictionary<string, string[]> ByKind = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        [Joiner] = [EnableAccount, AddToGroups, AssignLicenses, SendWelcomeMail, NotifyManager],
        [Leaver] = [DisableAccount, RemoveFromGroups, RemoveLicenses, NotifyManager, DeleteAccount],
    };

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static IReadOnlyList<LifecycleTask> Read(string json) => JsonSerializer.Deserialize<List<LifecycleTask>>(json, Json) ?? [];
}

public partial interface IDirectoryWriter
{
    /// <summary>Contract 1.42 (docs/00 D115): creates (<paramref name="id"/> null) or replaces a lifecycle workflow. Privileged groups are refused by the caller.</summary>
    Task<LifecycleWorkflow> SaveLifecycleWorkflowAsync(Guid tenantId, Guid? id, LifecycleWorkflowInput input, Actor actor, CancellationToken ct);

    Task DeleteLifecycleWorkflowAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>D115: claims a run (scheduled runs are unique per workflow, person and date); null when another pass already has it.</summary>
    Task<LifecycleRun?> StartLifecycleRunAsync(Guid tenantId, Guid workflowId, Guid userId, DateOnly? triggerDate, bool onDemand, CancellationToken ct);

    /// <summary>BUG-171: takes over a run that was interrupted (nothing recorded for an hour); null when another node was faster.</summary>
    Task<LifecycleRun?> ResumeLifecycleRunAsync(LifecycleRun run, CancellationToken ct);

    /// <summary>BUG-171: what the run did so far, so that a run taken over later goes on after it.</summary>
    Task RecordLifecycleProgressAsync(Guid tenantId, Guid runId, IReadOnlyList<LifecycleTaskResult> results, CancellationToken ct);

    /// <summary>D115: records what the run did, with an audit row naming the workflow and the person.</summary>
    Task<LifecycleRun> FinishLifecycleRunAsync(Guid tenantId, Guid runId, string status, IReadOnlyList<LifecycleTaskResult> results, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxLifecycleWorkflows = 50;
    public const int MaxLifecycleTasks = 10;

    public async Task<LifecycleWorkflow> SaveLifecycleWorkflowAsync(Guid tenantId, Guid? id, LifecycleWorkflowInput input, Actor actor, CancellationToken ct)
    {
        var errors = new List<FieldError>();
        var name = Identifiers.CleanText(input.Name ?? "");
        if (name.Length is 0 or > 100)
        {
            errors.Add(new FieldError("name", "lifecycle_workflow_invalid"));
        }

        var description = input.Description is null ? null : Identifiers.CleanText(input.Description) is { Length: > 0 } d ? d : null;
        if (description is { Length: > 500 })
        {
            errors.Add(new FieldError("description", "lifecycle_workflow_invalid"));
        }

        var kind = input.Kind ?? "";
        if (!LifecycleTasks.ByKind.TryGetValue(kind, out var allowed))
        {
            errors.Add(new FieldError("kind", "lifecycle_workflow_invalid"));
            allowed = [];
        }

        if (input.OffsetDays is < -60 or > 60)
        {
            errors.Add(new FieldError("offsetDays", "lifecycle_workflow_invalid"));
        }

        var units = (input.OrgUnitIds ?? []).Distinct().ToList();
        var knownUnits = await db.OrgUnits.IgnoreQueryFilters().Where(o => o.TenantId == tenantId && units.Contains(o.Id) && o.DeletedAt == null).Select(o => o.Id).ToListAsync(ct);
        for (var i = 0; i < (input.OrgUnitIds ?? []).Count; i++)
        {
            if (!knownUnits.Contains(input.OrgUnitIds![i]))
            {
                errors.Add(new FieldError($"orgUnitIds[{i}]", "lifecycle_workflow_invalid"));
            }
        }

        var tasks = input.Tasks ?? [];
        if (tasks.Count is 0 or > MaxLifecycleTasks || tasks.GroupBy(t => t.Type).Any(g => g.Count() > 1))
        {
            errors.Add(new FieldError("tasks", "lifecycle_task_invalid"));
        }

        var groupIds = tasks.SelectMany(t => t.GroupIds ?? []).Distinct().ToList();
        var staticGroups = await db.Groups.IgnoreQueryFilters()
            .Where(g => g.TenantId == tenantId && groupIds.Contains(g.Id) && g.DeletedAt == null && g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local)
            .Select(g => g.Id).ToListAsync(ct);
        var skuOwners = await licensing.SkuOwnersAsync(ct);
        var clean = new List<LifecycleTask>();
        for (var i = 0; i < tasks.Count; i++)
        {
            var t = tasks[i];
            if (!allowed.Contains(t.Type))
            {
                errors.Add(new FieldError($"tasks[{i}].type", "lifecycle_task_invalid"));
                continue;
            }

            // Deleting is the end: nothing may come after it.
            if (t.Type == LifecycleTasks.DeleteAccount && i != tasks.Count - 1)
            {
                errors.Add(new FieldError($"tasks[{i}].type", "lifecycle_task_invalid"));
            }

            IReadOnlyList<Guid>? groups = null;
            IReadOnlyList<string>? skus = null;
            if (t.Type == LifecycleTasks.AddToGroups)
            {
                groups = (t.GroupIds ?? []).Distinct().ToList();
                if (groups.Count is 0 or > 10 || groups.Any(g => !staticGroups.Contains(g)))
                {
                    errors.Add(new FieldError($"tasks[{i}].groupIds", "lifecycle_task_invalid"));
                }
            }
            else if (t.Type == LifecycleTasks.AssignLicenses)
            {
                skus = (t.Skus ?? []).Distinct(StringComparer.Ordinal).ToList();
                if (skus.Count is 0 or > 10 || skus.Any(s => !skuOwners.ContainsKey(s)))
                {
                    errors.Add(new FieldError($"tasks[{i}].skus", "lifecycle_task_invalid"));
                }
            }

            clean.Add(new LifecycleTask(t.Type, groups, skus));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            LifecycleWorkflow row;
            object? before = null;
            if (id is { } existing)
            {
                row = await db.LifecycleWorkflows.IgnoreQueryFilters().FirstOrDefaultAsync(w => w.Id == existing && w.TenantId == tenantId && w.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("lifecycle_workflow_not_found");
                before = new { row.Name, row.Kind, row.Enabled, row.OffsetDays, row.OrgUnitIds, Tasks = JsonDocument.Parse(row.Tasks).RootElement };
            }
            else
            {
                if (await db.LifecycleWorkflows.IgnoreQueryFilters().CountAsync(w => w.TenantId == tenantId && w.DeletedAt == null, ct) >= MaxLifecycleWorkflows)
                {
                    throw AppException.Unprocessable("lifecycle_workflows_too_many");
                }

                row = new LifecycleWorkflow { TenantId = tenantId };
                db.LifecycleWorkflows.Add(row);
            }

            row.Name = name;
            row.Description = description;
            row.Kind = kind;
            row.Enabled = input.Enabled;
            row.OffsetDays = input.OffsetDays;
            row.OrgUnitIds = units;
            row.Tasks = JsonSerializer.Serialize(clean, LifecycleTasks.Json);
            await SaveUniqueAsync(ct, ("ux_lifecycle_workflows_name", "lifecycle_workflow_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, id is null ? "lifecycle.workflow_created" : "lifecycle.workflow_changed", "lifecycle_workflow", row.Id, before,
                new { row.Name, row.Kind, row.Enabled, row.OffsetDays, row.OrgUnitIds, Tasks = clean }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteLifecycleWorkflowAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var row = await db.LifecycleWorkflows.IgnoreQueryFilters().FirstOrDefaultAsync(w => w.Id == id && w.TenantId == tenantId && w.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("lifecycle_workflow_not_found");
            // Runs stay as history of what was done to people.
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "lifecycle.workflow_deleted", "lifecycle_workflow", row.Id, new { row.Name, row.Kind }, null), ct);
            return true;
        }, ct);

    public async Task<LifecycleRun?> StartLifecycleRunAsync(Guid tenantId, Guid workflowId, Guid userId, DateOnly? triggerDate, bool onDemand, CancellationToken ct)
    {
        try
        {
            return await InTransactionAsync(async () =>
            {
                var run = new LifecycleRun { TenantId = tenantId, WorkflowId = workflowId, UserId = userId, TriggerDate = triggerDate, OnDemand = onDemand };
                db.LifecycleRuns.Add(run);
                await SaveUniqueAsync(ct, ("ux_lifecycle_runs_scheduled", "lifecycle_run_exists"));
                return run;
            }, ct);
        }
        catch (AppException e) when (e.Code == "lifecycle_run_exists")
        {
            return null;
        }
    }

    public async Task<LifecycleRun?> ResumeLifecycleRunAsync(LifecycleRun run, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        return await db.LifecycleRuns.IgnoreQueryFilters().Where(r => r.Id == run.Id && r.TenantId == run.TenantId && r.Status == "RUNNING" && r.UpdatedAt == run.UpdatedAt)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.UpdatedAt, now), ct) == 1 ? run : null;
    }

    public async Task RecordLifecycleProgressAsync(Guid tenantId, Guid runId, IReadOnlyList<LifecycleTaskResult> results, CancellationToken ct)
    {
        var (now, json) = (clock.GetUtcNow(), JsonSerializer.Serialize(results, LifecycleTasks.Json));
        await db.LifecycleRuns.IgnoreQueryFilters().Where(r => r.Id == runId && r.TenantId == tenantId && r.Status == "RUNNING")
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.Results, json).SetProperty(r => r.UpdatedAt, now), ct);
    }

    public async Task<LifecycleRun> FinishLifecycleRunAsync(Guid tenantId, Guid runId, string status, IReadOnlyList<LifecycleTaskResult> results, Actor actor,
        CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var run = await db.LifecycleRuns.IgnoreQueryFilters().FirstAsync(r => r.Id == runId && r.TenantId == tenantId, ct);
            run.Status = status;
            run.Results = JsonSerializer.Serialize(results, LifecycleTasks.Json);
            run.CompletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "lifecycle.run_completed", "user", run.UserId, null,
                new { run.WorkflowId, run.Status, run.TriggerDate, run.OnDemand, results }), ct);
            return run;
        }, ct);
}
