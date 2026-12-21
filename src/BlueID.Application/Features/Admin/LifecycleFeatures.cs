using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>Contract 1.42 (docs/00 D115, docs/13 row 18g): a lifecycle workflow.</summary>
public sealed record LifecycleWorkflowDto(Guid Id, string Name, string? Description, string Kind, bool Enabled, int OffsetDays, IReadOnlyList<Guid> OrgUnitIds,
    IReadOnlyList<LifecycleTask> Tasks, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, DateTimeOffset? LastRunAt);

/// <summary>One run: <paramref name="TriggerDate"/> null for a run started by hand.</summary>
public sealed record LifecycleRunDto(Guid Id, Guid WorkflowId, Guid UserId, string? UserPrincipalName, string? DisplayName, DateOnly? TriggerDate, bool OnDemand,
    string Status, IReadOnlyList<LifecycleTaskResult> Results, DateTimeOffset CreatedAt, DateTimeOffset? CompletedAt);

public sealed record ListLifecycleWorkflows : IRequest<IReadOnlyList<LifecycleWorkflowDto>>;
public sealed record SaveLifecycleWorkflow(Guid? Id, LifecycleWorkflowInput Input) : IRequest<LifecycleWorkflowDto>;
public sealed record DeleteLifecycleWorkflow(Guid Id) : IRequest<Unit>;
public sealed record ListLifecycleRuns(Guid WorkflowId, int? Top) : IRequest<IReadOnlyList<LifecycleRunDto>>;
public sealed record RunLifecycleWorkflow(Guid WorkflowId, Guid UserId) : IRequest<LifecycleRunDto>;

public sealed class LifecycleHandlers(IDirectoryWriter writer, LifecycleWorkflows runner, PrivilegedGroups privileged, BlueIdDbContext db, ICurrentUser me) :
    IRequestHandler<ListLifecycleWorkflows, IReadOnlyList<LifecycleWorkflowDto>>, IRequestHandler<SaveLifecycleWorkflow, LifecycleWorkflowDto>,
    IRequestHandler<DeleteLifecycleWorkflow, Unit>, IRequestHandler<ListLifecycleRuns, IReadOnlyList<LifecycleRunDto>>,
    IRequestHandler<RunLifecycleWorkflow, LifecycleRunDto>
{
    public async Task<IReadOnlyList<LifecycleWorkflowDto>> Handle(ListLifecycleWorkflows r, CancellationToken ct)
    {
        var rows = await db.LifecycleWorkflows.IgnoreQueryFilters().AsNoTracking().Where(w => w.TenantId == me.TenantId && w.DeletedAt == null)
            .OrderBy(w => w.Name).ToListAsync(ct);
        var ids = rows.Select(w => w.Id).ToList();
        var last = await db.LifecycleRuns.IgnoreQueryFilters().Where(x => ids.Contains(x.WorkflowId)).GroupBy(x => x.WorkflowId)
            .Select(g => new { g.Key, At = g.Max(x => x.CreatedAt) }).ToDictionaryAsync(x => x.Key, x => x.At, ct);
        return [.. rows.Select(w => Dto(w, last.TryGetValue(w.Id, out var at) ? at : null))];
    }

    public async Task<LifecycleWorkflowDto> Handle(SaveLifecycleWorkflow r, CancellationToken ct)
    {
        // A group that grants a product role or that a conditional access policy names is no place for a workflow to put people.
        var tasks = r.Input.Tasks ?? [];
        var errors = new List<FieldError>();
        for (var i = 0; i < tasks.Count; i++)
        {
            foreach (var g in tasks[i].GroupIds ?? [])
            {
                if (await privileged.IsPrivilegedAsync(me.TenantId, g, ct))
                {
                    errors.Add(new FieldError($"tasks[{i}].groupIds", "lifecycle_group_privileged"));
                    break;
                }
            }
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return Dto(await writer.SaveLifecycleWorkflowAsync(me.TenantId, r.Id, r.Input, me.Actor, ct), null);
    }

    public async Task<Unit> Handle(DeleteLifecycleWorkflow r, CancellationToken ct)
    {
        await writer.DeleteLifecycleWorkflowAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<LifecycleRunDto>> Handle(ListLifecycleRuns r, CancellationToken ct)
    {
        if (!await db.LifecycleWorkflows.IgnoreQueryFilters().AnyAsync(w => w.Id == r.WorkflowId && w.TenantId == me.TenantId, ct))
        {
            throw AppException.NotFound("lifecycle_workflow_not_found");
        }

        var top = Math.Clamp(r.Top ?? 100, 1, 500);
        var runs = await db.LifecycleRuns.IgnoreQueryFilters().AsNoTracking().Where(x => x.WorkflowId == r.WorkflowId && x.TenantId == me.TenantId)
            .OrderByDescending(x => x.CreatedAt).ThenByDescending(x => x.Id).Take(top).ToListAsync(ct);
        return await DtosAsync(runs, ct);
    }

    public async Task<LifecycleRunDto> Handle(RunLifecycleWorkflow r, CancellationToken ct) =>
        (await DtosAsync([await runner.RunNowAsync(me.TenantId, r.WorkflowId, r.UserId, ct)], ct))[0];

    private async Task<IReadOnlyList<LifecycleRunDto>> DtosAsync(IReadOnlyList<LifecycleRun> runs, CancellationToken ct)
    {
        var userIds = runs.Select(x => x.UserId).Distinct().ToList();
        var people = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => userIds.Contains(u.Id))
            .ToDictionaryAsync(u => u.Id, u => (u.UserPrincipalName, u.DisplayName), ct);
        return [.. runs.Select(x => new LifecycleRunDto(x.Id, x.WorkflowId, x.UserId, people.TryGetValue(x.UserId, out var p) ? p.UserPrincipalName : null,
            people.TryGetValue(x.UserId, out var q) ? q.DisplayName : null, x.TriggerDate, x.OnDemand, x.Status,
            JsonSerializer.Deserialize<List<LifecycleTaskResult>>(x.Results, LifecycleTasks.Json) ?? [], x.CreatedAt, x.CompletedAt))];
    }

    private static LifecycleWorkflowDto Dto(LifecycleWorkflow w, DateTimeOffset? lastRunAt) =>
        new(w.Id, w.Name, w.Description, w.Kind, w.Enabled, w.OffsetDays, w.OrgUnitIds, LifecycleTasks.Read(w.Tasks), w.CreatedAt, w.UpdatedAt, lastRunAt);
}
