using BlueID.Application.Directory;
using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// Lifecycle workflows (contract 1.42, docs/00 D115, docs/13 row 18g): joiner and leaver tasks that run on people's hire and leave dates,
/// their runs, and running one now for a person.
/// </summary>
[ApiController]
[Route("admin/v1/lifecycle-workflows")]
public sealed class AdminLifecycleController(ISender mediator) : ControllerBase
{
    /// <summary>Body of a run started by hand.</summary>
    public sealed record RunBody(Guid UserId);

    [HttpGet]
    [RequirePermission(Permissions.LifecycleRead)]
    public async Task<ApiResponse<IReadOnlyList<LifecycleWorkflowDto>>> List(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListLifecycleWorkflows(), ct));

    [HttpPost]
    [RequirePermission(Permissions.LifecycleWrite)]
    public async Task<ApiResponse<LifecycleWorkflowDto>> Create([FromBody] LifecycleWorkflowInput body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveLifecycleWorkflow(null, body), ct));

    [HttpPut("{id:guid}")]
    [RequirePermission(Permissions.LifecycleWrite)]
    public async Task<ApiResponse<LifecycleWorkflowDto>> Update(Guid id, [FromBody] LifecycleWorkflowInput body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveLifecycleWorkflow(id, body), ct));

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.LifecycleWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteLifecycleWorkflow(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("{id:guid}/runs")]
    [RequirePermission(Permissions.LifecycleRead)]
    public async Task<ApiResponse<IReadOnlyList<LifecycleRunDto>>> Runs(Guid id, [FromQuery] int? top, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListLifecycleRuns(id, top), ct));

    /// <summary>Runs the workflow now for one member, whatever their dates.</summary>
    [HttpPost("{id:guid}/run")]
    [RequirePermission(Permissions.LifecycleWrite)]
    public async Task<ApiResponse<LifecycleRunDto>> Run(Guid id, [FromBody] RunBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RunLifecycleWorkflow(id, body.UserId), ct));
}
