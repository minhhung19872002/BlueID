using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Access packages (docs/00 D104, docs/13 rows 18f, 3c, 10g).</summary>
[ApiController]
[Route("admin/v1/access-packages")]
public sealed class AdminAccessPackagesController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<AccessPackageDto>>> List(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListAccessPackages(), ct));

    [HttpPost]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessPackageDto>> Create([FromBody] SaveAccessPackage body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessPackageDto>> Update(Guid id, [FromBody] SaveAccessPackage body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteAccessPackage(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("{id:guid}/assignments")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<AccessPackageAssignmentDto>>> Assignments(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListAccessPackageAssignments(id), ct));

    [HttpPost("{id:guid}/assignments")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessPackageAssignmentDto>> Assign(Guid id, [FromBody] AssignBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AssignAccessPackage(id, body.UserId), ct));

    [HttpPost("assignments/{assignmentId:guid}/end")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> End(Guid assignmentId, CancellationToken ct)
    {
        await mediator.Send(new EndAccessPackageAssignment(assignmentId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record AssignBody(Guid UserId);
}
