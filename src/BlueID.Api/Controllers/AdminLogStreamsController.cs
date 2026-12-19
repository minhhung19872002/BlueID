using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Log streams to the organisation's SIEM (docs/00 D101, docs/13 row 13g).</summary>
[ApiController]
[Route("admin/v1/log-streams")]
public sealed class AdminLogStreamsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<LogStreamDto>>> List(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListLogStreams(), ct));

    [HttpPost]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<LogStreamDto>> Create([FromBody] SaveLogStream body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<LogStreamDto>> Update(Guid id, [FromBody] SaveLogStream body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteLogStream(id), ct);
        return ApiResponses.Ok<object?>(null);
    }
}
