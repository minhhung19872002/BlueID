using BlueID.Application.Access;
using BlueID.Application.Features.Access;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Conditional access of the administrator's tenant: policies, named locations, emergency accounts, what-if (PROMPT 6.6).</summary>
[ApiController]
[Route("admin/v1/access")]
public sealed class AdminAccessController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<AccessSetupDto>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetAccessSetup(), ct));

    [HttpPost("policies")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessPolicyDto>> Create([FromBody] SaveAccessPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("policies/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AccessPolicyDto>> Update(Guid id, [FromBody] SaveAccessPolicy body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("policies/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteAccessPolicy(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("locations")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<NamedLocationDto>> CreateLocation([FromBody] SaveNamedLocation body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("locations/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<NamedLocationDto>> UpdateLocation(Guid id, [FromBody] SaveNamedLocation body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("locations/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> DeleteLocation(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteNamedLocation(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPut("emergency-accounts")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> Emergency([FromBody] SetEmergencyAccounts body, CancellationToken ct)
    {
        await mediator.Send(body, ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("what-if")]
    [ReadOnlyPost]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<AccessDecision>> WhatIf([FromBody] WhatIf body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));
}
