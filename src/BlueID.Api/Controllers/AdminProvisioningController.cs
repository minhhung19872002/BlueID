using BlueID.Application.Features.Provisioning;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Who may push people and groups into the tenant (SCIM tokens, BlueID Connect agents), PROMPT 6.10.</summary>
[ApiController]
[Route("admin/v1/provisioning")]
public sealed class AdminProvisioningController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<ProvisioningSetupDto>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetProvisioning(), ct));

    [HttpPost("clients")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<ProvisioningTokenDto?>> Create([FromBody] CreateProvisioningClient body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPatch("clients/{id:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<ProvisioningClientDto>> Update(Guid id, [FromBody] UpdateProvisioningClient body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpPost("clients/{id:guid}/token")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<ProvisioningTokenDto>> Rotate(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new RotateProvisioningToken(id), ct));

    [HttpDelete("clients/{id:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteProvisioningClient(id), ct);
        return ApiResponses.Ok<object?>(null);
    }
}
