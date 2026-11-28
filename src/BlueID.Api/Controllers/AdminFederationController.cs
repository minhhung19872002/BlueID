using BlueID.Application.Features.Federation;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>The tenant's own identity providers and which domains sign in through them (PROMPT 6.9).</summary>
[ApiController]
[Route("admin/v1/federation")]
public sealed class AdminFederationController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<FederationSetupDto>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetFederation(), ct));

    [HttpPost("providers")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<IdentityProviderDto>> Create([FromBody] SaveIdentityProvider body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("providers/{id:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<IdentityProviderDto>> Update(Guid id, [FromBody] SaveIdentityProvider body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("providers/{id:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteIdentityProvider(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPut("domains/{domainId:guid}")]
    [RequirePermission(Permissions.DomainsWrite)]
    public async Task<ApiResponse<object?>> SetDomain(Guid domainId, [FromBody] DomainBody body, CancellationToken ct)
    {
        await mediator.Send(new SetDomainFederation(domainId, body.ProviderId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record DomainBody(Guid? ProviderId);
}
