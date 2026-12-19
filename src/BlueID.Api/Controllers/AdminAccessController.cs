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

    /// <summary>docs/00 D99: risky users (live ones; <c>all=true</c> adds dismissed and remediated).</summary>
    [HttpGet("risky-users")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<RiskyUserDto>>> RiskyUsers([FromQuery] bool all, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListRiskyUsers(all), ct));

    [HttpPost("risky-users/{userId:guid}/confirm-compromised")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> ConfirmCompromised(Guid userId, CancellationToken ct)
    {
        await mediator.Send(new ConfirmUserCompromised(userId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("risky-users/{userId:guid}/dismiss")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> DismissRisk(Guid userId, CancellationToken ct)
    {
        await mediator.Send(new DismissUserRisk(userId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>docs/00 D98: custom authentication strengths (method combinations a policy can require).</summary>
    [HttpGet("authentication-strengths")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<AuthenticationStrengthsDto>> Strengths(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListAuthenticationStrengths(), ct));

    [HttpPost("authentication-strengths")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AuthenticationStrengthDto>> CreateStrength([FromBody] SaveAuthenticationStrength body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("authentication-strengths/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<AuthenticationStrengthDto>> UpdateStrength(Guid id, [FromBody] SaveAuthenticationStrength body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("authentication-strengths/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> DeleteStrength(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteAuthenticationStrength(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>docs/00 D96: terms of use (a changed text is a new version; everyone accepts again).</summary>
    [HttpGet("terms")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<TermsOfUseDto>>> Terms(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListTermsOfUse(), ct));

    [HttpPost("terms")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<TermsOfUseDto>> CreateTerms([FromBody] SaveTermsOfUse body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("terms/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<TermsOfUseDto>> UpdateTerms(Guid id, [FromBody] SaveTermsOfUse body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("terms/{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> DeleteTerms(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteTermsOfUse(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("terms/{id:guid}/acceptances")]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<TermsAcceptanceDto>>> TermsAcceptances(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListTermsAcceptances(id), ct));

    [HttpPost("what-if")]
    [ReadOnlyPost]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<AccessDecision>> WhatIf([FromBody] WhatIf body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));
}
