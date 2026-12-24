using BlueID.Application.Apps;
using BlueID.Application.Features.Apps;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Third-party applications signing in with BlueID (SAML IdP, OIDC), their assignments and SCIM push (PROMPT 6.11).</summary>
[ApiController]
[Route("admin/v1/enterprise-apps")]
public sealed class AdminEnterpriseAppsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<EnterpriseAppsDto>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetEnterpriseApps(), ct));

    [HttpPost("saml")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<SamlAppDto>> CreateSaml([FromBody] SaveSamlApp body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = null }, ct));

    [HttpPut("saml/{id:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<SamlAppDto>> UpdateSaml(Guid id, [FromBody] SaveSamlApp body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body with { Id = id }, ct));

    [HttpDelete("saml/{id:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> DeleteSaml(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteSamlApp(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record RequiredBody(bool Required);

    [HttpPut("oidc/{id:guid}/assignment-required")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> AssignmentRequired(Guid id, [FromBody] RequiredBody body, CancellationToken ct)
    {
        await mediator.Send(new SetOidcAssignmentRequired(id, body.Required), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("{appId:guid}/assignments")]
    [RequirePermission(Permissions.AppsRead)]
    public async Task<ApiResponse<IReadOnlyList<AssignmentDto>>> Assignments(Guid appId, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListAssignments(appId), ct));

    public sealed record AssignBody(Guid? UserId, Guid? GroupId);

    [HttpPost("{appId:guid}/assignments")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<AssignmentDto>> Assign(Guid appId, [FromBody] AssignBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new AddAssignment(appId, body.UserId, body.GroupId), ct));

    [HttpDelete("assignments/{id:guid}")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> Unassign(Guid id, CancellationToken ct)
    {
        await mediator.Send(new RemoveAssignment(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record OutboundBody(string TargetUrl, string? Token, bool Enabled, IReadOnlyList<OutboundAttribute>? Attributes = null, bool? PushGroups = null);

    [HttpPut("{appId:guid}/provisioning")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> SaveProvisioning(Guid appId, [FromBody] OutboundBody body, CancellationToken ct)
    {
        await mediator.Send(new SaveOutbound(appId, body.TargetUrl, body.Token, body.Enabled, body.Attributes, body.PushGroups), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpDelete("{appId:guid}/provisioning")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> DeleteProvisioning(Guid appId, CancellationToken ct)
    {
        await mediator.Send(new DeleteOutbound(appId), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpPost("saml-certificate/rotate")]
    [RequirePermission(Permissions.AppsWrite)]
    public async Task<ApiResponse<object?>> Rotate(CancellationToken ct)
    {
        await mediator.Send(new RotateSamlCertificate(), ct);
        return ApiResponses.Ok<object?>(null);
    }
}
