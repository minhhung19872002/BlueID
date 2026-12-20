using BlueID.Application.Features.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Extension attributes of the organisation's people (contract 1.41, docs/00 D107, docs/13 row 7l). Values: <c>extensions</c> of the user.</summary>
[ApiController]
[Route("admin/v1/extension-attributes")]
public sealed class AdminExtensionAttributesController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<ExtensionAttributeDto>>> List(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListExtensionAttributes(), ct));

    [HttpPost]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<ExtensionAttributeDto>> Create([FromBody] CreateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveExtensionAttribute(null, body.Name, body.DisplayName, body.Type, body.Description), ct));

    [HttpPut("{name}")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<ExtensionAttributeDto>> Update(string name, [FromBody] UpdateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveExtensionAttribute(name, name, body.DisplayName, "", body.Description), ct));

    [HttpDelete("{name}")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<object?>> Delete(string name, CancellationToken ct)
    {
        await mediator.Send(new DeleteExtensionAttribute(name), ct);
        return ApiResponses.Ok<object?>(null);
    }

    public sealed record CreateBody(string Name, string DisplayName, string Type, string? Description);

    public sealed record UpdateBody(string DisplayName, string? Description);
}
