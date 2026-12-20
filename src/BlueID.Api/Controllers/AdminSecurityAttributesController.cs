using System.Text.Json;
using BlueID.Application.Features.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// Custom security attributes (contract 1.41, docs/00 D110, docs/13 row 7k): definitions and people's values, only for ATTRIBUTE_ASSIGNMENT_ADMIN /
/// ATTRIBUTE_ASSIGNMENT_READER — the global administrator has neither permission, only the right to assign those roles.
/// </summary>
[ApiController]
[Route("admin/v1")]
public sealed class AdminSecurityAttributesController(ISender mediator) : ControllerBase
{
    [HttpGet("security-attributes")]
    [RequirePermission(Permissions.SecurityAttributesRead)]
    public async Task<ApiResponse<IReadOnlyList<ExtensionAttributeDto>>> List(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListExtensionAttributes(true), ct));

    [HttpPost("security-attributes")]
    [RequirePermission(Permissions.SecurityAttributesWrite)]
    public async Task<ApiResponse<ExtensionAttributeDto>> Create([FromBody] AdminExtensionAttributesController.CreateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveExtensionAttribute(null, body.Name, body.DisplayName, body.Type, body.Description, true), ct));

    [HttpPut("security-attributes/{name}")]
    [RequirePermission(Permissions.SecurityAttributesWrite)]
    public async Task<ApiResponse<ExtensionAttributeDto>> Update(string name, [FromBody] AdminExtensionAttributesController.UpdateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveExtensionAttribute(name, name, body.DisplayName, "", body.Description, true), ct));

    [HttpDelete("security-attributes/{name}")]
    [RequirePermission(Permissions.SecurityAttributesWrite)]
    public async Task<ApiResponse<object?>> Delete(string name, CancellationToken ct)
    {
        await mediator.Send(new DeleteExtensionAttribute(name, true), ct);
        return ApiResponses.Ok<object?>(null);
    }

    [HttpGet("users/{id:guid}/security-attributes")]
    [RequirePermission(Permissions.SecurityAttributesRead)]
    public async Task<ApiResponse<IReadOnlyDictionary<string, JsonElement>>> Values(Guid id, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new GetSecurityAttributeValues(id), ct));

    /// <summary>Sets values (name → value; null removes; names left out are kept).</summary>
    [HttpPatch("users/{id:guid}/security-attributes")]
    [RequirePermission(Permissions.SecurityAttributesWrite)]
    public async Task<ApiResponse<IReadOnlyDictionary<string, JsonElement>>> SetValues(Guid id, [FromBody] Dictionary<string, JsonElement>? body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetSecurityAttributeValues(id, body), ct));
}
