using BlueID.Application.Directory;
using BlueID.Application.Features.Admin;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>Branding of the administrator's tenant: sign-in page name, message, accent colour, logo (PROMPT 6.8).</summary>
[ApiController]
[Route("admin/v1/branding")]
public sealed class AdminBrandingController(ISender mediator) : ControllerBase
{
    [HttpGet]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<TenantBranding>> Get(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetBranding(), ct));

    [HttpPut]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<TenantBranding>> Set([FromBody] SetBranding body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPut("logo")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    [RequestSizeLimit(512 * 1024)]
    public async Task<ApiResponse<TenantBranding>> SetLogo([FromBody] LogoBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetLogo(body.Png ?? ""), ct));

    [HttpDelete("logo")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<TenantBranding>> RemoveLogo(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new SetLogo(null), ct));

    public sealed record LogoBody(string? Png);

    /// <summary>The sign-in pages' background picture (PNG or JPEG, ≤ 1 MB).</summary>
    [HttpPut("background")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    [RequestSizeLimit(1536 * 1024)]
    public async Task<ApiResponse<TenantBranding>> SetBackground([FromBody] BackgroundBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetBackground(body.Image ?? ""), ct));

    [HttpDelete("background")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<TenantBranding>> RemoveBackground(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new SetBackground(null), ct));

    public sealed record BackgroundBody(string? Image);
}

/// <summary>Platform operators (PROMPT 6.8): products, health of event delivery, signing keys.</summary>
[ApiController]
[Route("admin/v1/platform")]
public sealed class PlatformOperationsController(ISender mediator) : ControllerBase
{
    [HttpGet("resources")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<PlatformResourceDto>>> Resources(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListPlatformResources(), ct));

    [HttpGet("event-health")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<EventHealthDto>>> EventHealth(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetEventHealth(), ct));

    [HttpGet("signing-keys")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<SigningKeyDto>>> Keys(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListSigningKeys(), ct));

    [HttpPost("signing-keys/{algorithm}/rotate")]
    [RequirePermission(Permissions.PlatformKeysWrite)]
    public async Task<ApiResponse<IReadOnlyList<SigningKeyDto>>> Rotate(string algorithm, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RotateSigningKey(algorithm), ct));
}
