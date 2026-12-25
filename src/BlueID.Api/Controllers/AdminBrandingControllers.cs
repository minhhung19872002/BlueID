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

    /// <summary>Contract 1.51 (B-43): the logo for dark backgrounds; without one, the logo is used everywhere.</summary>
    [HttpPut("logo-dark")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    [RequestSizeLimit(512 * 1024)]
    public async Task<ApiResponse<TenantBranding>> SetDarkLogo([FromBody] LogoBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetLogo(body.Png ?? "", true), ct));

    [HttpDelete("logo-dark")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<TenantBranding>> RemoveDarkLogo(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new SetLogo(null, true), ct));

    /// <summary>Contract 1.51 (B-43): themes for the people of some groups (at most five), in the order that decides.</summary>
    [HttpGet("themes")]
    [RequirePermission(Permissions.UsersRead)]
    public async Task<ApiResponse<IReadOnlyList<ThemeDto>>> Themes(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListThemes(), ct));

    [HttpPost("themes")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ActionResult<ApiResponse<ThemeDto>>> AddTheme([FromBody] ThemeBody body, CancellationToken ct) =>
        StatusCode(201, ApiResponses.Ok(await mediator.Send(new SaveTheme(null, body.Name, body.AccentColor, body.GroupIds), ct)));

    [HttpPut("themes/{id:guid}")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<ThemeDto>> SetTheme(Guid id, [FromBody] ThemeBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SaveTheme(id, body.Name, body.AccentColor, body.GroupIds), ct));

    [HttpDelete("themes/{id:guid}")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<object?>> RemoveTheme(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteTheme(id), ct);
        return ApiResponses.Ok<object?>(null);
    }

    /// <summary>Every theme's id, first to last: someone in groups of several themes gets the first.</summary>
    [HttpPut("themes/order")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<IReadOnlyList<ThemeDto>>> Order([FromBody] ThemeOrderBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new OrderThemes(body.Ids), ct));

    [HttpPut("themes/{id:guid}/logo")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    [RequestSizeLimit(512 * 1024)]
    public async Task<ApiResponse<ThemeDto>> SetThemeLogo(Guid id, [FromBody] LogoBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetThemeLogo(id, body.Png ?? "", false), ct));

    [HttpDelete("themes/{id:guid}/logo")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<ThemeDto>> RemoveThemeLogo(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new SetThemeLogo(id, null, false), ct));

    [HttpPut("themes/{id:guid}/logo-dark")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    [RequestSizeLimit(512 * 1024)]
    public async Task<ApiResponse<ThemeDto>> SetThemeDarkLogo(Guid id, [FromBody] LogoBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new SetThemeLogo(id, body.Png ?? "", true), ct));

    [HttpDelete("themes/{id:guid}/logo-dark")]
    [RequirePermission(Permissions.TenantSettingsWrite)]
    public async Task<ApiResponse<ThemeDto>> RemoveThemeDarkLogo(Guid id, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new SetThemeLogo(id, null, true), ct));

    public sealed record ThemeBody(string? Name, string? AccentColor, IReadOnlyList<Guid>? GroupIds);

    public sealed record ThemeOrderBody(IReadOnlyList<Guid>? Ids);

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

/// <summary>Platform operators (PROMPT 6.8): products, health of event and mail delivery, signing keys.</summary>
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

    /// <summary>Contract 1.65 (docs/00 D144): whether BlueID's own mail (reset links, codes, invitations, notices) leaves the server.</summary>
    [HttpGet("mail-health")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<MailHealthDto>> MailHealth(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetMailHealth(), ct));

    /// <summary>Contract 1.71 (docs/00 D153): when the database was last backed up.</summary>
    [HttpGet("backup-health")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<BackupHealthDto>> BackupHealth(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetBackupHealth(), ct));

    /// <summary>Contract 1.74 (docs/00 D156): whether background work (mail, events, clean-up, reminders) is being done.</summary>
    [HttpGet("background-health")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<BackgroundHealthDto>> BackgroundHealth(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetBackgroundHealth(), ct));

    /// <summary>Contract 1.76 (docs/00 D158): the space left on the server's disk.</summary>
    [HttpGet("disk-health")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<DiskHealthDto>> DiskHealth(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetDiskHealth(), ct));

    /// <summary>Contract 1.77 (docs/00 D159): whether the audit log still matches its hash chain.</summary>
    [HttpGet("audit-health")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<AuditHealthDto>> AuditHealth(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new GetAuditHealth(), ct));

    [HttpPost("audit-health/acknowledge")]
    [RequirePermission(Permissions.PlatformKeysWrite)]
    public async Task<ApiResponse<AuditHealthDto>> AcknowledgeAuditBreaks(AcknowledgeAuditBreaks body, CancellationToken ct) => ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpGet("signing-keys")]
    [RequirePermission(Permissions.PlatformTenantsRead)]
    public async Task<ApiResponse<IReadOnlyList<SigningKeyDto>>> Keys(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListSigningKeys(), ct));

    [HttpPost("signing-keys/{algorithm}/rotate")]
    [RequirePermission(Permissions.PlatformKeysWrite)]
    public async Task<ApiResponse<IReadOnlyList<SigningKeyDto>>> Rotate(string algorithm, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new RotateSigningKey(algorithm), ct));
}
