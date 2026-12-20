using BlueID.Application.Features.Admin;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// Contract 1.41 (docs/00 D105, docs/13 row 9h): applications the signed-in person owns. Each action first checks the ownership now
/// (<see cref="EnsureMyOwnedApp"/>), then sends the same command administrators use, so the rules and the audit are the same.
/// </summary>
[ApiController]
[Route("me/v1/owned-applications")]
[SelfGuarded("acts only on applications the signed-in person owns; EnsureMyOwnedApp checks that on every call")]
public sealed class MeOwnedAppsController(ISender mediator) : ControllerBase
{
    [HttpGet]
    public async Task<ApiResponse<IReadOnlyList<TenantAppDto>>> List(CancellationToken ct) => ApiResponses.Ok(await mediator.Send(new ListMyOwnedApps(), ct));

    [HttpPost("{id:guid}/secret")]
    public async Task<ApiResponse<RegisteredApp>> Rotate(Guid id, [FromBody] AdminAppsController.SecretBody body, CancellationToken ct)
    {
        await mediator.Send(new EnsureMyOwnedApp(id), ct);
        return ApiResponses.Ok(await mediator.Send(new RotateAppSecret(id, body.SecretDays, body.KeepPreviousDays), ct));
    }

    [HttpDelete("{id:guid}/secret/previous")]
    public async Task<ApiResponse<TenantAppDto>> EndPreviousSecret(Guid id, CancellationToken ct)
    {
        await mediator.Send(new EnsureMyOwnedApp(id), ct);
        return ApiResponses.Ok(await mediator.Send(new EndPreviousAppSecret(id), ct));
    }

    [HttpPut("{id:guid}/home-page")]
    public async Task<ApiResponse<TenantAppDto>> SetHomePage(Guid id, [FromBody] AdminAppsController.HomePageBody body, CancellationToken ct)
    {
        await mediator.Send(new EnsureMyOwnedApp(id), ct);
        return ApiResponses.Ok(await mediator.Send(new SetAppHomePage(id, body.HomePageUrl), ct));
    }

    [HttpPut("{id:guid}/redirect-uris")]
    public async Task<ApiResponse<TenantAppDto>> SetRedirects(Guid id, [FromBody] AdminAppsController.RedirectsBody body, CancellationToken ct)
    {
        await mediator.Send(new EnsureMyOwnedApp(id), ct);
        return ApiResponses.Ok(await mediator.Send(new SetAppRedirectUris(id, body.RedirectUris, body.PostLogoutRedirectUris), ct));
    }

    [HttpPost("{id:guid}/certificates")]
    public async Task<ApiResponse<TenantAppDto>> AddCertificate(Guid id, [FromBody] AdminAppsController.AppCertificateBody body, CancellationToken ct)
    {
        await mediator.Send(new EnsureMyOwnedApp(id), ct);
        return ApiResponses.Ok(await mediator.Send(new AddAppCertificate(id, body.Certificate), ct));
    }

    [HttpDelete("{id:guid}/certificates/{certificateId:guid}")]
    public async Task<ApiResponse<TenantAppDto>> RemoveCertificate(Guid id, Guid certificateId, CancellationToken ct)
    {
        await mediator.Send(new EnsureMyOwnedApp(id), ct);
        return ApiResponses.Ok(await mediator.Send(new RemoveAppCertificate(id, certificateId), ct));
    }
}
