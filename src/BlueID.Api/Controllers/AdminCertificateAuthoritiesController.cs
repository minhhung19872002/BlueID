using BlueID.Application.Features.Policies;
using BlueID.Application.Security;
using BlueID.Application.Web;
using MediatR;
using Microsoft.AspNetCore.Mvc;

namespace BlueID.Api.Controllers;

/// <summary>
/// Certificate authorities a tenant trusts for certificate-based sign-in (contract 1.42, docs/00 D117, docs/13 row 5i): public certificates only,
/// each with an optional revocation list address.
/// </summary>
[ApiController]
[Route("admin/v1/certificate-authorities")]
public sealed class AdminCertificateAuthoritiesController(ISender mediator) : ControllerBase
{
    /// <summary>Body of an update: the certificate itself never changes (remove and add another).</summary>
    public sealed record UpdateBody(string? Name, string? CrlUrl);

    [HttpGet]
    [RequirePermission(Permissions.PoliciesRead)]
    public async Task<ApiResponse<IReadOnlyList<CertificateAuthorityDto>>> List(CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new ListCertificateAuthorities(), ct));

    [HttpPost]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<CertificateAuthorityDto>> Add([FromBody] AddCertificateAuthority body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(body, ct));

    [HttpPut("{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<CertificateAuthorityDto>> Update(Guid id, [FromBody] UpdateBody body, CancellationToken ct) =>
        ApiResponses.Ok(await mediator.Send(new UpdateCertificateAuthority(id, body.Name, body.CrlUrl), ct));

    [HttpDelete("{id:guid}")]
    [RequirePermission(Permissions.PoliciesWrite)]
    public async Task<ApiResponse<object?>> Delete(Guid id, CancellationToken ct)
    {
        await mediator.Send(new DeleteCertificateAuthority(id), ct);
        return ApiResponses.Ok<object?>(null);
    }
}
