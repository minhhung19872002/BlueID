using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Policies;

/// <summary>
/// Contract 1.42 (docs/00 D117, docs/13 row 5i): a certificate authority the tenant trusts. <c>crl</c>: state of its revocation list
/// (NONE = no address, so no revocation check; CURRENT = a list valid until <c>crlNextUpdate</c>; PENDING = not fetched yet or out of date —
/// sign-ins through this CA are refused until a current list arrives).
/// </summary>
public sealed record CertificateAuthorityDto(Guid Id, string Name, string Subject, string Thumbprint, bool IsRoot, DateTimeOffset NotAfter, string? CrlUrl,
    string Crl, DateTimeOffset? CrlNextUpdate, DateTimeOffset CreatedAt, bool ForDevices);

/// <summary>Whether this BlueID offers certificate sign-in at all (<c>available</c>: the operator configured the certauth host) and the tenant's policy.</summary>
public sealed record CertificateAuthPolicyDto(bool Available, bool Enabled, string UserBinding, bool MultiFactor, bool CheckDevices);

public sealed record ListCertificateAuthorities : IRequest<IReadOnlyList<CertificateAuthorityDto>>;
public sealed record AddCertificateAuthority(string? Name, string? Certificate, string? CrlUrl, bool ForDevices = false) : IRequest<CertificateAuthorityDto>;
public sealed record UpdateCertificateAuthority(Guid Id, string? Name, string? CrlUrl) : IRequest<CertificateAuthorityDto>;
public sealed record DeleteCertificateAuthority(Guid Id) : IRequest<Unit>;
public sealed record GetCertificateAuthPolicy : IRequest<CertificateAuthPolicyDto>;
public sealed record SetCertificateAuthPolicy(bool Enabled, string? UserBinding, bool MultiFactor, bool? CheckDevices = null) : IRequest<CertificateAuthPolicyDto>;

public sealed class CertificateAuthHandlers(IDirectoryWriter writer, CertificateSignIn certificates, BlueIdDbContext db, ICurrentUser me, TimeProvider clock) :
    IRequestHandler<ListCertificateAuthorities, IReadOnlyList<CertificateAuthorityDto>>, IRequestHandler<AddCertificateAuthority, CertificateAuthorityDto>,
    IRequestHandler<UpdateCertificateAuthority, CertificateAuthorityDto>, IRequestHandler<DeleteCertificateAuthority, Unit>,
    IRequestHandler<GetCertificateAuthPolicy, CertificateAuthPolicyDto>, IRequestHandler<SetCertificateAuthPolicy, CertificateAuthPolicyDto>
{
    public async Task<IReadOnlyList<CertificateAuthorityDto>> Handle(ListCertificateAuthorities r, CancellationToken ct) =>
        [.. (await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking().Where(c => c.TenantId == me.TenantId && c.DeletedAt == null)
            .OrderByDescending(c => c.IsRoot).ThenBy(c => c.Name).ToListAsync(ct)).Select(Dto)];

    public async Task<CertificateAuthorityDto> Handle(AddCertificateAuthority r, CancellationToken ct) =>
        Dto(await writer.AddCertificateAuthorityAsync(me.TenantId, r.Name, r.Certificate, r.CrlUrl, me.Actor, ct, r.ForDevices));

    public async Task<CertificateAuthorityDto> Handle(UpdateCertificateAuthority r, CancellationToken ct) =>
        Dto(await writer.UpdateCertificateAuthorityAsync(me.TenantId, r.Id, r.Name, r.CrlUrl, me.Actor, ct));

    public async Task<Unit> Handle(DeleteCertificateAuthority r, CancellationToken ct)
    {
        await writer.DeleteCertificateAuthorityAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<CertificateAuthPolicyDto> Handle(GetCertificateAuthPolicy r, CancellationToken ct)
    {
        var p = await db.CertificateAuthPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.TenantId == me.TenantId && x.DeletedAt == null, ct);
        return new CertificateAuthPolicyDto(certificates.Configured, p?.Enabled ?? false, p?.UserBinding ?? "UPN", p?.MultiFactor ?? false, p?.CheckDevices ?? false);
    }

    public async Task<CertificateAuthPolicyDto> Handle(SetCertificateAuthPolicy r, CancellationToken ct)
    {
        var p = await writer.SetCertificateAuthPolicyAsync(me.TenantId, r.Enabled, r.UserBinding, r.MultiFactor, me.Actor, ct, r.CheckDevices);
        return new CertificateAuthPolicyDto(certificates.Configured, p.Enabled, p.UserBinding, p.MultiFactor, p.CheckDevices);
    }

    private CertificateAuthorityDto Dto(CertificateAuthority c) => new(c.Id, c.Name, c.Subject, c.Thumbprint, c.IsRoot, c.NotAfter, c.CrlUrl,
        c.CrlUrl is null ? "NONE" : c.CrlNextUpdate is { } next && next > clock.GetUtcNow() ? "CURRENT" : "PENDING", c.CrlNextUpdate, c.CreatedAt, c.ForDevices);
}
