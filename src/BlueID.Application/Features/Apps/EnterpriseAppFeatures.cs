using System.Text.Json;
using BlueID.Application.Apps;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;

namespace BlueID.Application.Features.Apps;

public sealed record SamlCertificateInfo(string Thumbprint, DateTimeOffset NotAfter, bool Active);

public sealed record IdpInfo(string EntityId, string SsoUrl, string MetadataUrl, IReadOnlyList<SamlCertificateInfo> Certificates);

public sealed record OutboundDto(string TargetUrl, bool Enabled, DateTimeOffset? LastRunAt, JsonElement? LastReport);

public sealed record SamlAppDto(Guid Id, string Name, string EntityId, string AcsUrl, string NameIdFormat, IReadOnlyList<SamlAttributeRule> Attributes,
    bool AssignmentRequired, bool Enabled, int Assignments, OutboundDto? Provisioning, string LaunchUrl);

public sealed record OidcAppDto(Guid Id, string Name, string ClientId, bool AssignmentRequired, int Assignments, OutboundDto? Provisioning);

public sealed record EnterpriseAppsDto(IdpInfo Idp, IReadOnlyList<SamlAppDto> Saml, IReadOnlyList<OidcAppDto> Oidc);

public sealed record AssignmentDto(Guid Id, Guid? UserId, string? UserPrincipalName, Guid? GroupId, string? GroupName);

public sealed record GetEnterpriseApps : IRequest<EnterpriseAppsDto>;

public sealed record SaveSamlApp(Guid? Id, string Name, string EntityId, string AcsUrl, string? NameIdFormat, IReadOnlyList<SamlAttributeRule>? Attributes,
    bool AssignmentRequired, bool Enabled) : IRequest<SamlAppDto>;

public sealed record DeleteSamlApp(Guid Id) : IRequest<Unit>;

public sealed record SetOidcAssignmentRequired(Guid Id, bool Required) : IRequest<Unit>;

public sealed record ListAssignments(Guid AppId) : IRequest<IReadOnlyList<AssignmentDto>>;

public sealed record AddAssignment(Guid AppId, Guid? UserId, Guid? GroupId) : IRequest<AssignmentDto>;

public sealed record RemoveAssignment(Guid Id) : IRequest<Unit>;

/// <summary>Token null keeps the stored one.</summary>
public sealed record SaveOutbound(Guid AppId, string TargetUrl, string? Token, bool Enabled) : IRequest<Unit>;

public sealed record DeleteOutbound(Guid AppId) : IRequest<Unit>;

public sealed record RotateSamlCertificate : IRequest<Unit>;

public sealed class EnterpriseAppHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, SamlCertificates certificates, MasterKey master,
    BidSettings settings, IHostEnvironment env)
    : IRequestHandler<GetEnterpriseApps, EnterpriseAppsDto>, IRequestHandler<SaveSamlApp, SamlAppDto>, IRequestHandler<DeleteSamlApp, Unit>,
      IRequestHandler<SetOidcAssignmentRequired, Unit>, IRequestHandler<ListAssignments, IReadOnlyList<AssignmentDto>>,
      IRequestHandler<AddAssignment, AssignmentDto>, IRequestHandler<RemoveAssignment, Unit>, IRequestHandler<SaveOutbound, Unit>,
      IRequestHandler<DeleteOutbound, Unit>, IRequestHandler<RotateSamlCertificate, Unit>
{
    public static readonly SamlAttributeRule[] DefaultAttributes =
        [new("email", "email"), new("givenName", "givenName"), new("surname", "familyName"), new("displayName", "displayName")];

    private string Issuer => settings.Issuer.TrimEnd('/');

    public static string IdpEntityId(string issuer, Guid tenantId) => $"{issuer.TrimEnd('/')}/saml/{tenantId}";

    public async Task<EnterpriseAppsDto> Handle(GetEnterpriseApps r, CancellationToken ct)
    {
        var published = await certificates.PublishedAsync(me.TenantId, ct);
        var idp = new IdpInfo(IdpEntityId(Issuer, me.TenantId), $"{Issuer}/saml/{me.TenantId}/sso", $"{Issuer}/saml/{me.TenantId}/metadata",
            published.Select((c, i) => new SamlCertificateInfo(c.Thumbprint, new DateTimeOffset(c.NotAfter.ToUniversalTime(), TimeSpan.Zero), i == 0)).ToList());
        var saml = await db.SamlApplications.AsNoTracking().Where(a => a.TenantId == me.TenantId).OrderBy(a => a.Name).ToListAsync(ct);
        var oidc = await db.ClientApplications.AsNoTracking().Where(a => a.TenantId == me.TenantId && !a.FirstParty).OrderBy(a => a.Name).ToListAsync(ct);
        var ids = saml.Select(a => a.Id).Concat(oidc.Select(a => a.Id)).ToList();
        var counts = await db.AppAssignments.AsNoTracking().Where(a => ids.Contains(a.AppId)).GroupBy(a => a.AppId).Select(g => new { g.Key, N = g.Count() })
            .ToDictionaryAsync(x => x.Key, x => x.N, ct);
        var outbound = await db.OutboundProvisionings.AsNoTracking().Where(o => ids.Contains(o.AppId)).ToDictionaryAsync(o => o.AppId, ct);
        OutboundDto? Out(Guid id) => outbound.TryGetValue(id, out var o)
            ? new OutboundDto(o.TargetUrl, o.Enabled, o.LastRunAt, o.LastReport is null ? null : JsonDocument.Parse(o.LastReport).RootElement.Clone())
            : null;
        return new EnterpriseAppsDto(idp,
            saml.Select(a => SamlDto(a, counts.GetValueOrDefault(a.Id), Out(a.Id))).ToList(),
            oidc.Select(a => new OidcAppDto(a.Id, a.Name, a.ClientId, a.AssignmentRequired, counts.GetValueOrDefault(a.Id), Out(a.Id))).ToList());
    }

    private SamlAppDto SamlDto(SamlApplication a, int assignments, OutboundDto? outbound) =>
        new(a.Id, a.Name, a.EntityId, a.AcsUrl, a.NameIdFormat == SamlNameIdFormat.Persistent ? "persistent" : "email",
            JsonSerializer.Deserialize<List<SamlAttributeRule>>(a.Attributes, JsonSerializerOptions.Web) ?? [], a.AssignmentRequired, a.Enabled, assignments, outbound,
            $"{Issuer}/saml/{a.TenantId}/apps/{a.Id}/start");

    public async Task<SamlAppDto> Handle(SaveSamlApp r, CancellationToken ct)
    {
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        var entityId = (r.EntityId ?? "").Trim();
        if (name.Length is 0 or > 200)
        {
            throw new ValidationFailedException([new FieldError("name", "saml_app_invalid")]);
        }

        if (entityId.Length is 0 or > 1024)
        {
            throw new ValidationFailedException([new FieldError("entityId", "saml_app_invalid")]);
        }

        if (!SafeUrl(r.AcsUrl))
        {
            throw new ValidationFailedException([new FieldError("acsUrl", "saml_app_invalid")]);
        }

        var format = r.NameIdFormat switch
        {
            null or "email" => SamlNameIdFormat.Email,
            "persistent" => SamlNameIdFormat.Persistent,
            _ => throw new ValidationFailedException([new FieldError("nameIdFormat", "saml_app_invalid")]),
        };
        var attributes = r.Attributes ?? DefaultAttributes;
        if (attributes.Count > 30 || attributes.Any(a => string.IsNullOrWhiteSpace(a.Name) || a.Name.Length > 200 || !SamlIdpMessages.AttributeSources.Contains(a.Value)))
        {
            throw new ValidationFailedException([new FieldError("attributes", "saml_app_invalid")]);
        }

        var row = await writer.SaveSamlApplicationAsync(me.TenantId, r.Id, name, entityId, r.AcsUrl.Trim(), format,
            JsonSerializer.Serialize(attributes, JsonSerializerOptions.Web), r.AssignmentRequired, r.Enabled, me.Actor, ct);
        return SamlDto(row, await db.AppAssignments.CountAsync(a => a.AppId == row.Id, ct), null);
    }

    public async Task<Unit> Handle(DeleteSamlApp r, CancellationToken ct)
    {
        await writer.DeleteSamlApplicationAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(SetOidcAssignmentRequired r, CancellationToken ct)
    {
        await writer.SetAssignmentRequiredAsync(me.TenantId, r.Id, r.Required, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<AssignmentDto>> Handle(ListAssignments r, CancellationToken ct) =>
        await (from a in db.AppAssignments.AsNoTracking()
               where a.AppId == r.AppId && a.TenantId == me.TenantId
               join u in db.Users on a.UserId equals u.Id into us
               from u in us.DefaultIfEmpty()
               join g in db.Groups on a.GroupId equals g.Id into gs
               from g in gs.DefaultIfEmpty()
               orderby a.CreatedAt
               select new AssignmentDto(a.Id, a.UserId, u == null ? null : u.UserPrincipalName, a.GroupId, g == null ? null : g.DisplayName)).ToListAsync(ct);

    public async Task<AssignmentDto> Handle(AddAssignment r, CancellationToken ct)
    {
        var row = await writer.AssignAppAsync(me.TenantId, r.AppId, r.UserId, r.GroupId, me.Actor, ct);
        return (await Handle(new ListAssignments(r.AppId), ct)).Single(a => a.Id == row.Id);
    }

    public async Task<Unit> Handle(RemoveAssignment r, CancellationToken ct)
    {
        await writer.UnassignAppAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(SaveOutbound r, CancellationToken ct)
    {
        if (!SafeUrl(r.TargetUrl))
        {
            throw new ValidationFailedException([new FieldError("targetUrl", "outbound_invalid")]);
        }

        var token = r.Token is { Length: > 0 } t ? master.Encrypt(OutboundScim.Purpose, System.Text.Encoding.UTF8.GetBytes(t)) : null;
        await writer.SaveOutboundProvisioningAsync(me.TenantId, r.AppId, r.TargetUrl.Trim().TrimEnd('/'), token, r.Enabled, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(DeleteOutbound r, CancellationToken ct)
    {
        await writer.DeleteOutboundProvisioningAsync(me.TenantId, r.AppId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RotateSamlCertificate r, CancellationToken ct)
    {
        await certificates.RotateAsync(me.TenantId, ct);
        return Unit.Value;
    }

    /// <summary>https; plain http only outside Production (test applications in dev).</summary>
    private bool SafeUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && !env.IsProduction())) &&
        string.IsNullOrEmpty(u.Fragment);
}

/// <summary>An application the signed-in person can open from the portal (IdP-initiated SAML).</summary>
public sealed record LaunchableAppDto(Guid Id, string Name, string LaunchUrl);

public sealed record ListLaunchableApps : IRequest<IReadOnlyList<LaunchableAppDto>>;

public sealed class LaunchableAppsHandler(BlueIdDbContext db, ICurrentUser me, AppAccess access, BidSettings settings)
    : IRequestHandler<ListLaunchableApps, IReadOnlyList<LaunchableAppDto>>
{
    public async Task<IReadOnlyList<LaunchableAppDto>> Handle(ListLaunchableApps r, CancellationToken ct)
    {
        var issuer = settings.Issuer.TrimEnd('/');
        var apps = await db.SamlApplications.AsNoTracking().Where(a => a.TenantId == me.TenantId && a.Enabled).OrderBy(a => a.Name).ToListAsync(ct);
        var list = new List<LaunchableAppDto>();
        foreach (var a in apps)
        {
            if (await access.AllowedAsync(a.Id, a.AssignmentRequired, me.UserId, ct))
            {
                list.Add(new LaunchableAppDto(a.Id, a.Name, $"{issuer}/saml/{a.TenantId}/apps/{a.Id}/start"));
            }
        }

        return list;
    }
}
