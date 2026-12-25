using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BlueID.Application.Apps;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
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

/// <summary>SloUrl (1.21): the IdP's SingleLogoutService (HTTP-Redirect and HTTP-POST), also in the metadata.</summary>
public sealed record IdpInfo(string EntityId, string SsoUrl, string MetadataUrl, IReadOnlyList<SamlCertificateInfo> Certificates, string? SloUrl = null);

/// <summary>A certificate an application registered, by thumbprint (the base64 is only ever written, never read back).</summary>
public sealed record AppCertificateInfo(string Thumbprint, string Subject, DateTimeOffset NotAfter);

public sealed record OutboundDto(string TargetUrl, bool Enabled, DateTimeOffset? LastRunAt, JsonElement? LastReport,
    IReadOnlyList<OutboundAttribute>? Attributes = null, bool PushGroups = false);

/// <summary>
/// SloUrl, SigningCertificate, EncryptionCertificate, EncryptionMethod (1.21, docs/00 D51): Single Logout with the application, its requests
/// must be signed with that certificate, assertions to it are encrypted ("aes256-gcm" or "aes256-cbc").
/// </summary>
public sealed record SamlAppDto(Guid Id, string Name, string EntityId, string AcsUrl, string NameIdFormat, IReadOnlyList<SamlAttributeRule> Attributes,
    bool AssignmentRequired, bool Enabled, int Assignments, OutboundDto? Provisioning, string LaunchUrl, string? SloUrl = null,
    AppCertificateInfo? SigningCertificate = null, AppCertificateInfo? EncryptionCertificate = null, string EncryptionMethod = "aes256-gcm");

public sealed record OidcAppDto(Guid Id, string Name, string ClientId, bool AssignmentRequired, int Assignments, OutboundDto? Provisioning);

public sealed record EnterpriseAppsDto(IdpInfo Idp, IReadOnlyList<SamlAppDto> Saml, IReadOnlyList<OidcAppDto> Oidc);

public sealed record AssignmentDto(Guid Id, Guid? UserId, string? UserPrincipalName, Guid? GroupId, string? GroupName);

public sealed record GetEnterpriseApps : IRequest<EnterpriseAppsDto>;

/// <summary>
/// MetadataXml (1.21): the SP's metadata gives EntityId, AcsUrl, SloUrl and both certificates (fields sent alongside win). For SloUrl,
/// SigningCertificate and EncryptionCertificate: null keeps the stored value, "" removes it. EncryptionMethod: "aes256-gcm" (default) or
/// "aes256-cbc" for SPs that cannot read GCM.
/// </summary>
public sealed record SaveSamlApp(Guid? Id, string Name, string? EntityId, string? AcsUrl, string? NameIdFormat, IReadOnlyList<SamlAttributeRule>? Attributes,
    bool AssignmentRequired, bool Enabled, string? MetadataXml = null, string? SloUrl = null, string? SigningCertificate = null,
    string? EncryptionCertificate = null, string? EncryptionMethod = null) : IRequest<SamlAppDto>;

public sealed record DeleteSamlApp(Guid Id) : IRequest<Unit>;

public sealed record SetOidcAssignmentRequired(Guid Id, bool Required) : IRequest<Unit>;

public sealed record ListAssignments(Guid AppId) : IRequest<IReadOnlyList<AssignmentDto>>;

public sealed record AddAssignment(Guid AppId, Guid? UserId, Guid? GroupId) : IRequest<AssignmentDto>;

public sealed record RemoveAssignment(Guid Id) : IRequest<Unit>;

/// <summary>Token null keeps the stored one.</summary>
public sealed record SaveOutbound(Guid AppId, string TargetUrl, string? Token, bool Enabled, IReadOnlyList<OutboundAttribute>? Attributes = null, bool? PushGroups = null) : IRequest<Unit>;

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
        var idp = new IdpInfo(IdpEntityId(Issuer, me.TenantId), SamlEndpoints.IdpSsoUrl(Issuer, me.TenantId), $"{Issuer}/saml/{me.TenantId}/metadata",
            published.Select((c, i) => new SamlCertificateInfo(c.Thumbprint, new DateTimeOffset(c.NotAfter.ToUniversalTime(), TimeSpan.Zero), i == 0)).ToList(),
            SamlEndpoints.IdpSloUrl(Issuer, me.TenantId));
        var saml = await db.SamlApplications.AsNoTracking().Where(a => a.TenantId == me.TenantId).OrderBy(a => a.Name).ToListAsync(ct);
        var oidc = await db.ClientApplications.AsNoTracking().Where(a => a.TenantId == me.TenantId && !a.FirstParty).OrderBy(a => a.Name).ToListAsync(ct);
        var ids = saml.Select(a => a.Id).Concat(oidc.Select(a => a.Id)).ToList();
        var counts = await db.AppAssignments.AsNoTracking().Where(a => ids.Contains(a.AppId)).GroupBy(a => a.AppId).Select(g => new { g.Key, N = g.Count() })
            .ToDictionaryAsync(x => x.Key, x => x.N, ct);
        var outbound = await db.OutboundProvisionings.AsNoTracking().Where(o => ids.Contains(o.AppId)).ToDictionaryAsync(o => o.AppId, ct);
        OutboundDto? Out(Guid id) => outbound.TryGetValue(id, out var o)
            ? new OutboundDto(o.TargetUrl, o.Enabled, o.LastRunAt, o.LastReport is null ? null : JsonDocument.Parse(o.LastReport).RootElement.Clone(),
                OutboundAttributes.Read(o.Attributes), o.PushGroups)
            : null;
        return new EnterpriseAppsDto(idp,
            saml.Select(a => SamlDto(a, counts.GetValueOrDefault(a.Id), Out(a.Id))).ToList(),
            oidc.Select(a => new OidcAppDto(a.Id, a.Name, a.ClientId, a.AssignmentRequired, counts.GetValueOrDefault(a.Id), Out(a.Id))).ToList());
    }

    private SamlAppDto SamlDto(SamlApplication a, int assignments, OutboundDto? outbound) =>
        new(a.Id, a.Name, a.EntityId, a.AcsUrl, a.NameIdFormat == SamlNameIdFormat.Persistent ? "persistent" : "email",
            JsonSerializer.Deserialize<List<SamlAttributeRule>>(a.Attributes, JsonSerializerOptions.Web) ?? [], a.AssignmentRequired, a.Enabled, assignments, outbound,
            $"{Issuer}/saml/{a.TenantId}/apps/{a.Id}/start", a.SloUrl, CertificateInfo(a.SigningCertificate), CertificateInfo(a.EncryptionCertificate),
            a.EncryptionMethod == SamlEncryptionMethod.Aes256Cbc ? "aes256-cbc" : "aes256-gcm");

    private static AppCertificateInfo? CertificateInfo(string? b64)
    {
        if (b64 is null)
        {
            return null;
        }

        using var c = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b64));
        return new AppCertificateInfo(c.Thumbprint, c.Subject, new DateTimeOffset(c.NotAfter.ToUniversalTime(), TimeSpan.Zero));
    }

    /// <summary>A certificate as sent (base64 DER, or PEM): normalised to base64 DER, RSA only; "" = remove, null = keep.</summary>
    private static string? Normalise(string? value, string field, string? stored)
    {
        if (value is null)
        {
            return stored;
        }

        var text = value.Trim();
        if (text.Length == 0)
        {
            return null;
        }

        try
        {
            var pem = text.StartsWith("-----BEGIN", StringComparison.Ordinal);
            using var c = pem ? X509Certificate2.CreateFromPem(text) : X509CertificateLoader.LoadCertificate(Convert.FromBase64String(text));
            using var rsa = c.GetRSAPublicKey();
            if (rsa is null || rsa.KeySize < 2048)
            {
                throw new ValidationFailedException([new FieldError(field, "saml_app_invalid")]);
            }

            return Convert.ToBase64String(c.RawData);
        }
        catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            throw new ValidationFailedException([new FieldError(field, "saml_app_invalid")]);
        }
    }

    public async Task<SamlAppDto> Handle(SaveSamlApp r, CancellationToken ct)
    {
        SamlSpMetadata? metadata = null;
        if (r.MetadataXml is { Length: > 0 } xml)
        {
            try
            {
                metadata = SamlMessages.ReadSpMetadata(xml);
            }
            catch (SamlException)
            {
                throw new ValidationFailedException([new FieldError("metadataXml", "saml_metadata_invalid")]);
            }
        }

        var current = r.Id is { } existing
            ? await db.SamlApplications.AsNoTracking().FirstOrDefaultAsync(a => a.Id == existing && a.TenantId == me.TenantId, ct)
            : null;
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        // A field left empty takes the metadata's value.
        var entityId = ((string.IsNullOrWhiteSpace(r.EntityId) ? metadata?.EntityId : r.EntityId) ?? "").Trim();
        var acsUrl = (string.IsNullOrWhiteSpace(r.AcsUrl) ? metadata?.AcsUrl : r.AcsUrl) ?? "";
        if (name.Length is 0 or > 200)
        {
            throw new ValidationFailedException([new FieldError("name", "saml_app_invalid")]);
        }

        if (entityId.Length is 0 or > 1024)
        {
            throw new ValidationFailedException([new FieldError("entityId", "saml_app_invalid")]);
        }

        if (!SafeUrl(acsUrl))
        {
            throw new ValidationFailedException([new FieldError("acsUrl", "saml_app_invalid")]);
        }

        var sloInput = r.SloUrl ?? (metadata is null ? null : metadata.SloUrl ?? "");
        var slo = sloInput is null ? current?.SloUrl : sloInput.Trim().Length == 0 ? null : sloInput.Trim();
        if (slo is not null && !SafeUrl(slo))
        {
            throw new ValidationFailedException([new FieldError("sloUrl", "saml_app_invalid")]);
        }

        var keys = new SamlAppKeys(slo,
            Normalise(r.SigningCertificate ?? (metadata is null ? null : metadata.SigningCertificate ?? ""), "signingCertificate", current?.SigningCertificate),
            Normalise(r.EncryptionCertificate ?? (metadata is null ? null : metadata.EncryptionCertificate ?? ""), "encryptionCertificate",
                current?.EncryptionCertificate),
            r.EncryptionMethod switch
            {
                null => current?.EncryptionMethod ?? SamlEncryptionMethod.Aes256Gcm,
                "aes256-gcm" => SamlEncryptionMethod.Aes256Gcm,
                "aes256-cbc" => SamlEncryptionMethod.Aes256Cbc,
                _ => throw new ValidationFailedException([new FieldError("encryptionMethod", "saml_app_invalid")]),
            });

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

        var row = await writer.SaveSamlApplicationAsync(me.TenantId, r.Id, name, entityId, acsUrl.Trim(), format,
            JsonSerializer.Serialize(attributes, JsonSerializerOptions.Web), r.AssignmentRequired, r.Enabled, me.Actor, ct, keys);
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

        string? attributes = null;
        if (r.Attributes is { } wanted)
        {
            if (wanted.Count > OutboundAttributes.Max)
            {
                throw new ValidationFailedException([new FieldError("attributes", "outbound_attributes_too_many")]);
            }

            // Security attributes (D110) are "unknown" here: they never leave BlueID.
            var defined = await db.ExtensionAttributes.AsNoTracking().Where(x => x.TenantId == me.TenantId && !x.Security).Select(x => x.Name).ToListAsync(ct);
            var clean = wanted.Select(a => new OutboundAttribute((a?.Source ?? "").Trim(), (a?.Target ?? "").Trim())).ToList();
            var errors = clean.SelectMany((a, i) => new[]
            {
                OutboundAttributes.Sources.Contains(a.Source, StringComparer.Ordinal) ||
                (a.Source.StartsWith(OutboundAttributes.ExtensionPrefix, StringComparison.Ordinal) && defined.Contains(a.Source[OutboundAttributes.ExtensionPrefix.Length..], StringComparer.Ordinal))
                    ? null : new FieldError($"attributes[{i}].source", "outbound_attribute_source_unknown"),
                !OutboundAttributes.TargetAllowed(a.Target) ? new FieldError($"attributes[{i}].target", "outbound_attribute_target_invalid")
                    : clean.Take(i).Any(b => string.Equals(b.Target, a.Target, StringComparison.OrdinalIgnoreCase))
                        ? new FieldError($"attributes[{i}].target", "outbound_attribute_target_twice") : null,
            }).OfType<FieldError>().ToList();
            if (errors.Count > 0)
            {
                throw new ValidationFailedException(errors);
            }

            attributes = OutboundAttributes.Write(clean);
        }

        var token = r.Token is { Length: > 0 } t ? master.Encrypt(OutboundScim.Purpose, System.Text.Encoding.UTF8.GetBytes(t)) : null;
        await writer.SaveOutboundProvisioningAsync(me.TenantId, r.AppId, r.TargetUrl.Trim().TrimEnd('/'), token, r.Enabled, me.Actor, ct, attributes, r.PushGroups);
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

/// <summary>
/// An application the signed-in person can open from the portal: IdP-initiated SAML, or (contract 1.40, docs/13 row 3a) an OIDC application of
/// the organisation with a home page — the application then signs the person in the usual way — or (contract 1.80) a Blue product the person has a
/// licence of. Kind: "saml" | "oidc" | "product".
/// </summary>
public sealed record LaunchableAppDto(Guid Id, string Name, string LaunchUrl, string Kind = "saml");

public sealed record ListLaunchableApps : IRequest<IReadOnlyList<LaunchableAppDto>>;

public sealed class LaunchableAppsHandler(BlueIdDbContext db, ICurrentUser me, AppAccess access, BidSettings settings, BlueID.Application.Directory.Licensing licensing)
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

        // OIDC applications of the organisation with a home page; product apps have their own launcher (D79), blocked ones are left out.
        var oidc = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == me.TenantId && a.DeletedAt == null && a.Enabled && !a.FirstParty && a.HomePageUrl != null).ToListAsync(ct);
        foreach (var a in oidc)
        {
            if (await access.AllowedAsync(a.Id, a.AssignmentRequired, me.UserId, ct) && !await OAuth.BlockedApps.IsBlockedAsync(db, a.Id, me.TenantId, ct))
            {
                list.Add(new LaunchableAppDto(a.Id, a.Name, a.HomePageUrl!, "oidc"));
            }
        }

        // Contract 1.80 (docs/00 D161): tiles the Blue products declare, at the organisation's own address where the product has one.
        var tiles = (await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => x.DeletedAt == null && x.LaunchTiles != "[]")
                .Select(x => new { x.Id, x.LaunchTiles }).ToListAsync(ct))
            .SelectMany(x => BlueID.Application.Directory.LaunchTiles.Read(x.LaunchTiles).Select(t => (Resource: x.Id, Tile: t))).ToList();
        if (tiles.Count > 0)
        {
            var held = (await licensing.EffectiveAsync([me.UserId], ct))[me.UserId];
            var slug = await db.Tenants.IgnoreQueryFilters().Where(t => t.Id == me.TenantId).Select(t => t.Slug).FirstAsync(ct);
            foreach (var (resource, tile) in tiles)
            {
                if (held.Contains(tile.Sku) && BlueID.Application.Directory.LaunchTiles.AddressFor(tile, slug) is { } url)
                {
                    list.Add(new LaunchableAppDto(BlueID.Application.Directory.LaunchTiles.IdOf(resource, tile), tile.Name, url, "product"));
                }
            }
        }

        return [.. list.OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(x => x.Id)];
    }
}
