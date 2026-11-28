using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;

namespace BlueID.Application.Features.Federation;

public sealed record SamlCertificateDto(string Thumbprint, string Subject, DateTimeOffset NotAfter);

public sealed record IdentityProviderDto(Guid Id, string Name, string Type, bool JitProvisioning, bool TrustMfa, bool Enabled, AttributeMapping Mapping,
    string? Authority, string? ClientId, string? Scopes, bool HasClientSecret, string? EntityId, string? SsoUrl, IReadOnlyList<SamlCertificateDto> Certificates,
    IReadOnlyList<string> Domains);

/// <summary>What the customer configures at their IdP for BlueID.</summary>
public sealed record ServiceProviderInfo(string OidcRedirectUri, string SamlEntityId, string SamlAcsUrl, string SamlMetadataUrl);

public sealed record FederationSetupDto(IReadOnlyList<IdentityProviderDto> Providers, ServiceProviderInfo ServiceProvider);

public sealed record GetFederation : IRequest<FederationSetupDto>;

/// <summary>
/// Type "oidc": Authority, ClientId, ClientSecret (null keeps the current one), Scopes. Type "saml": MetadataXml, or EntityId +
/// SsoUrl + SigningCertificates (base64 DER).
/// </summary>
public sealed record SaveIdentityProvider(Guid? Id, string Name, string Type, bool JitProvisioning, bool TrustMfa, bool Enabled, AttributeMapping? Mapping,
    string? Authority, string? ClientId, string? ClientSecret, string? Scopes, string? MetadataXml, string? EntityId, string? SsoUrl,
    IReadOnlyList<string>? SigningCertificates) : IRequest<IdentityProviderDto>;

public sealed record DeleteIdentityProvider(Guid Id) : IRequest<Unit>;

public sealed record SetDomainFederation(Guid DomainId, Guid? ProviderId) : IRequest<Unit>;

public sealed class FederationHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, FederatedSignIn federation, BidSettings settings,
    IHostEnvironment env)
    : IRequestHandler<GetFederation, FederationSetupDto>, IRequestHandler<SaveIdentityProvider, IdentityProviderDto>, IRequestHandler<DeleteIdentityProvider, Unit>,
      IRequestHandler<SetDomainFederation, Unit>
{
    public async Task<FederationSetupDto> Handle(GetFederation r, CancellationToken ct)
    {
        var providers = await db.IdentityProviders.AsNoTracking().Where(p => p.TenantId == me.TenantId).OrderBy(p => p.Name).ThenBy(p => p.Id).ToListAsync(ct);
        var domains = await db.Domains.AsNoTracking().Where(d => d.TenantId == me.TenantId && d.FederationId != null).ToListAsync(ct);
        var issuer = settings.Issuer.TrimEnd('/');
        return new FederationSetupDto(providers.Select(p => Dto(p, domains.Where(d => d.FederationId == p.Id).Select(d => d.Domain).ToList())).ToList(),
            new ServiceProviderInfo(issuer + "/federation/oidc/callback", issuer + "/federation/saml/metadata", issuer + "/federation/saml/acs",
                issuer + "/federation/saml/metadata"));
    }

    public async Task<IdentityProviderDto> Handle(SaveIdentityProvider r, CancellationToken ct)
    {
        var name = Infrastructure.Text.Identifiers.CleanText(r.Name ?? "");
        if (name.Length is 0 or > 200)
        {
            throw new ValidationFailedException([new FieldError("name", "identity_provider_invalid")]);
        }

        var type = r.Type switch
        {
            "oidc" => IdentityProviderType.Oidc,
            "saml" => IdentityProviderType.Saml,
            _ => throw new ValidationFailedException([new FieldError("type", "identity_provider_invalid")]),
        };
        var current = r.Id is { } id ? await db.IdentityProviders.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id && p.TenantId == me.TenantId, ct) : null;
        string settingsJson;
        if (type == IdentityProviderType.Oidc)
        {
            if (!SafeUrl(r.Authority) || string.IsNullOrWhiteSpace(r.ClientId))
            {
                throw new ValidationFailedException([new FieldError("authority", "identity_provider_invalid")]);
            }

            var secret = r.ClientSecret is { Length: > 0 } s ? federation.EncryptSecret(s)
                : current is not null ? JsonSerializer.Deserialize<OidcProviderSettings>(current.Settings, FederatedSignIn.Json)?.ClientSecret
                : null;
            if (secret is null)
            {
                throw new ValidationFailedException([new FieldError("clientSecret", "identity_provider_invalid")]);
            }

            settingsJson = JsonSerializer.Serialize(new OidcProviderSettings(r.Authority!.TrimEnd('/'), r.ClientId!.Trim(), secret, r.Scopes ?? "openid profile email"),
                FederatedSignIn.Json);
        }
        else
        {
            // An edit without new metadata keeps what is stored (the read model shows certificates by thumbprint only).
            var stored = current is { Type: IdentityProviderType.Saml } ? FederatedSignIn.Saml(current) : null;
            var (entityId, sso, certs) = r.MetadataXml is { Length: > 0 } xml ? MetadataOrThrow(xml)
                : (r.EntityId ?? stored?.EntityId ?? "", r.SsoUrl ?? stored?.SsoUrl ?? "", r.SigningCertificates ?? stored?.SigningCertificates ?? []);
            if (string.IsNullOrWhiteSpace(entityId) || !SafeUrl(sso) || certs.Count == 0 || certs.Any(c => Certificate(c) is null))
            {
                throw new ValidationFailedException([new FieldError("saml", "identity_provider_invalid")]);
            }

            settingsJson = JsonSerializer.Serialize(new SamlProviderSettings(entityId.Trim(), sso, certs), FederatedSignIn.Json);
        }

        var row = await writer.SaveIdentityProviderAsync(me.TenantId, r.Id, name, type, settingsJson, JsonSerializer.Serialize(r.Mapping ?? new AttributeMapping(),
            FederatedSignIn.Json), r.JitProvisioning, r.TrustMfa, r.Enabled, me.Actor, ct);
        var domains = await db.Domains.AsNoTracking().Where(d => d.FederationId == row.Id).Select(d => d.Domain).ToListAsync(ct);
        return Dto(row, domains);
    }

    public async Task<Unit> Handle(DeleteIdentityProvider r, CancellationToken ct)
    {
        await writer.DeleteIdentityProviderAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(SetDomainFederation r, CancellationToken ct)
    {
        await writer.SetDomainFederationAsync(me.TenantId, r.DomainId, r.ProviderId, me.Actor, ct);
        return Unit.Value;
    }

    /// <summary>https only, except in Development/Testing where the reference IdP runs on plain http (docs/00 Z3).</summary>
    private bool SafeUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && !env.IsProduction()));

    private static (string, string, IReadOnlyList<string>) MetadataOrThrow(string xml)
    {
        try
        {
            return SamlMessages.ParseIdpMetadata(xml);
        }
        catch (SamlException)
        {
            throw new ValidationFailedException([new FieldError("metadataXml", "saml_metadata_invalid")]);
        }
    }

    private static X509Certificate2? Certificate(string b64)
    {
        try
        {
            return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b64));
        }
        catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    private static IdentityProviderDto Dto(IdentityProvider p, IReadOnlyList<string> domains)
    {
        var mapping = JsonSerializer.Deserialize<AttributeMapping>(p.AttributeMapping, FederatedSignIn.Json) ?? new AttributeMapping();
        var type = p.Type == IdentityProviderType.Oidc ? "oidc" : "saml";
        if (p.Type == IdentityProviderType.Oidc)
        {
            var o = JsonSerializer.Deserialize<OidcProviderSettings>(p.Settings, FederatedSignIn.Json)!;
            return new IdentityProviderDto(p.Id, p.Name, type, p.JitProvisioning, p.TrustMfa, p.Enabled, mapping, o.Authority, o.ClientId, o.Scopes,
                !string.IsNullOrEmpty(o.ClientSecret), null, null, [], domains);
        }

        var s = FederatedSignIn.Saml(p);
        var certs = s.SigningCertificates.Select(Certificate).OfType<X509Certificate2>()
            .Select(c => new SamlCertificateDto(c.Thumbprint, c.Subject, new DateTimeOffset(c.NotAfter.ToUniversalTime(), TimeSpan.Zero))).ToList();
        return new IdentityProviderDto(p.Id, p.Name, type, p.JitProvisioning, p.TrustMfa, p.Enabled, mapping, null, null, null, false, s.EntityId, s.SsoUrl, certs,
            domains);
    }
}
