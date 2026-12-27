using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Federation;

public sealed record OidcProviderSettings(string Authority, string ClientId, string? ClientSecret, string? Scopes);

/// <summary>SloUrl: the IdP's HTTP-Redirect SingleLogoutService; SignAuthnRequests: BlueID signs its AuthnRequests to it (docs/00 D51).</summary>
public sealed record SamlProviderSettings(string EntityId, string SsoUrl, IReadOnlyList<string> SigningCertificates, string? SloUrl = null,
    bool SignAuthnRequests = false);

/// <summary>Claim (OIDC) or attribute (SAML) names; empty = the usual ones.</summary>
public sealed record AttributeMapping(string? UserPrincipalName = null, string? DisplayName = null, string? GivenName = null, string? FamilyName = null);

/// <summary>What the IdP said about the person, after its message was verified.</summary>
public sealed record ExternalIdentity(string Subject, Func<string, string?> Attribute, bool MfaAtIdp);

/// <summary>
/// The BlueID side of a federated sign-in (PROMPT 6.9, docs/00 D24): which provider a domain uses, who the verified
/// identity is in BlueID (linked → that user; otherwise the asserted sign-in name must be in a domain this provider
/// serves; existing person → linked once; nobody → JIT if the provider allows it), and which methods the session gets.
/// </summary>
public sealed class FederatedSignIn(BlueIdDbContext db, IDirectoryWriter writer, MasterKey master)
{
    public const string SecretPurpose = "federation";
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>The enabled provider serving the verified domain of a sign-in name, or null (password sign-in).</summary>
    public async Task<IdentityProvider?> ForNameAsync(string? userName, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(userName) || !Identifiers.TryNormalizeAddress(userName, out var address))
        {
            return null;
        }

        var domain = Identifiers.DomainOf(address);
        return await (from d in db.Domains.IgnoreQueryFilters()
                      join p in db.IdentityProviders.IgnoreQueryFilters() on d.FederationId equals p.Id
                      where d.Domain == domain && d.VerifiedAt != null && d.DeletedAt == null && p.DeletedAt == null && p.Enabled && p.TenantId == d.TenantId
                      select p).AsNoTracking().FirstOrDefaultAsync(ct);
    }

    public async Task<IdentityProvider?> ProviderAsync(Guid id, CancellationToken ct) =>
        await db.IdentityProviders.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.Id == id && p.DeletedAt == null && p.Enabled, ct);

    public OidcProviderSettings Oidc(IdentityProvider p)
    {
        var s = JsonSerializer.Deserialize<OidcProviderSettings>(p.Settings, Json) ?? throw new FederationException("provider_settings_invalid");
        return s with { ClientSecret = s.ClientSecret is { Length: > 0 } enc ? System.Text.Encoding.UTF8.GetString(master.Decrypt(SecretPurpose, Convert.FromBase64String(enc))) : null };
    }

    public static SamlProviderSettings Saml(IdentityProvider p) =>
        JsonSerializer.Deserialize<SamlProviderSettings>(p.Settings, Json) ?? throw new FederationException("provider_settings_invalid");

    public static IReadOnlyList<X509Certificate2> Certificates(SamlProviderSettings s) =>
        s.SigningCertificates.Select(c => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(c))).ToList();

    public string EncryptSecret(string secret) => Convert.ToBase64String(master.Encrypt(SecretPurpose, System.Text.Encoding.UTF8.GetBytes(secret)));

    /// <summary>The BlueID user of a verified external identity (linking or creating as the rules say).</summary>
    public async Task<User> ResolveAsync(IdentityProvider provider, ExternalIdentity identity, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(identity.Subject))
        {
            // BUG-178: everybody without an identifier would share one link, and sign in as the first of them.
            throw new FederationException("federated_subject_missing");
        }

        var linked = await (from f in db.FederatedIdentities.IgnoreQueryFilters()
                            join u in db.Users.IgnoreQueryFilters() on f.UserId equals u.Id
                            where f.ProviderId == provider.Id && f.Subject == identity.Subject && f.DeletedAt == null && u.DeletedAt == null
                            select u).AsNoTracking().FirstOrDefaultAsync(ct);
        if (linked is not null && linked.AccountType is not (AccountType.Resource or AccountType.Partner))
        {
            // A link holds only while the person's domain is still sent to this provider (BUG-084): moving the domain to another IdP, back to
            // passwords, or renaming the person into another domain ends what this provider can speak for.
            var linkedDomain = Identifiers.DomainOf(linked.UserPrincipalName);
            if (!await db.Domains.IgnoreQueryFilters().AnyAsync(d => d.Domain == linkedDomain && d.FederationId == provider.Id && d.TenantId == provider.TenantId &&
                                                                     d.VerifiedAt != null && d.DeletedAt == null, ct))
            {
                throw new FederationException("federated_domain_mismatch");
            }

            return linked;
        }

        var map = JsonSerializer.Deserialize<AttributeMapping>(provider.AttributeMapping, Json) ?? new AttributeMapping();
        // Default names (BUG-085): an OIDC "email" only when the IdP says it is verified, then "upn"; never preferred_username, which many IdPs let
        // people choose. An administrator who trusts their IdP's other claim maps it explicitly.
        var asserted = map.UserPrincipalName is { Length: > 0 } mapped
            ? identity.Attribute(mapped)
            : (provider.Type == IdentityProviderType.Saml || string.Equals(identity.Attribute("email_verified"), "true", StringComparison.OrdinalIgnoreCase)
                  ? identity.Attribute("email")
                  : null) ?? identity.Attribute("upn");
        if (asserted is null || !Identifiers.TryNormalizeAddress(asserted, out var upn))
        {
            throw new FederationException("federated_name_missing");
        }

        // The IdP speaks only for the domains sent to it: it cannot sign anyone in under another domain's names.
        var domain = Identifiers.DomainOf(upn);
        if (!await db.Domains.IgnoreQueryFilters().AnyAsync(d => d.Domain == domain && d.FederationId == provider.Id && d.TenantId == provider.TenantId &&
                                                                 d.VerifiedAt != null && d.DeletedAt == null, ct))
        {
            throw new FederationException("federated_domain_mismatch");
        }

        var actor = new Actor(null, "federation:" + provider.Name, null, null, "system");
        var existing = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(u => u.TenantId == provider.TenantId && u.UserPrincipalName == upn && u.DeletedAt == null, ct);
        if (existing is null)
        {
            if (!provider.JitProvisioning)
            {
                throw new FederationException("federated_user_not_found");
            }

            var given = identity.Attribute(map.GivenName ?? "given_name");
            var family = identity.Attribute(map.FamilyName ?? "family_name");
            var display = identity.Attribute(map.DisplayName ?? "name") ?? (string.Join(' ', new[] { given, family }.Where(n => !string.IsNullOrWhiteSpace(n))) is
                { Length: > 0 } joined ? joined : upn);
            existing = await writer.CreateUserAsync(provider.TenantId, new NewUser(upn, display, given, family, Source: UserSource.Jit), actor, ct);
        }

        // Contract 1.19: an IdP cannot speak for a resource account (a shared mailbox or room in a federated domain): not found, never linked.
        if (existing.AccountType is AccountType.Resource or AccountType.Partner)
        {
            throw new FederationException("federated_user_not_found");
        }

        await writer.LinkFederatedIdentityAsync(provider.TenantId, provider.Id, identity.Subject, existing.Id, actor, ct);
        return existing;
    }

    /// <summary>The session's methods: "fed", plus "mfa" only when the provider is trusted for it and said so (RFC 8176).</summary>
    public static string[] Amr(IdentityProvider provider, bool mfaAtIdp) => provider.TrustMfa && mfaAtIdp ? ["fed", "mfa"] : ["fed"];

    public static bool OidcMfa(IReadOnlyList<string> amr) => amr.Any(a => a is "mfa" or "otp" or "hwk" or "swk" or "sms");

    /// <summary>SAML authentication contexts that mean more than one factor.</summary>
    public static bool SamlMfa(string? classRef) =>
        classRef is not null && (classRef.Contains("MultiFactor", StringComparison.OrdinalIgnoreCase) ||
                                 classRef.Contains("TimeSyncToken", StringComparison.OrdinalIgnoreCase) ||
                                 classRef == "http://schemas.microsoft.com/claims/multipleauthn");
}
