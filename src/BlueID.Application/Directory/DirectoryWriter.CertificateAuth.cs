using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.42 (docs/00 D117): adds a certificate authority the tenant trusts for certificate sign-in. <paramref name="certificate"/>: PEM or
    /// base64 DER of a CA certificate (basic constraints CA), public part only. Self-signed = a root; others are intermediates.
    /// </summary>
    Task<CertificateAuthority> AddCertificateAuthorityAsync(Guid tenantId, string? name, string? certificate, string? crlUrl, Actor actor, CancellationToken ct,
        bool forDevices = false);

    /// <summary>Changes the name and the revocation list address (the cached list is dropped when the address changes).</summary>
    Task<CertificateAuthority> UpdateCertificateAuthorityAsync(Guid tenantId, Guid id, string? name, string? crlUrl, Actor actor, CancellationToken ct);

    Task DeleteCertificateAuthorityAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    Task<CertificateAuthPolicy> SetCertificateAuthPolicyAsync(Guid tenantId, bool enabled, string? userBinding, bool multiFactor, Actor actor, CancellationToken ct,
        bool? checkDevices = null);
}

public sealed partial class DirectoryWriter
{
    public const int MaxCertificateAuthorities = 20;

    public async Task<CertificateAuthority> AddCertificateAuthorityAsync(Guid tenantId, string? name, string? certificate, string? crlUrl, Actor actor,
        CancellationToken ct, bool forDevices = false)
    {
        var errors = new List<FieldError>();
        var cleanName = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        if (cleanName.Length is 0 or > 100)
        {
            errors.Add(new FieldError("name", "certificate_authority_invalid"));
        }

        var url = CleanCrlUrl(crlUrl, errors);
        X509Certificate2? cert = null;
        if ((certificate ?? "").Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            // Only the public certificate is ever kept; a pasted key is refused, never stored (as for application certificates, D81).
            errors.Add(new FieldError("certificate", "certificate_private_key"));
        }
        else
        {
            cert = ParseCertificate(certificate);
            if (cert is null || !IsAuthority(cert) || cert.NotAfter.ToUniversalTime() <= clock.GetUtcNow().UtcDateTime || !StrongKey(cert))
            {
                errors.Add(new FieldError("certificate", "certificate_authority_invalid"));
            }
        }

        if (errors.Count > 0)
        {
            cert?.Dispose();
            throw new ValidationFailedException(errors);
        }

        using (cert)
        {
            var der = cert!.RawData;
            var thumbprint = Convert.ToHexStringLower(SHA256.HashData(der));
            var root = cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData) && SelfSigned(cert);
            return await InTransactionAsync(async () =>
            {
                await LockTenantAsync(tenantId, ct);
                if (await db.CertificateAuthorities.IgnoreQueryFilters().CountAsync(c => c.TenantId == tenantId && c.DeletedAt == null, ct) >= MaxCertificateAuthorities)
                {
                    throw AppException.Unprocessable("certificate_authorities_too_many");
                }

                var row = new CertificateAuthority
                {
                    TenantId = tenantId, Name = cleanName, Certificate = der, Thumbprint = thumbprint, Subject = cert.Subject.Length > 1000 ? cert.Subject[..1000] : cert.Subject,
                    IsRoot = root, NotAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero), CrlUrl = url,
                    ForDevices = forDevices,
                };
                db.CertificateAuthorities.Add(row);
                await SaveUniqueAsync(ct, ("ux_certificate_authorities_thumbprint", "certificate_authority_exists"));
                await audit.WriteAsync(Audit(actor, tenantId, "certificate_authority.added", "certificate_authority", row.Id, null,
                    new { row.Name, row.Subject, row.Thumbprint, row.IsRoot, row.NotAfter, row.CrlUrl, row.ForDevices }), ct);
                return row;
            }, ct);
        }
    }

    public async Task<CertificateAuthority> UpdateCertificateAuthorityAsync(Guid tenantId, Guid id, string? name, string? crlUrl, Actor actor, CancellationToken ct)
    {
        var errors = new List<FieldError>();
        var cleanName = Infrastructure.Text.Identifiers.CleanText(name ?? "");
        if (cleanName.Length is 0 or > 100)
        {
            errors.Add(new FieldError("name", "certificate_authority_invalid"));
        }

        var url = CleanCrlUrl(crlUrl, errors);
        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.CertificateAuthorities.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId && c.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("certificate_authority_not_found");
            var before = new { row.Name, row.CrlUrl };
            row.Name = cleanName;
            if (row.CrlUrl != url)
            {
                row.CrlUrl = url;
                row.Crl = null;
                row.CrlNextUpdate = null;
                row.CrlFetchedAt = null;
            }

            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "certificate_authority.changed", "certificate_authority", row.Id, before, new { row.Name, row.CrlUrl }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteCertificateAuthorityAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await db.CertificateAuthorities.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId && c.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("certificate_authority_not_found");
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            // The last root gone: certificate sign-in cannot work, so the policy is switched off rather than left promising it.
            if (row.IsRoot && !await HasRootAsync(tenantId, row.ForDevices, ct))
            {
                var policies = db.CertificateAuthPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId && p.DeletedAt == null);
                await (row.ForDevices ? policies.ExecuteUpdateAsync(p => p.SetProperty(x => x.CheckDevices, false), ct)
                    : policies.ExecuteUpdateAsync(p => p.SetProperty(x => x.Enabled, false), ct));
            }

            await audit.WriteAsync(Audit(actor, tenantId, "certificate_authority.removed", "certificate_authority", row.Id, new { row.Name, row.Subject, row.Thumbprint }, null), ct);
            return true;
        }, ct);

    public async Task<CertificateAuthPolicy> SetCertificateAuthPolicyAsync(Guid tenantId, bool enabled, string? userBinding, bool multiFactor, Actor actor,
        CancellationToken ct, bool? checkDevices = null)
    {
        var binding = (userBinding ?? "UPN").ToUpperInvariant();
        if (binding is not ("UPN" or "EMAIL"))
        {
            throw new ValidationFailedException([new FieldError("userBinding", "policy_value_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            if (enabled && !await HasRootAsync(tenantId, false, ct))
            {
                throw new ValidationFailedException([new FieldError("enabled", "certificate_auth_no_root")]);
            }

            if (checkDevices == true && !await HasRootAsync(tenantId, true, ct))
            {
                throw new ValidationFailedException([new FieldError("checkDevices", "certificate_devices_no_root")]);
            }

            var row = await db.CertificateAuthPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.Enabled, row.UserBinding, row.MultiFactor, row.CheckDevices };
            if (row is null)
            {
                row = new CertificateAuthPolicy { TenantId = tenantId };
                db.CertificateAuthPolicies.Add(row);
            }

            row.Enabled = enabled;
            row.UserBinding = binding;
            row.MultiFactor = multiFactor;
            row.CheckDevices = checkDevices ?? row.CheckDevices;
            await SaveUniqueAsync(ct, ("ux_certificate_auth_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.certificate_auth_changed", "certificate_auth_policy", row.Id, before,
                new { row.Enabled, row.UserBinding, row.MultiFactor, row.CheckDevices }), ct);
            return row;
        }, ct);
    }

    private Task<bool> HasRootAsync(Guid tenantId, bool forDevices, CancellationToken ct) => db.CertificateAuthorities.IgnoreQueryFilters()
        .AnyAsync(c => c.TenantId == tenantId && c.DeletedAt == null && c.IsRoot && c.ForDevices == forDevices, ct);

    private static string? CleanCrlUrl(string? crlUrl, List<FieldError> errors)
    {
        if (string.IsNullOrWhiteSpace(crlUrl))
        {
            return null;
        }

        var url = crlUrl.Trim();
        // Revocation lists are usually published over plain http (they are signed); the outbound guard still applies when fetching.
        if (url.Length > 2048 || !Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp) ||
            !string.IsNullOrEmpty(u.UserInfo) || !string.IsNullOrEmpty(u.Fragment))
        {
            errors.Add(new FieldError("crlUrl", "certificate_authority_invalid"));
            return null;
        }

        return url;
    }

    private static X509Certificate2? ParseCertificate(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 64 * 1024)
        {
            return null;
        }

        try
        {
            var t = text.Trim();
            const string begin = "-----BEGIN CERTIFICATE-----";
            var start = t.IndexOf(begin, StringComparison.Ordinal);
            var end = t.IndexOf("-----END CERTIFICATE-----", StringComparison.Ordinal);
            var der = start >= 0 && end > start ? Convert.FromBase64String(t[(start + begin.Length)..end].Trim()) : Convert.FromBase64String(t);
            return X509CertificateLoader.LoadCertificate(der);
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return null;
        }
    }

    private static bool IsAuthority(X509Certificate2 cert) =>
        cert.Extensions.OfType<X509BasicConstraintsExtension>().Any(b => b.CertificateAuthority);

    private static bool StrongKey(X509Certificate2 cert)
    {
        using var rsa = cert.GetRSAPublicKey();
        if (rsa is not null)
        {
            return rsa.KeySize >= 2048;
        }

        using var ec = cert.GetECDsaPublicKey();
        return ec is not null && ec.KeySize is 256 or 384 or 521;
    }

    private static bool SelfSigned(X509Certificate2 cert)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(cert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        return chain.Build(cert) && chain.ChainElements.Count == 1;
    }
}
