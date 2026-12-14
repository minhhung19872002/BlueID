using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Common;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// Certificates of a tenant's confidential applications (PROMPT 4 credentials, 6.5; docs/00 D81): read what an administrator uploads, and turn
/// the live ones into the application's key set for private_key_jwt.
/// </summary>
public static class AppCertificates
{
    /// <summary>At most this many certificates per application (one in use, one rolling in, a spare).</summary>
    public const int MaxPerApplication = 3;

    /// <summary>
    /// A PEM or base64 DER certificate with its public key only: RSA of 2048 bits or more, or ECDSA P-256/P-384, valid now.
    /// Anything else is <c>app_certificate_invalid</c> (unreadable or a private key was sent), <c>app_certificate_weak</c> or
    /// <c>app_certificate_expired</c>.
    /// </summary>
    public static X509Certificate2 Read(string? text, DateTimeOffset now)
    {
        text = text?.Trim() ?? "";
        if (text.Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            // Never keep a private key: it belongs with the application only.
            throw new ValidationFailedException([new FieldError("certificate", "app_certificate_invalid")]);
        }

        X509Certificate2 cert;
        try
        {
            cert = text.StartsWith("-----BEGIN", StringComparison.Ordinal)
                ? X509Certificate2.CreateFromPem(text)
                : X509CertificateLoader.LoadCertificate(Convert.FromBase64String(text));
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException)
        {
            throw new ValidationFailedException([new FieldError("certificate", "app_certificate_invalid")]);
        }

        using var rsa = cert.GetRSAPublicKey();
        using var ec = cert.GetECDsaPublicKey();
        var strong = rsa is { KeySize: >= 2048 } ||
                     ec is not null && ec.ExportParameters(false).Curve.Oid.FriendlyName is "nistP256" or "nistP384" or "ECDSA_P256" or "ECDSA_P384";
        if (!strong)
        {
            cert.Dispose();
            throw new ValidationFailedException([new FieldError("certificate", "app_certificate_weak")]);
        }

        if (new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero) <= now)
        {
            cert.Dispose();
            throw new ValidationFailedException([new FieldError("certificate", "app_certificate_expired")]);
        }

        return cert;
    }

    /// <summary>x5t: base64url of the certificate's SHA-1 thumbprint (RFC 7515 4.1.7; a name, not a security check).</summary>
    public static string X5t(X509Certificate2 cert) => Base64UrlEncoder.Encode(cert.GetCertHash());

    /// <summary>x5t#S256: base64url SHA-256 of the DER bytes (RFC 7515 4.1.8).</summary>
    public static string X5tS256(byte[] der) => Base64UrlEncoder.Encode(SHA256.HashData(der));

    /// <summary>The key set OpenIddict checks client assertions with; null when nothing is live. kid = x5t.</summary>
    public static JsonWebKeySet? KeySet(IEnumerable<string> liveCertificates)
    {
        var set = new JsonWebKeySet();
        foreach (var b64 in liveCertificates)
        {
            var der = Convert.FromBase64String(b64);
            using var cert = X509CertificateLoader.LoadCertificate(der);
            JsonWebKey Jwk(string kid)
            {
                JsonWebKey jwk;
                if (cert.GetRSAPublicKey() is { } rsa)
                {
                    using (rsa)
                    {
                        jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa.ExportParameters(false)));
                    }
                }
                else
                {
                    using var ec = cert.GetECDsaPublicKey()!;
                    jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(new ECDsaSecurityKey(ec));
                }

                jwk.Kid = kid;
                jwk.X5t = X5t(cert);
                jwk.Use = "sig";
                jwk.X5c.Add(b64);
                return jwk;
            }

            set.Keys.Add(Jwk(X5t(cert)));
            // The same key under the hex thumbprint: certificate-based client libraries put that in kid.
            set.Keys.Add(Jwk(cert.Thumbprint));
        }

        return set.Keys.Count == 0 ? null : set;
    }
}

/// <summary>
/// docs/00 D81: an application with registered certificates authenticates with an assertion that names one of them (header kid = x5t,
/// x5t, or x5t#S256) and only while it is valid — like an expired secret, an expired certificate is refused at every endpoint.
/// </summary>
public sealed class ClientCertificateCheck(ClientLookup clients, BlueIdDbContext db, TimeProvider clock) : IOpenIddictServerHandler<ProcessAuthenticationContext>
{
    public async ValueTask HandleAsync(ProcessAuthenticationContext context)
    {
        if (context.Request is not { ClientAssertion: { Length: > 0 } assertion } request ||
            await clients.ByClientIdAsync(request.ClientId, context.CancellationToken) is not { } app)
        {
            return;
        }

        var certificates = await db.AppCertificates.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.ApplicationId == app.Id && c.DeletedAt == null).Select(c => new { c.Certificate, c.NotAfter }).ToListAsync(context.CancellationToken);
        if (certificates.Count == 0)
        {
            return; // product applications keep their operator-supplied key sets (docs/00 D36)
        }

        Microsoft.IdentityModel.JsonWebTokens.JsonWebToken jwt;
        try
        {
            jwt = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(assertion);
        }
        catch (ArgumentException)
        {
            return; // malformed: OpenIddict refuses it
        }

        jwt.TryGetHeaderValue<string>("x5t#S256", out var s256);
        var named = certificates.FirstOrDefault(c =>
        {
            var der = Convert.FromBase64String(c.Certificate);
            using var cert = X509CertificateLoader.LoadCertificate(der);
            var x5t = AppCertificates.X5t(cert);
            return jwt.Kid == x5t || jwt.X5t == x5t || s256 == AppCertificates.X5tS256(der) ||
                   string.Equals(jwt.Kid, cert.Thumbprint, StringComparison.OrdinalIgnoreCase);
        });
        if (named is null)
        {
            context.Reject(Errors.InvalidClient, "The client assertion must name one of the application's certificates (kid or x5t).");
        }
        else if (named.NotAfter <= clock.GetUtcNow())
        {
            context.Reject(Errors.InvalidClient, "The certificate of this client assertion has expired.");
        }
    }
}
