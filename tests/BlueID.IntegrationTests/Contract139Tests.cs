using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictConstants;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.39 (docs/00 D81, BUG-139): a tenant's confidential application authenticates with a certificate (private_key_jwt) the administrator
/// registered — named by the assertion (kid = x5t), refused once expired or removed; the report warns before it ends.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract139Tests(StackFixture stack)
{
    private static X509Certificate2 Cert(RSA key, int days, int bits = 2048)
    {
        var req = new CertificateRequest("CN=app-cert-check", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(days));
    }

    private static string Assertion(RSA key, string client, string? kid, string? x5tS256 = null)
    {
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
            Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
        };
        if (x5tS256 is not null)
        {
            descriptor.AdditionalHeaderClaims = new Dictionary<string, object> { ["x5t#S256"] = x5tS256 };
        }

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    [Fact]
    public async Task A_tenant_application_authenticates_with_its_registered_certificate_until_it_expires_or_is_removed()
    {
        var admin = await TenantAsync();
        var cookie = await stack.CookieOfAsync(admin);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Cert app", kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var appId = body.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();
        var clientId = body.GetProperty("data").GetProperty("app").GetProperty("clientId").GetString()!;

        using var key = RSA.Create(2048);
        using var cert = Cert(key, 20);
        var x5t = Base64UrlEncoder.Encode(cert.GetCertHash());

        // Only the public part, never a private key; weak keys refused.
        var pemWithKey = cert.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem();
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/certificates", new { certificate = pemWithKey })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        using (var weak = RSA.Create(1024))
        using (var weakCert = Cert(weak, 20))
        {
            (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/certificates", new { certificate = Convert.ToBase64String(weakCert.RawData) }))
                .Status.Should().Be(HttpStatusCode.BadRequest);
        }

        var (added, app) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/certificates", new { certificate = cert.ExportCertificatePem() });
        added.Should().Be(HttpStatusCode.OK, app.ToString());
        var listed = app.GetProperty("data").GetProperty("certificates").EnumerateArray().Single();
        listed.GetProperty("thumbprint").GetString().Should().Be(cert.Thumbprint);
        listed.GetProperty("kid").GetString().Should().Be(x5t);
        var certId = listed.GetProperty("id").GetGuid();
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/certificates", new { certificate = cert.ExportCertificatePem() })).Status
            .Should().Be(HttpStatusCode.Conflict);

        var oauth = new OAuthHelper(stack);
        Task<TokenResult> TokenAsync(string assertion) => oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials, ["resource"] = StackFixture.SampleApi, ["client_id"] = clientId,
            ["client_assertion_type"] = ClientAssertionTypes.JwtBearer, ["client_assertion"] = assertion,
        });

        // The client is authenticated (no role assigned yet: unauthorized_client comes after authentication), by kid or by x5t.
        (await TokenAsync(Assertion(key, clientId, x5t))).Error.Should().Be(Errors.UnauthorizedClient);
        (await TokenAsync(Assertion(key, clientId, null, Base64UrlEncoder.Encode(SHA256.HashData(cert.RawData))))).Error.Should().Be(Errors.UnauthorizedClient);
        // As certificate-based client libraries sign: kid = hex thumbprint, x5t added by the library.
        using (var withKey = new X509Certificate2(cert))
        {
            var x509 = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = clientId, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
                Claims = new Dictionary<string, object> { ["sub"] = clientId, ["jti"] = Guid.NewGuid().ToString("N") },
                SigningCredentials = new X509SigningCredentials(withKey),
            });
            var viaX509 = await TokenAsync(x509);
            viaX509.Error.Should().Be(Errors.UnauthorizedClient, viaX509.Body.ToString());
        }
        // An assertion that names no certificate, or another key, is not.
        (await TokenAsync(Assertion(key, clientId, null))).Error.Should().Be(Errors.InvalidClient);
        using (var other = RSA.Create(2048))
        {
            (await TokenAsync(Assertion(other, clientId, x5t))).Error.Should().Be(Errors.InvalidClient);
        }

        // The report warns before it ends.
        var (_, report) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/reports/expiring-secrets");
        report.GetProperty("data").EnumerateArray().Should().Contain(x => x.GetProperty("kind").GetString() == "client_certificate" &&
                                                                         x.GetProperty("clientId").GetString() == cert.Thumbprint);

        // Past its end date it is refused, like an expired secret.
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.AppCertificates.IgnoreQueryFilters().Where(c => c.Id == certId)
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.NotAfter, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        var expired = await TokenAsync(Assertion(key, clientId, x5t));
        expired.Error.Should().Be(Errors.InvalidClient);
        expired.Body.ToString().Should().Contain("expired");

        // Removed: the key set no longer holds it.
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{appId}/certificates/{certId}")).Status.Should().Be(HttpStatusCode.OK);
        (await TokenAsync(Assertion(key, clientId, x5t))).Error.Should().Be(Errors.InvalidClient);
    }

    [Fact]
    public async Task A_public_application_takes_no_certificate()
    {
        var admin = await TenantAsync();
        var cookie = await stack.CookieOfAsync(admin);
        var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Phone app", kind = "public", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
        var appId = body.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();
        using var key = RSA.Create(2048);
        using var cert = Cert(key, 20);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/certificates", new { certificate = cert.ExportCertificatePem() })).Status
            .Should().Be(HttpStatusCode.Conflict);
    }

    private async Task<string> TenantAsync()
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        var slug = "c139-" + Guid.NewGuid().ToString("N")[..8];
        var admin = "owner@" + slug + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return admin;
    }
}
