using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 6.5 "bí mật và chứng chỉ… cảnh báo trước khi hết": the report covers application secrets and certificates.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12ExpiringTests(StackFixture stack)
{
    [Fact]
    public async Task The_expiring_report_names_a_customer_idp_certificate_that_ends_soon()
    {
        var slug = "exp" + Guid.NewGuid().ToString("N")[..8];
        var adminUpn = "admin@" + slug + ".test";
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Expiring Org", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
            var admin = await w.CreateUserAsync(tenant.Id, new NewUser(adminUpn, "Org Admin", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
        }

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=idp." + slug + ".test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
        var metadata = $"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.{slug}.test"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(cert.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.{slug}.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>""";
        var cookie = await stack.CookieOfAsync(adminUpn);
        var (created, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/federation/providers",
            new { name = "Partner SAML", type = "saml", jitProvisioning = false, trustMfa = false, enabled = true, metadataXml = metadata });
        created.Should().Be(HttpStatusCode.OK, body.ToString());

        var (status, report) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/reports/expiring-secrets");
        status.Should().Be(HttpStatusCode.OK, report.ToString());
        var item = report.GetProperty("data").EnumerateArray().Single(x => x.GetProperty("kind").GetString() == "idp_signing_certificate");
        item.GetProperty("name").GetString().Should().Be("Partner SAML");
        item.GetProperty("clientId").GetString().Should().Be(cert.Thumbprint);
        item.GetProperty("expired").GetBoolean().Should().BeFalse();

        // The overview counts it too.
        var (_, overview) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/overview");
        overview.GetProperty("data").GetProperty("expiringSecrets").GetInt32().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task The_expiring_report_names_a_saml_application_certificate_that_ends_soon()
    {
        // BUG-135: the certificates a SAML application registers (docs/00 D51) were missing from the report.
        var slug = "exa" + Guid.NewGuid().ToString("N")[..8];
        var adminUpn = "admin@" + slug + ".test";
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Expiring Apps Org", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
            var admin = await w.CreateUserAsync(tenant.Id, new NewUser(adminUpn, "Org Admin", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
        }

        static X509Certificate2 Cert(string cn, int days)
        {
            using var key = RSA.Create(2048);
            var req = new CertificateRequest("CN=" + cn, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(days));
        }

        using var signing = Cert("sp-sign." + slug + ".test", 12);
        using var encryption = Cert("sp-enc." + slug + ".test", 300);
        var entity = $"https://payroll.{slug}.test";
        var metadata = $"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity}"><md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(signing.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(encryption.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{entity}/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>""";
        var cookie = await stack.CookieOfAsync(adminUpn);
        var (created, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/enterprise-apps/saml",
            new { name = "Payroll", metadataXml = metadata, assignmentRequired = false, enabled = true });
        created.Should().Be(HttpStatusCode.OK, body.ToString());

        var (status, report) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/reports/expiring-secrets");
        status.Should().Be(HttpStatusCode.OK, report.ToString());
        var items = report.GetProperty("data").EnumerateArray().ToList();
        var item = items.Single(x => x.GetProperty("kind").GetString() == "saml_app_signing_certificate");
        item.GetProperty("name").GetString().Should().Be("Payroll");
        item.GetProperty("clientId").GetString().Should().Be(signing.Thumbprint);
        item.GetProperty("expired").GetBoolean().Should().BeFalse();
        items.Should().NotContain(x => x.GetProperty("kind").GetString() == "saml_app_encryption_certificate", "that one lasts beyond the 30 days");

        var (_, longer) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/reports/expiring-secrets?days=365");
        longer.GetProperty("data").EnumerateArray().Should().Contain(x => x.GetProperty("kind").GetString() == "saml_app_encryption_certificate");
    }
}
