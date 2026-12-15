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
    public async Task A_rotated_secret_overlaps_the_old_one_and_redirect_uris_can_change()
    {
        // Contract 1.40, docs/00 D86, docs/13 rows 9b, 9c.
        var admin = await TenantAsync();
        var cookie = await stack.CookieOfAsync(admin);
        var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Rotating app", kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
        var appId = body.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();
        var clientId = body.GetProperty("data").GetProperty("app").GetProperty("clientId").GetString()!;
        var first = body.GetProperty("data").GetProperty("clientSecret").GetString()!;
        var oauth = new OAuthHelper(stack);
        // Authenticated = unauthorized_client (no application role assigned yet); a wrong secret = invalid_client.
        Task<TokenResult> TokenAsync(string secret) => oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = GrantTypes.ClientCredentials, ["resource"] = StackFixture.SampleApi,
        }, (clientId, secret));
        (await TokenAsync(first)).Error.Should().Be(Errors.UnauthorizedClient);

        // Out-of-range overlap refused.
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/secret", new { secretDays = 90, keepPreviousDays = 31 })).Status
            .Should().Be(HttpStatusCode.BadRequest);

        var (rotated, r1) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/secret", new { secretDays = 90, keepPreviousDays = 7 });
        rotated.Should().Be(HttpStatusCode.OK, r1.ToString());
        var second = r1.GetProperty("data").GetProperty("clientSecret").GetString()!;
        r1.GetProperty("data").GetProperty("app").GetProperty("previousSecretExpiresAt").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(7), TimeSpan.FromMinutes(5));
        (await TokenAsync(second)).Error.Should().Be(Errors.UnauthorizedClient);
        (await TokenAsync(first)).Error.Should().Be(Errors.UnauthorizedClient, "the old secret keeps working during the overlap");
        (await TokenAsync("not-" + first)).Error.Should().Be(Errors.InvalidClient);

        // The overlap ends at its date.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters().Where(a => a.Id == appId)
                .ExecuteUpdateAsync(u => u.SetProperty(a => a.PreviousSecretExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)));
        }

        (await TokenAsync(first)).Error.Should().Be(Errors.InvalidClient);

        // A rotation without overlap ends the old secret at once; ending the overlap by hand works too.
        var (_, r2) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/secret", new { secretDays = 90, keepPreviousDays = 3 });
        var third = r2.GetProperty("data").GetProperty("clientSecret").GetString()!;
        (await TokenAsync(second)).Error.Should().Be(Errors.UnauthorizedClient);
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{appId}/secret/previous")).Status.Should().Be(HttpStatusCode.OK);
        (await TokenAsync(second)).Error.Should().Be(Errors.InvalidClient);
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/applications/{appId}/secret/previous")).Status.Should().Be(HttpStatusCode.NotFound);
        var (_, r3) = await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/applications/{appId}/secret", new { secretDays = 90 });
        (await TokenAsync(third)).Error.Should().Be(Errors.InvalidClient);
        (await TokenAsync(r3.GetProperty("data").GetProperty("clientSecret").GetString()!)).Error.Should().Be(Errors.UnauthorizedClient);

        // Redirect URIs (9b): exact URIs only, replaced as a whole; sign-out addresses too.
        const string moved = "https://app.c139.example/signin-oidc";
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{appId}/redirect-uris", new { redirectUris = new[] { "https://*.example/cb" } })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{appId}/redirect-uris", new { redirectUris = Array.Empty<string>() })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        var (changed, app) = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{appId}/redirect-uris",
            new { redirectUris = new[] { moved }, postLogoutRedirectUris = new[] { "https://app.c139.example/" } });
        changed.Should().Be(HttpStatusCode.OK, app.ToString());
        app.GetProperty("data").GetProperty("redirectUris").EnumerateArray().Select(x => x.GetString()).Should().Equal(moved);
        app.GetProperty("data").GetProperty("postLogoutRedirectUris").EnumerateArray().Select(x => x.GetString()).Should().Equal("https://app.c139.example/");
        using var http = stack.Web.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var old = await http.GetAsync($"/connect/authorize?client_id={clientId}&response_type=code&scope=openid&redirect_uri={Uri.EscapeDataString(OAuthHelper.Redirect)}" +
                                      "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=s");
        old.Headers.Location!.ToString().Should().StartWith("/oauth-error", "the old address is not registered any more and is never redirected to");
        var now = await http.GetAsync($"/connect/authorize?client_id={clientId}&response_type=code&scope=openid&redirect_uri={Uri.EscapeDataString(moved)}" +
                                      "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&state=s");
        now.Headers.Location!.ToString().Should().NotStartWith("/oauth-error");
    }

    [Fact]
    public async Task An_organisations_oidc_application_with_a_home_page_is_in_the_launcher_of_the_people_allowed()
    {
        // Contract 1.40, docs/13 row 3a.
        var admin = await TenantAsync();
        var cookie = await stack.CookieOfAsync(admin);
        var (_, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Expense portal", kind = "public", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
        var appId = body.GetProperty("data").GetProperty("app").GetProperty("id").GetGuid();
        async Task<List<string?>> LaunchAsync(string who) =>
            (await stack.ApiAsync(await stack.CookieOfAsync(who), HttpMethod.Get, "/me/v1/launch")).Body.GetProperty("data").EnumerateArray()
            .Where(x => x.GetProperty("kind").GetString() == "oidc").Select(x => x.GetProperty("launchUrl").GetString()).ToList();

        (await LaunchAsync(admin)).Should().BeEmpty("no home page, not in the launcher");
        foreach (var bad in new[] { "javascript:alert(1)", "http://expenses.example/", "https://user@expenses.example/", "https://expenses.example/#x" })
        {
            (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{appId}/home-page", new { homePageUrl = bad })).Status
                .Should().Be(HttpStatusCode.BadRequest, bad);
        }

        var (set, app) = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{appId}/home-page", new { homePageUrl = "https://expenses.example/start" });
        set.Should().Be(HttpStatusCode.OK, app.ToString());
        app.GetProperty("data").GetProperty("homePageUrl").GetString().Should().Be("https://expenses.example/start");
        (await LaunchAsync(admin)).Should().Equal("https://expenses.example/start");

        // Assignment required and the administrator not assigned: gone from their launcher.
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/enterprise-apps/oidc/{appId}/assignment-required", new { required = true })).Status
            .Should().Be(HttpStatusCode.OK);
        (await LaunchAsync(admin)).Should().BeEmpty();
        var adminId = (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1")).Body.GetProperty("data").GetProperty("user").GetProperty("id").GetGuid();
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/enterprise-apps/{appId}/assignments", new { userId = adminId })).Status.Should().Be(HttpStatusCode.OK);
        (await LaunchAsync(admin)).Should().Equal("https://expenses.example/start");

        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/applications/{appId}/home-page", new { homePageUrl = (string?)null })).Status.Should().Be(HttpStatusCode.OK);
        (await LaunchAsync(admin)).Should().BeEmpty();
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
