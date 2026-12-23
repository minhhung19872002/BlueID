using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// Certificate-based sign-in (contract 1.42, docs/00 D117, docs/13 row 5i): CAs and policy through the admin API, the certauth host as the proxy
/// would call it, revocation lists signed by the CAs, the single-use code bound to the browser.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class CertificateSignInTests(StackFixture stack)
{
    private const string Domain = "cba.test";
    private const string Admin = "owner@cba.test";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private sealed class Pki : IDisposable
    {
        public required X509Certificate2 Root { get; init; }
        public required X509Certificate2 Issuing { get; init; }
        public required byte[] RootCrl { get; set; }
        public required byte[] IssuingCrl { get; set; }

        public void Dispose()
        {
            Root.Dispose();
            Issuing.Dispose();
        }
    }

    internal static X509Certificate2 Authority(string name, X509Certificate2? parent, bool ec)
    {
        AsymmetricAlgorithm key = ec ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : RSA.Create(2048);
        var req = ec ? new CertificateRequest(name, (ECDsa)key, HashAlgorithmName.SHA256)
            : new CertificateRequest(name, (RSA)key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, parent is not null, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        if (parent is null)
        {
            return req.CreateSelfSigned(Now.AddDays(-1), Now.AddYears(5));
        }

        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(parent, true, false));
        using var cert = req.Create(parent.SubjectName, Signer(parent), Now.AddDays(-1), Now.AddYears(3), RandomNumberGenerator.GetBytes(12));
        return ec ? cert.CopyWithPrivateKey((ECDsa)key) : cert.CopyWithPrivateKey((RSA)key);
    }

    internal static X509Certificate2 Leaf(X509Certificate2 issuer, string? upn, string? email = null, bool clientAuth = true, DateTimeOffset? notAfter = null)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=" + (upn ?? email ?? "nobody"), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        if (upn is not null)
        {
            san.AddUserPrincipalName(upn);
        }

        if (email is not null)
        {
            san.AddEmailAddress(email);
        }

        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(clientAuth ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1")], false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        return req.Create(issuer.SubjectName, Signer(issuer), Now.AddHours(-1), notAfter ?? Now.AddYears(1), RandomNumberGenerator.GetBytes(12));
    }

    /// <summary>Signs with the issuer's own key type (an EC CA issuing RSA certificates and the other way round).</summary>
    private static X509SignatureGenerator Signer(X509Certificate2 issuer) => issuer.GetRSAPrivateKey() is { } rsa
        ? X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1)
        : X509SignatureGenerator.CreateForECDsa(issuer.GetECDsaPrivateKey()!);

    internal static byte[] Crl(X509Certificate2 issuer, params X509Certificate2[] revoked)
    {
        var b = new CertificateRevocationListBuilder();
        foreach (var r in revoked)
        {
            b.AddEntry(r);
        }

        return b.Build(issuer, 1, Now.AddDays(1), HashAlgorithmName.SHA256, issuer.GetRSAPrivateKey() is null ? null : RSASignaturePadding.Pkcs1, Now.AddMinutes(-5));
    }

    internal static string Pem(X509Certificate2 c) => c.ExportCertificatePem();

    /// <summary>Serves the CAs' revocation lists where the admin said they are.</summary>
    private sealed class CrlServer(Pki pki) : HttpMessageHandler
    {
        public bool Down { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var bytes = Down ? null : request.RequestUri!.AbsolutePath switch
            {
                "/root.crl" => pki.RootCrl,
                "/issuing.crl" => pki.IssuingCrl,
                _ => null,
            };
            return Task.FromResult(bytes is null ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
        }
    }

    /// <summary>The certauth step as the proxy calls BlueID: the leaf in a header, with the shared secret.</summary>
    private async Task<(HttpStatusCode Status, string? Location, string Html)> CertAuthAsync(string startLocation, X509Certificate2? leaf, string? secret = StackFixture.CertAuthSecret,
        string host = StackFixture.CertAuthHost)
    {
        var uri = new Uri(startLocation);
        uri.Host.Should().Be(StackFixture.CertAuthHost);
        using var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://{host}{uri.PathAndQuery}");
        // No certificate: what Caddy sends when the browser offered none (it keeps a placeholder it cannot fill).
        req.Headers.Add(CertificateSignIn.HeaderName, leaf is null ? "{http.request.tls.client.certificate_der_base64}" : Convert.ToBase64String(leaf.RawData));

        if (secret is not null)
        {
            req.Headers.Add(CertificateSignIn.SecretHeaderName, secret);
        }

        var res = await c.SendAsync(req);
        return (res.StatusCode, res.Headers.Location?.ToString(), await res.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task People_sign_in_with_a_certificate_from_their_organisations_authority_and_revoked_or_foreign_certificates_are_refused()
    {
        Guid tenant;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("CBA Test", "cba-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            await w.CreateUserAsync(t.Id, new NewUser("alice@" + Domain, "Alice Card", Password: StackFixture.UserPassword), Actor.System, default);
            await w.CreateUserAsync(t.Id, new NewUser("bao@" + Domain, "Bao Card", Password: StackFixture.UserPassword), Actor.System, default);
            tenant = t.Id;
        }

        var root = Authority("CN=CBA Test Root", null, ec: false);
        var issuing = Authority("CN=CBA Test Issuing", root, ec: true);
        using var pki = new Pki { Root = root, Issuing = issuing, RootCrl = Crl(root), IssuingCrl = [] };
        using var alice = Leaf(issuing, "alice@" + Domain);
        using var revoked = Leaf(issuing, "alice@" + Domain);
        using var serverOnly = Leaf(issuing, "alice@" + Domain, clientAuth: false);
        using var bao = Leaf(issuing, "bao@" + Domain, email: "alice@" + Domain);
        using var strangerRoot = Authority("CN=Elsewhere Root", null, ec: false);
        using var stranger = Leaf(strangerRoot, "alice@" + Domain);
        pki.IssuingCrl = Crl(issuing, revoked);
        var crls = new CrlServer(pki);
        stack.FederationTarget = crls;
        try
        {
            var cookie = await stack.CookieOfAsync(Admin);
            const string path = "/admin/v1/certificate-authorities";
            (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/policies/certificate-auth")).Body.GetProperty("data").GetProperty("available").GetBoolean().Should().BeTrue();
            var (noRoot, noRootBody) = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/certificate-auth", new { enabled = true, userBinding = "UPN", multiFactor = false });
            noRoot.Should().Be(HttpStatusCode.BadRequest);
            noRootBody.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("certificate_auth_no_root");

            async Task<string?> RefusedAsync(object body)
            {
                var (s, b) = await stack.ApiAsync(cookie, HttpMethod.Post, path, body);
                s.Should().Be(HttpStatusCode.BadRequest, b.ToString());
                return b.GetProperty("errors")[0].GetProperty("code").GetString();
            }

            (await RefusedAsync(new { name = "Leaf", certificate = Pem(alice) })).Should().Be("certificate_authority_invalid", "not a CA");
            using (var rsa = root.GetRSAPrivateKey()!)
            {
                (await RefusedAsync(new { name = "With key", certificate = Pem(root) + rsa.ExportPkcs8PrivateKeyPem() })).Should().Be("certificate_private_key");
            }

            var (rs, rootDto) = await stack.ApiAsync(cookie, HttpMethod.Post, path, new { name = "Root", certificate = Pem(root), crlUrl = "http://pki.cba.test/root.crl" });
            rs.Should().Be(HttpStatusCode.OK, rootDto.ToString());
            rootDto.GetProperty("data").GetProperty("isRoot").GetBoolean().Should().BeTrue();
            rootDto.GetProperty("data").GetProperty("crl").GetString().Should().Be("PENDING");
            var (iss, issDto) = await stack.ApiAsync(cookie, HttpMethod.Post, path,
                new { name = "Issuing", certificate = Convert.ToBase64String(issuing.RawData), crlUrl = "http://pki.cba.test/issuing.crl" });
            iss.Should().Be(HttpStatusCode.OK, issDto.ToString());
            issDto.GetProperty("data").GetProperty("isRoot").GetBoolean().Should().BeFalse();
            var issuingId = issDto.GetProperty("data").GetProperty("id").GetGuid();
            (await stack.ApiAsync(cookie, HttpMethod.Post, path, new { name = "Again", certificate = Pem(root) })).Status.Should().Be(HttpStatusCode.Conflict);
            (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/certificate-auth", new { enabled = true, userBinding = "UPN", multiFactor = false }))
                .Status.Should().Be(HttpStatusCode.OK);

            // The password step offers the way in; the link starts at the certauth host with a nonce cookie on this host.
            async Task<(Browser B, string Start)> StartAsync(string user)
            {
                var b = new Browser(stack);
                await b.GetAsync("/login?ui_locales=en");
                await b.PostAsync("/login?handler=Name&ui_locales=en", ("UserName", user));
                b.Html.Should().Contain("id=\"login-certificate\"");
                await b.GetAsync($"/login?handler=Certificate&user={Uri.EscapeDataString(user)}&ReturnUrl=%2Fportal%2Fapps");
                b.Status.Should().Be(HttpStatusCode.Redirect);
                b.Location.Should().StartWith($"https://{StackFixture.CertAuthHost}/login/certificate?t=");
                return (b, b.Location!);
            }

            var (browser, start) = await StartAsync("alice@" + Domain);
            using (browser)
            {
                (await CertAuthAsync(start, alice, secret: null)).Status.Should().Be(HttpStatusCode.NotFound, "only the proxy, with its secret, reaches the page");
                (await CertAuthAsync(start, alice, secret: "wrong-secret-wrong-secret-wrong-secret")).Status.Should().Be(HttpStatusCode.NotFound);
                (await CertAuthAsync(start.Replace("/login/certificate", "/portal/", StringComparison.Ordinal), alice)).Status.Should().Be(HttpStatusCode.NotFound,
                    "the certauth host serves nothing else");

                async Task<string> RefusalAsync(X509Certificate2? leaf)
                {
                    var (s, _, html) = await CertAuthAsync(start, leaf);
                    s.Should().Be(HttpStatusCode.OK);
                    return html;
                }

                (await RefusalAsync(null)).Should().Contain("did not offer a certificate");
                (await RefusalAsync(stranger)).Should().Contain("does not trust the authority");
                (await RefusalAsync(revoked)).Should().Contain("has been revoked");
                (await RefusalAsync(serverOnly)).Should().Contain("not meant for signing in");
                (await RefusalAsync(bao)).Should().Contain("belongs to another account", "the UPN binding reads the UPN, not the e-mail");

                var (ok, location, _) = await CertAuthAsync(start, alice);
                ok.Should().Be(HttpStatusCode.Redirect);
                location.Should().StartWith("http://id.test/login/certificate/complete?code=");
                var complete = new Uri(location!).PathAndQuery;

                // The code is this browser's and works once.
                using (var other = new Browser(stack))
                {
                    await other.GetAsync(complete);
                    other.Session.Should().BeNull();
                    other.Html.Should().Contain("id=\"certificate-error\"");
                }

                await browser.GetAsync(complete);
                browser.Status.Should().Be(HttpStatusCode.Redirect, browser.Html);
                browser.Location.Should().Be("/portal/apps");
                browser.Session.Should().NotBeNull();
            }

            await using (var scope = stack.WebScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
                var session = await db.Sessions.IgnoreQueryFilters().Where(s => s.TenantId == tenant).OrderByDescending(s => s.CreatedAt).FirstAsync();
                JsonSerializer.Deserialize<string[]>(session.Amr).Should().Equal("swk");
                (await db.CertificateAuthorities.IgnoreQueryFilters().SingleAsync(c => c.Id == issuingId)).CrlNextUpdate.Should().NotBeNull("the list was fetched and kept");
            }

            // A revocation list that cannot be had refuses the sign-in (fail closed): a new address drops the kept list.
            crls.Down = true;
            (await stack.ApiAsync(cookie, HttpMethod.Put, $"{path}/{issuingId}", new { name = "Issuing", crlUrl = "http://pki.cba.test/issuing.crl?v=2" })).Status
                .Should().Be(HttpStatusCode.OK);
            var (b2, start2) = await StartAsync("alice@" + Domain);
            using (b2)
            {
                (await CertAuthAsync(start2, alice)).Html.Should().Contain("could not be checked");
                crls.Down = false;

                // The organisation counts a certificate as two factors: amr carries mfa.
                (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/certificate-auth", new { enabled = true, userBinding = "UPN", multiFactor = true }))
                    .Status.Should().Be(HttpStatusCode.OK);
                var (_, loc, _) = await CertAuthAsync(start2, alice);
                await b2.GetAsync(new Uri(loc!).PathAndQuery);
                b2.Session.Should().NotBeNull(b2.Html);
            }

            await using (var scope = stack.WebScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
                var session = await db.Sessions.IgnoreQueryFilters().Where(s => s.TenantId == tenant).OrderByDescending(s => s.CreatedAt).FirstAsync();
                JsonSerializer.Deserialize<string[]>(session.Amr).Should().Equal("swk", "mfa");
            }

            // Removing the last root switches the policy off rather than leaving a way in that cannot work.
            var rootId = rootDto.GetProperty("data").GetProperty("id").GetGuid();
            (await stack.ApiAsync(cookie, HttpMethod.Delete, $"{path}/{rootId}")).Status.Should().Be(HttpStatusCode.OK);
            (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/policies/certificate-auth")).Body.GetProperty("data").GetProperty("enabled").GetBoolean().Should().BeFalse();
        }
        finally
        {
            stack.FederationTarget = null;
        }
    }
}
