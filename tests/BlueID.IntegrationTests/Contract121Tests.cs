using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.21 (docs/05, docs/00 D51): SAML Single Logout both ways, signed AuthnRequests (checked as IdP, sent as SP), encrypted
/// assertions (sent as IdP, read as SP), and the administration fields that switch them on.
/// </summary>
[Collection(StackCollection.Name)]
public sealed partial class Contract121Tests(StackFixture stack)
{
    private const string Domain = "c121.test";
    private const string FedDomain = "c121-fed.test";
    private const string Admin = "owner@c121.test";
    private const string Member = "lan@c121.test";
    private const string AppEntity = "https://sp.c121.example/metadata";
    private const string AppAcs = "https://sp.c121.example/acs";
    private const string AppSlo = "https://sp.c121.example/slo";
    private const string IdpEntity = "https://idp.c121.test/realms/partner";
    private const string IdpSso = "https://idp.c121.test/sso";
    private const string IdpSlo = "https://idp.c121.test/slo";
    private const string SpEntity = StackFixture.Issuer + "federation/saml/metadata";
    private const string SpAcs = StackFixture.Issuer + "federation/saml/acs";
    private const string SpSlo = StackFixture.Issuer + "federation/saml/slo";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static readonly X509Certificate2 AppSigning = MakeCert("CN=sp.c121.example signing");
    private static readonly X509Certificate2 AppEncryption = MakeCert("CN=sp.c121.example encryption");
    private static readonly X509Certificate2 IdpCert = MakeCert("CN=idp.c121.test");
    private static Guid _tenant;
    private static Guid _app;
    private static Guid _provider;

    private static X509Certificate2 MakeCert(string name)
    {
        using var rsa = RSA.Create(2048);
        return new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static string Der(X509Certificate2 c) => Convert.ToBase64String(c.RawData);

    private async Task SetUpAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenant != Guid.Empty)
            {
                return;
            }

            Guid fedDomain;
            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                var t = await w.CreateTenantAsync("Contract 121", "c121-test", TenantType.Customer, "en", "UTC", Actor.System, default);
                await w.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
                fedDomain = (await w.AddDomainAsync(t.Id, FedDomain, true, false, Actor.System, default)).Id;
                var admin = await w.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
                await w.CreateUserAsync(t.Id, new NewUser(Member, "Lan Pham", Password: StackFixture.UserPassword), Actor.System, default);
                _tenant = t.Id;
            }

            var cookie = await stack.CookieOfAsync(Admin);
            // The application registers through its SP metadata: ACS, SLO, signing and encryption certificates.
            var spMetadata = $"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{AppEntity}"><md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Der(AppSigning)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Der(AppEncryption)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{AppSlo}"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{AppAcs}" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>""";
            var (s, app) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/enterprise-apps/saml",
                new { name = "Payroll", metadataXml = spMetadata, assignmentRequired = false, enabled = true });
            s.Should().Be(HttpStatusCode.OK, app.ToString());
            _app = app.GetProperty("data").GetProperty("id").GetGuid();

            var idpMetadata = $"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IdpEntity}"><md:IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Der(IdpCert)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{IdpSlo}"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{IdpSso}"/></md:IDPSSODescriptor></md:EntityDescriptor>""";
            var (s1, provider) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/federation/providers",
                new { name = "Partner SAML", type = "saml", jitProvisioning = true, trustMfa = true, enabled = true, metadataXml = idpMetadata });
            s1.Should().Be(HttpStatusCode.OK, provider.ToString());
            _provider = provider.GetProperty("data").GetProperty("id").GetGuid();
            (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/federation/domains/{fedDomain}", new { providerId = _provider })).Status
                .Should().Be(HttpStatusCode.OK);
        }
        finally
        {
            Lock.Release();
        }
    }

    // ---- a browser that keeps its cookies by hand (no redirects followed) ----

    private sealed class Browser(StackFixture stack) : IDisposable
    {
        private readonly HttpClient _c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        public Dictionary<string, string> Cookies { get; } = [];

        public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string url, Dictionary<string, string>? form = null)
        {
            using var req = new HttpRequestMessage(method, url);
            if (form is not null)
            {
                req.Content = new FormUrlEncodedContent(form);
            }

            if (Cookies.Count > 0)
            {
                req.Headers.Add("Cookie", string.Join("; ", Cookies.Select(c => c.Key + "=" + c.Value)));
            }

            var res = await _c.SendAsync(req);
            foreach (var line in res.Headers.TryGetValues("Set-Cookie", out var sc) ? sc : [])
            {
                var pair = line.Split(';')[0];
                var eq = pair.IndexOf('=', StringComparison.Ordinal);
                var (name, value) = (pair[..eq], pair[(eq + 1)..]);
                if (value.Length == 0 || line.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
                {
                    Cookies.Remove(name);
                }
                else
                {
                    Cookies[name] = value;
                }
            }

            return res;
        }

        public Task<HttpResponseMessage> GetAsync(string url) => SendAsync(HttpMethod.Get, url);

        public void Dispose() => _c.Dispose();
    }

    private static string PathOf(string url) => new Uri(url).PathAndQuery;

    [GeneratedRegex("name=\"SAMLResponse\" value=\"([^\"]+)\"")]
    private static partial Regex ResponseField();

    [GeneratedRegex("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"")]
    private static partial Regex TokenField();

    [GeneratedRegex("url=([^\"]+)\"")]
    private static partial Regex RefreshTarget();

    private async Task<X509Certificate2> TenantIdpCertAsync()
    {
        using var b = new Browser(stack);
        var xml = await (await b.GetAsync($"/saml/{_tenant}/metadata")).Content.ReadAsStringAsync();
        xml.Should().Contain($"<md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"http://id.test/saml/{_tenant}/slo\"");
        return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(SamlMessages.ReadIdpMetadata(xml).Certificates[0]));
    }

    /// <summary>The application signs in a browser that already has a BlueID session; returns the decrypted assertion.</summary>
    private async Task<SamlAssertion> AppSignInAsync(Browser b)
    {
        using var key = AppSigning.GetRSAPrivateKey()!;
        var (url, requestId) = SamlMessages.AuthnRequest($"http://id.test/saml/{_tenant}/sso", AppEntity, AppAcs, "r1", DateTimeOffset.UtcNow, key);
        var page = await b.GetAsync(PathOf(url));
        page.StatusCode.Should().Be(HttpStatusCode.OK, page.Headers.Location?.ToString());
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync());
        var response = ResponseField().Match(html).Groups[1].Value;
        var idp = await TenantIdpCertAsync();
        var expect = new SamlExpectation($"http://id.test/saml/{_tenant}", [idp], AppEntity, AppAcs, requestId, DateTimeOffset.UtcNow);
        // Encrypted to the application: without its key the assertion cannot be read.
        ((Action)(() => SamlResponseValidator.Validate(response, expect))).Should().Throw<SamlException>();
        using var decrypt = AppEncryption.GetRSAPrivateKey()!;
        var assertion = SamlResponseValidator.Validate(response, expect with { DecryptionKeys = [decrypt] });
        assertion.Encrypted.Should().BeTrue();
        return assertion;
    }

    private async Task<Guid> SessionOfAsync(string cookieValue)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var user = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == Member);
        return await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == user.Id && s.RevokedAt == null).OrderByDescending(s => s.CreatedAt)
            .Select(s => s.Id).FirstAsync();
    }

    private async Task<bool> EndedAsync(Guid session)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters()
            .Where(s => s.Id == session).Select(s => s.RevokedAt != null).SingleAsync();
    }

    private static SamlLogoutMessage Message(string location, string parameter, X509Certificate2 signer)
    {
        var query = new Uri(location).Query;
        SamlBinding.VerifyRedirect(query, parameter, [signer]).Should().BeTrue("BlueID signs its logout messages");
        return SamlLogout.Parse(SamlBinding.ReadRedirect(QueryHelpers.ParseQuery(query)[parameter]!)!)!;
    }

    [Fact]
    public async Task An_application_with_a_signing_certificate_must_sign_and_receives_encrypted_assertions()
    {
        await SetUpAsync();
        using var b = new Browser(stack);
        var signIn = await stack.SignInAsync(Member, StackFixture.UserPassword);
        b.Cookies["bid_session"] = signIn.Cookie!.Split('=', 2)[1];

        // Unsigned, or signed by another key: refused.
        var (unsigned, _) = SamlMessages.AuthnRequest($"http://id.test/saml/{_tenant}/sso", AppEntity, AppAcs, "r0", DateTimeOffset.UtcNow);
        (await b.GetAsync(PathOf(unsigned))).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_request_unsigned");
        using (var other = RSA.Create(2048))
        {
            var (forged, _) = SamlMessages.AuthnRequest($"http://id.test/saml/{_tenant}/sso", AppEntity, AppAcs, "r0", DateTimeOffset.UtcNow, other);
            (await b.GetAsync(PathOf(forged))).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_request_unsigned");
        }

        var assertion = await AppSignInAsync(b);
        assertion.NameId.Should().Be(Member);
        assertion.SessionIndex.Should().NotBeNullOrEmpty();
        await using var scope = stack.WebScope();
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().SamlAppSessions.IgnoreQueryFilters().CountAsync(x => x.AppId == _app && x.NameId == Member))
            .Should().BeGreaterThan(0, "the sign-in is remembered for Single Logout");
    }

    [Fact]
    public async Task A_signed_logout_request_from_the_application_ends_the_session_once()
    {
        await SetUpAsync();
        using var b = new Browser(stack);
        var signIn = await stack.SignInAsync(Member, StackFixture.UserPassword);
        b.Cookies["bid_session"] = signIn.Cookie!.Split('=', 2)[1];
        var session = await SessionOfAsync(signIn.Cookie);
        var assertion = await AppSignInAsync(b);
        var slo = $"http://id.test/saml/{_tenant}/slo";

        // Unsigned: refused, nothing ends.
        var id = SamlLogout.NewId();
        var request = SamlLogout.Request(id, AppEntity, slo, assertion.NameId, assertion.NameIdFormat, null, null, assertion.SessionIndex, DateTimeOffset.UtcNow);
        (await b.GetAsync(PathOf(SamlBinding.RedirectUrl(slo, "SAMLRequest", request, "back", null)))).Headers.Location!.ToString()
            .Should().Be("/oauth-error?error=saml_logout_refused");
        (await EndedAsync(session)).Should().BeFalse();

        // Sent to another address: refused.
        using var key = AppSigning.GetRSAPrivateKey()!;
        var elsewhere = SamlLogout.Request(SamlLogout.NewId(), AppEntity, "https://elsewhere.example/slo", assertion.NameId, assertion.NameIdFormat, null, null,
            assertion.SessionIndex, DateTimeOffset.UtcNow);
        (await b.GetAsync(PathOf(SamlBinding.RedirectUrl(slo, "SAMLRequest", elsewhere, null, key)))).Headers.Location!.ToString()
            .Should().Be("/oauth-error?error=saml_logout_refused");

        // Signed: the session ends, the cookie goes, the application gets a signed LogoutResponse with its RelayState.
        var url = PathOf(SamlBinding.RedirectUrl(slo, "SAMLRequest", request, "back", key));
        var res = await b.GetAsync(url);
        res.StatusCode.Should().Be(HttpStatusCode.Redirect);
        var location = res.Headers.Location!.ToString();
        location.Should().StartWith(AppSlo + "?SAMLResponse=");
        QueryHelpers.ParseQuery(new Uri(location).Query)["RelayState"].ToString().Should().Be("back");
        var answer = Message(location, "SAMLResponse", await TenantIdpCertAsync());
        answer.IsRequest.Should().BeFalse();
        answer.InResponseTo.Should().Be(id);
        answer.Success.Should().BeTrue();
        (await EndedAsync(session)).Should().BeTrue();
        b.Cookies.Should().NotContainKey("bid_session");

        // The same request again: used once.
        (await b.GetAsync(url)).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_logout_refused");
    }

    // ---- BlueID as SP ----

    private static string SignedXml(XmlDocument doc, XmlElement element, X509Certificate2 cert)
    {
        var signed = new SignedXml(element) { SigningKey = cert.GetRSAPrivateKey() };
        signed.SignedInfo!.CanonicalizationMethod = System.Security.Cryptography.Xml.SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = System.Security.Cryptography.Xml.SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + element.GetAttribute("ID")) { DigestMethod = System.Security.Cryptography.Xml.SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        element.InsertAfter(doc.ImportNode(signed.GetXml(), true), element.GetElementsByTagName("Issuer", SamlResponseValidator.Assertion)[0]);
        return doc.OuterXml;
    }

    private async Task<X509Certificate2> SpCertAsync()
    {
        using var b = new Browser(stack);
        var xml = await (await b.GetAsync("/federation/saml/metadata")).Content.ReadAsStringAsync();
        var sp = SamlMessages.ReadSpMetadata(xml);
        sp.SloUrl.Should().Be(SpSlo);
        sp.EncryptionCertificate.Should().NotBeNull();
        return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(sp.SigningCertificate!));
    }

    /// <summary>Signs in through the partner IdP: signed AuthnRequest out, encrypted assertion back.</summary>
    private async Task FederatedSignInAsync(Browser b, string subject, string? sessionIndex)
    {
        var start = await b.GetAsync($"/federation/{_provider}/start?ReturnUrl=%2Fportal%2F");
        var location = start.Headers.Location!.ToString();
        location.Should().StartWith(IdpSso + "?SAMLRequest=");
        var spCert = await SpCertAsync();
        SamlBinding.VerifyRedirect(new Uri(location).Query, "SAMLRequest", [spCert]).Should().BeTrue("the IdP wants signed AuthnRequests");
        var q = QueryHelpers.ParseQuery(new Uri(location).Query);
        var requestId = SamlBinding.ReadRedirect(q["SAMLRequest"]!)!.DocumentElement!.GetAttribute("ID");

        var now = DateTimeOffset.UtcNow;
        string T(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
        var assertionId = "_a" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var a = new XmlDocument { PreserveWhitespace = true };
        a.LoadXml($"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertionId}" Version="2.0" IssueInstant="{T(now)}"><saml:Issuer>{IdpEntity}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{subject}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{requestId}" Recipient="{SpAcs}" NotOnOrAfter="{T(now.AddMinutes(5))}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{T(now.AddMinutes(-1))}" NotOnOrAfter="{T(now.AddMinutes(5))}"><saml:AudienceRestriction><saml:Audience>{SpEntity}</saml:Audience></saml:AudienceRestriction></saml:Conditions>{(sessionIndex is null ? "" : $"<saml:AuthnStatement AuthnInstant=\"{T(now)}\" SessionIndex=\"{sessionIndex}\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>")}<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{subject}@{FedDomain}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="name"><saml:AttributeValue>Partner Person</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>""");
        var signedAssertion = SignedXml(a, a.DocumentElement!, IdpCert);
        var encrypted = SamlEncryption.Encrypt(signedAssertion, spCert, SamlEncryptionMethod.Aes256Gcm);
        var r = new XmlDocument { PreserveWhitespace = true };
        r.LoadXml($"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{assertionId}" Version="2.0" IssueInstant="{T(now)}" Destination="{SpAcs}" InResponseTo="{requestId}"><saml:Issuer>{IdpEntity}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{encrypted}</samlp:Response>""");
        var response = Convert.ToBase64String(Encoding.UTF8.GetBytes(SignedXml(r, r.DocumentElement!, IdpCert)));
        var acs = await b.SendAsync(HttpMethod.Post, "/federation/saml/acs", new() { ["SAMLResponse"] = response, ["RelayState"] = q["RelayState"]! });
        acs.StatusCode.Should().Be(HttpStatusCode.Redirect);
        acs.Headers.Location!.ToString().Should().Be("/portal/");
        b.Cookies.Should().ContainKey("bid_session");
    }

    private async Task<Guid> FederatedSessionAsync(string subject)
    {
        await using var scope = stack.WebScope();
        var row = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().FederatedSessions.IgnoreQueryFilters()
            .Where(f => f.ProviderId == _provider && f.NameId == subject).OrderByDescending(f => f.CreatedAt).FirstAsync();
        return row.SessionId;
    }

    [Fact]
    public async Task The_partner_idp_logs_the_person_out_of_blueid_with_a_signed_request()
    {
        await SetUpAsync();
        using var b = new Browser(stack);
        await FederatedSignInAsync(b, "p-001", "idx-p-001");
        var session = await FederatedSessionAsync("p-001");

        // Signed by someone else: nothing ends.
        var id = SamlLogout.NewId();
        var request = SamlLogout.Request(id, IdpEntity, SpSlo, "p-001", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", null, null, "idx-p-001",
            DateTimeOffset.UtcNow);
        using (var other = RSA.Create(2048))
        {
            (await b.GetAsync(PathOf(SamlBinding.RedirectUrl(SpSlo, "SAMLRequest", request, null, other)))).Headers.Location!.ToString().Should().Be("/logout");
        }

        (await EndedAsync(session)).Should().BeFalse();

        // Another SessionIndex: not this session.
        using var key = IdpCert.GetRSAPrivateKey()!;
        var otherIndex = SamlLogout.Request(SamlLogout.NewId(), IdpEntity, SpSlo, "p-001", null, null, null, "idx-other", DateTimeOffset.UtcNow);
        var r0 = await b.GetAsync(PathOf(SamlBinding.RedirectUrl(SpSlo, "SAMLRequest", otherIndex, null, key)));
        r0.Headers.Location!.ToString().Should().StartWith(IdpSlo + "?SAMLResponse=");
        (await EndedAsync(session)).Should().BeFalse();

        var res = await b.GetAsync(PathOf(SamlBinding.RedirectUrl(SpSlo, "SAMLRequest", request, "rs", key)));
        var location = res.Headers.Location!.ToString();
        location.Should().StartWith(IdpSlo + "?SAMLResponse=");
        var answer = Message(location, "SAMLResponse", await SpCertAsync());
        answer.InResponseTo.Should().Be(id);
        answer.Success.Should().BeTrue();
        (await EndedAsync(session)).Should().BeTrue();
        b.Cookies.Should().NotContainKey("bid_session");
    }

    [Fact]
    public async Task A_sign_in_without_session_index_is_ended_by_any_index_of_that_name()
    {
        // Keycloak can send assertions without AuthnStatement, then a SessionIndex in its LogoutRequest (real check, docs/00 D51).
        await SetUpAsync();
        using var b = new Browser(stack);
        await FederatedSignInAsync(b, "p-003", null);
        var session = await FederatedSessionAsync("p-003");
        using var key = IdpCert.GetRSAPrivateKey()!;
        var request = SamlLogout.Request(SamlLogout.NewId(), IdpEntity, SpSlo, "p-003", null, null, null, "kc-index::client", DateTimeOffset.UtcNow);
        (await b.GetAsync(PathOf(SamlBinding.RedirectUrl(SpSlo, "SAMLRequest", request, null, key)))).Headers.Location!.ToString()
            .Should().StartWith(IdpSlo + "?SAMLResponse=");
        (await EndedAsync(session)).Should().BeTrue();
    }

    [Fact]
    public async Task Signing_out_of_blueid_walks_the_saml_application_and_the_partner_idp_then_ends_at_the_logout_page()
    {
        await SetUpAsync();
        using var b = new Browser(stack);
        await FederatedSignInAsync(b, "p-002", "idx-p-002");
        var session = await FederatedSessionAsync("p-002");
        // Same browser signs in to the SAML application (the person is the JIT-created partner user).
        using var key = AppSigning.GetRSAPrivateKey()!;
        var (url, _) = SamlMessages.AuthnRequest($"http://id.test/saml/{_tenant}/sso", AppEntity, AppAcs, "r2", DateTimeOffset.UtcNow, key);
        (await b.GetAsync(PathOf(url))).StatusCode.Should().Be(HttpStatusCode.OK);

        var page = await b.GetAsync("/logout");
        var token = TokenField().Match(await page.Content.ReadAsStringAsync()).Groups[1].Value;
        var posted = await b.SendAsync(HttpMethod.Post, "/logout", new() { ["__RequestVerificationToken"] = token });
        posted.StatusCode.Should().Be(HttpStatusCode.OK, "a form POST continues by meta refresh (form-action)");
        RefreshTarget().Match(await posted.Content.ReadAsStringAsync()).Groups[1].Value.Should().Be("/saml-logout/next");
        (await EndedAsync(session)).Should().BeTrue("sessions end before the walk starts");

        var idpCert = await TenantIdpCertAsync();
        var spCert = await SpCertAsync();
        var seen = new List<string>();
        var next = await b.GetAsync("/saml-logout/next");
        for (var i = 0; i < 3; i++)
        {
            var location = next.Headers.Location!.ToString();
            if (location == "/logout")
            {
                break;
            }

            // Each party gets a signed LogoutRequest and answers with a LogoutResponse to the endpoint it knows BlueID by.
            var toApp = location.StartsWith(AppSlo + "?", StringComparison.Ordinal);
            location.Should().Match(l => toApp || l.StartsWith(IdpSlo + "?", StringComparison.Ordinal));
            var request = Message(location, "SAMLRequest", toApp ? idpCert : spCert);
            request.IsRequest.Should().BeTrue();
            seen.Add(toApp ? "app" : "idp");
            var (issuer, back, signer) = toApp ? (AppEntity, $"http://id.test/saml/{_tenant}/slo", AppSigning) : (IdpEntity, SpSlo, IdpCert);
            using var k = signer.GetRSAPrivateKey()!;
            var response = SamlLogout.Response(SamlLogout.NewId(), issuer, back, request.Id, SamlLogout.Success, DateTimeOffset.UtcNow);
            next = await b.GetAsync(PathOf(SamlBinding.RedirectUrl(back, "SAMLResponse", response, null, k)));
        }

        seen.Should().BeEquivalentTo(["app", "idp"]);
        next.Headers.Location!.ToString().Should().Be("/logout");
        b.Cookies.Should().NotContainKey(Web.Services.SamlLogoutChain.CookieName);
    }

    [Fact]
    public async Task A_logout_response_that_answers_nothing_continues_nothing()
    {
        await SetUpAsync();
        using var b = new Browser(stack);
        using var key = AppSigning.GetRSAPrivateKey()!;
        var slo = $"http://id.test/saml/{_tenant}/slo";
        var response = SamlLogout.Response(SamlLogout.NewId(), AppEntity, slo, "_never-asked", SamlLogout.Success, DateTimeOffset.UtcNow);
        (await b.GetAsync(PathOf(SamlBinding.RedirectUrl(slo, "SAMLResponse", response, null, key)))).Headers.Location!.ToString().Should().Be("/logout");
    }

    [Fact]
    public async Task Administration_shows_and_changes_the_saml_extras()
    {
        await SetUpAsync();
        var cookie = await stack.CookieOfAsync(Admin);
        var (s, apps) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/enterprise-apps");
        s.Should().Be(HttpStatusCode.OK);
        var data = apps.GetProperty("data");
        data.GetProperty("idp").GetProperty("sloUrl").GetString().Should().Be($"http://id.test/saml/{_tenant}/slo");
        var app = data.GetProperty("saml").EnumerateArray().Single(a => a.GetProperty("id").GetGuid() == _app);
        app.GetProperty("entityId").GetString().Should().Be(AppEntity);
        app.GetProperty("acsUrl").GetString().Should().Be(AppAcs);
        app.GetProperty("sloUrl").GetString().Should().Be(AppSlo);
        app.GetProperty("signingCertificate").GetProperty("thumbprint").GetString().Should().Be(AppSigning.Thumbprint);
        app.GetProperty("encryptionCertificate").GetProperty("thumbprint").GetString().Should().Be(AppEncryption.Thumbprint);
        app.GetProperty("encryptionMethod").GetString().Should().Be("aes256-gcm");

        var (f, fed) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/federation");
        f.Should().Be(HttpStatusCode.OK);
        var sp = fed.GetProperty("data").GetProperty("serviceProvider");
        sp.GetProperty("samlSloUrl").GetString().Should().Be(SpSlo);
        sp.GetProperty("samlCertificates").GetArrayLength().Should().BeGreaterThan(0);
        var provider = fed.GetProperty("data").GetProperty("providers").EnumerateArray().Single(p => p.GetProperty("id").GetGuid() == _provider);
        provider.GetProperty("sloUrl").GetString().Should().Be(IdpSlo);
        provider.GetProperty("signAuthnRequests").GetBoolean().Should().BeTrue();

        // A weak or broken certificate and an unknown cipher are refused; CBC can be chosen for SPs without GCM.
        using var weak = RSA.Create(1024);
        var weakCert = new CertificateRequest("CN=weak", weak, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        object Body(object extra) => JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(new
        {
            name = "Payroll", entityId = AppEntity, acsUrl = AppAcs, assignmentRequired = false, enabled = true,
        }))!.Concat(JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(extra))!).ToDictionary();
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/enterprise-apps/saml/{_app}", Body(new { signingCertificate = Der(weakCert) }))).Status
            .Should().Be(HttpStatusCode.BadRequest);
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/enterprise-apps/saml/{_app}", Body(new { signingCertificate = "not a certificate" }))).Status
            .Should().Be(HttpStatusCode.BadRequest);
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/enterprise-apps/saml/{_app}", Body(new { encryptionMethod = "aes128-cbc" }))).Status
            .Should().Be(HttpStatusCode.BadRequest);
        var (ok, changed) = await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/enterprise-apps/saml/{_app}", Body(new { encryptionMethod = "aes256-cbc" }));
        ok.Should().Be(HttpStatusCode.OK, changed.ToString());
        var after = changed.GetProperty("data");
        after.GetProperty("encryptionMethod").GetString().Should().Be("aes256-cbc");
        after.GetProperty("signingCertificate").GetProperty("thumbprint").GetString().Should().Be(AppSigning.Thumbprint, "null keeps the stored certificate");
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/enterprise-apps/saml/{_app}", Body(new { encryptionMethod = "aes256-gcm" }))).Status
            .Should().Be(HttpStatusCode.OK);
    }
}
