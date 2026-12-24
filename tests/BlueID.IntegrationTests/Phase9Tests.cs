using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Phase 9 (docs/06 P9): SAML SP and OIDC RP sign-in, home-realm discovery, JIT, linking, replay, domain scoping.</summary>
[Collection(StackCollection.Name)]
public sealed partial class Phase9Tests(StackFixture stack)
{
    private const string AdminDomain = "fedadmin.test";
    private const string Admin = "owner@fedadmin.test";
    private const string SamlDomain = "corp-saml.test";
    private const string OidcDomain = "corp-oidc.test";
    private const string Client = "t-fed-spa";
    private const string IdpEntity = "https://idp.saml.test/realms/doitac";
    private const string OidcAuthority = "https://idp.oidc.test";
    private const string Acs = StackFixture.Issuer + "federation/saml/acs";
    private const string SpEntity = StackFixture.Issuer + "federation/saml/metadata";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static readonly X509Certificate2 IdpCert = MakeCert();
    private static readonly RSA OidcKey = RSA.Create(2048);
    private static Guid _tenant;
    private static Guid _saml;
    private static Guid _oidc;

    private static X509Certificate2 MakeCert()
    {
        using var rsa = RSA.Create(2048);
        return new CertificateRequest("CN=idp.saml.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private async Task<Guid> TenantAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenant != Guid.Empty)
            {
                return _tenant;
            }

            Guid samlDomain, oidcDomain;
            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                var t = await w.CreateTenantAsync("Fed Test", "fed-test", TenantType.Customer, "en", "UTC", Actor.System, default);
                await w.AddDomainAsync(t.Id, AdminDomain, true, true, Actor.System, default);
                samlDomain = (await w.AddDomainAsync(t.Id, SamlDomain, true, false, Actor.System, default)).Id;
                oidcDomain = (await w.AddDomainAsync(t.Id, OidcDomain, true, false, Actor.System, default)).Id;
                var admin = await w.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
                // Someone who existed before the domain moved to the IdP: linked on the first federated sign-in.
                await w.CreateUserAsync(t.Id, new NewUser("minh@" + SamlDomain, "Minh Tran", Password: StackFixture.UserPassword), Actor.System, default);
                await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>().EnsureClientAsync(t.Id,
                    new BlueID.Application.OAuth.ClientDefinition(Client, "Fed app", ApplicationKind.Public, [OAuthHelper.Redirect], [],
                        [OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.AuthorizationCode], [], [.. BlueID.Application.OAuth.ApplicationRegistry.OidcScopes],
                        FirstParty: true), default);
                _tenant = t.Id;
            }

            var cookie = await stack.CookieOfAsync(Admin);
            var cert = Convert.ToBase64String(IdpCert.RawData);
            var metadata = $"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IdpEntity}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.saml.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>""";
            var (s1, saml) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/federation/providers",
                new { name = "Doitac SAML", type = "saml", jitProvisioning = true, trustMfa = true, enabled = true, metadataXml = metadata });
            s1.Should().Be(HttpStatusCode.OK, saml.ToString());
            _saml = saml.GetProperty("data").GetProperty("id").GetGuid();
            var (s2, oidc) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/federation/providers",
                new { name = "Doitac OIDC", type = "oidc", jitProvisioning = false, trustMfa = false, enabled = true, authority = OidcAuthority, clientId = "blueid",
                    clientSecret = "fed-client-secret-for-tests" });
            s2.Should().Be(HttpStatusCode.OK, oidc.ToString());
            _oidc = oidc.GetProperty("data").GetProperty("id").GetGuid();
            (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/federation/domains/{samlDomain}", new { providerId = _saml })).Status.Should().Be(HttpStatusCode.OK);
            (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/federation/domains/{oidcDomain}", new { providerId = _oidc })).Status.Should().Be(HttpStatusCode.OK);
            return _tenant;
        }
        finally
        {
            Lock.Release();
        }
    }

    private HttpClient Browser(bool cookies = true) =>
        stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = cookies });

    // ---- SAML ----

    private sealed record SamlStart(string RelayState, string RequestId, string Cookie);

    private static async Task<SamlStart> StartSamlAsync(HttpClient c, Guid provider)
    {
        var res = await c.GetAsync($"/federation/{provider}/start?ReturnUrl=%2Fportal%2F");
        res.StatusCode.Should().Be(HttpStatusCode.Redirect);
        var location = res.Headers.Location!.ToString();
        location.Should().StartWith("https://idp.saml.test/sso?SAMLRequest=");
        var q = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(location).Query);
        using var inflate = new DeflateStream(new MemoryStream(Convert.FromBase64String(q["SAMLRequest"]!)), CompressionMode.Decompress);
        using var reader = new StreamReader(inflate);
        var xml = await reader.ReadToEndAsync();
        xml.Should().Contain($"AssertionConsumerServiceURL=\"{Acs}\"").And.Contain($"<saml:Issuer>{SpEntity}</saml:Issuer>");
        var id = RequestIdRegex().Match(xml).Groups[1].Value;
        var cookie = res.Headers.GetValues("Set-Cookie").Select(v => v.Split(';')[0]).Single(v => v.StartsWith("bid_fed=", StringComparison.Ordinal));
        return new SamlStart(q["RelayState"]!, id, cookie);
    }

    [GeneratedRegex("ID=\"(_[0-9a-f]+)\"")]
    private static partial Regex RequestIdRegex();

    private static string SignedResponse(string requestId, string subject, string email, string? context = null, X509Certificate2? cert = null)
    {
        var now = DateTimeOffset.UtcNow;
        string T(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture);
        var assertionId = "_a" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var xml = $"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{assertionId}" Version="2.0" IssueInstant="{T(now)}" Destination="{Acs}" InResponseTo="{requestId}"><saml:Issuer>{IdpEntity}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="{assertionId}" Version="2.0" IssueInstant="{T(now)}"><saml:Issuer>{IdpEntity}</saml:Issuer><saml:Subject><saml:NameID>{subject}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{requestId}" Recipient="{Acs}" NotOnOrAfter="{T(now.AddMinutes(5))}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{T(now.AddMinutes(-1))}" NotOnOrAfter="{T(now.AddMinutes(5))}"><saml:AudienceRestriction><saml:Audience>{SpEntity}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{T(now)}"><saml:AuthnContext><saml:AuthnContextClassRef>{context ?? "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="name"><saml:AttributeValue>Lan Pham</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>""";
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.LoadXml(xml);
        var assertion = (XmlElement)doc.GetElementsByTagName("Assertion", "urn:oasis:names:tc:SAML:2.0:assertion")[0]!;
        var signed = new SignedXml(assertion) { SigningKey = (cert ?? IdpCert).GetRSAPrivateKey() };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        var reference = new Reference("#" + assertionId) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.ComputeSignature();
        assertion.InsertAfter(doc.ImportNode(signed.GetXml(), true), assertion.FirstChild);
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(doc.OuterXml));
    }

    private async Task<HttpResponseMessage> PostAcsAsync(SamlStart start, string response)
    {
        using var c = Browser(cookies: false);
        using var req = new HttpRequestMessage(HttpMethod.Post, "/federation/saml/acs")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["SAMLResponse"] = response, ["RelayState"] = start.RelayState }),
        };
        req.Headers.Add("Cookie", start.Cookie);
        return await c.SendAsync(req);
    }

    private static string? SessionCookie(HttpResponseMessage res) =>
        res.Headers.TryGetValues("Set-Cookie", out var sc) ? sc.Select(v => v.Split(';')[0]).FirstOrDefault(v => v.StartsWith("bid_session=", StringComparison.Ordinal)) : null;

    private static void SignedIn(HttpResponseMessage res)
    {
        res.StatusCode.Should().Be(HttpStatusCode.Redirect);
        res.Headers.Location!.ToString().Should().Be("/portal/");
        SessionCookie(res).Should().NotBeNull();
    }

    private static void Refused(HttpResponseMessage res)
    {
        res.StatusCode.Should().Be(HttpStatusCode.Redirect);
        res.Headers.Location!.ToString().Should().Be("/login?federation_failed=1");
        SessionCookie(res).Should().BeNull();
    }

    [Fact]
    public async Task Saml_sign_in_creates_the_person_just_in_time_and_a_response_counts_once()
    {
        await TenantAsync();
        using var c = Browser();
        var start = await StartSamlAsync(c, _saml);
        var response = SignedResponse(start.RequestId, "lan-sub-001", "lan.pham@" + SamlDomain);
        var first = await PostAcsAsync(start, response);
        SignedIn(first);
        Refused(await PostAcsAsync(start, response));

        // Contract 1.8 (docs/05 4.3): what a product sees of a federated sign-in.
        var oauth = new OAuthHelper(stack);
        var tokens = await oauth.SignInAndGetTokensAsync(SessionCookie(first)!, "openid profile email", null, Client);
        var id = OAuthHelper.Read(tokens.IdToken!);
        id.Claims.Where(c => c.Type == "amr").Select(c => c.Value).Should().Equal("fed");
        id.GetClaim("acr").Value.Should().Be("urn:blueid:acr:1fa");

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var user = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == "lan.pham@" + SamlDomain);
        user.Source.Should().Be(UserSource.Jit);
        user.DisplayName.Should().Be("Lan Pham");
        (await db.FederatedIdentities.IgnoreQueryFilters().SingleAsync(f => f.UserId == user.Id)).Subject.Should().Be("lan-sub-001");
        var session = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == user.Id).OrderByDescending(s => s.CreatedAt).FirstAsync();
        JsonSerializer.Deserialize<string[]>(session.Amr).Should().Equal("fed");

        // The same subject later: the link decides, whatever the name attribute says now.
        var again = await StartSamlAsync(c, _saml);
        var second = await PostAcsAsync(again, SignedResponse(again.RequestId, "lan-sub-001", "lan.pham@" + SamlDomain,
            "urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactorContract"));
        SignedIn(second);
        var mfa = OAuthHelper.Read((await oauth.SignInAndGetTokensAsync(SessionCookie(second)!, "openid profile email", null, Client)).IdToken!);
        mfa.Claims.Where(c => c.Type == "amr").Select(c => c.Value).Should().Equal("fed", "mfa");
        mfa.GetClaim("acr").Value.Should().Be("urn:blueid:acr:mfa");
        (await db.Users.IgnoreQueryFilters().CountAsync(u => u.UserPrincipalName.StartsWith("lan.pham@"))).Should().Be(1);
        var trusted = await db.Sessions.IgnoreQueryFilters().AsNoTracking().Where(s => s.UserId == user.Id).OrderByDescending(s => s.CreatedAt).FirstAsync();
        JsonSerializer.Deserialize<string[]>(trusted.Amr).Should().Equal("fed", "mfa");
    }

    [Fact]
    public async Task An_existing_person_is_linked_and_no_longer_signs_in_with_a_blueid_password()
    {
        await TenantAsync();
        using var c = Browser();
        var start = await StartSamlAsync(c, _saml);
        SignedIn(await PostAcsAsync(start, SignedResponse(start.RequestId, "minh-sub-777", "minh@" + SamlDomain)));
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var minh = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == "minh@" + SamlDomain);
            minh.Source.Should().Be(UserSource.Local);
            (await db.FederatedIdentities.IgnoreQueryFilters().SingleAsync(f => f.UserId == minh.Id)).Subject.Should().Be("minh-sub-777");
        }

        // Home realm discovery: the name step sends the domain to its IdP.
        using var b = Browser();
        var page = await b.GetStringAsync("/login?ui_locales=en&ReturnUrl=%2Fportal%2Fapps");
        var token = TokenRegex().Match(page).Groups[1].Value;
        var name = await b.PostAsync("/login?handler=Name&ui_locales=en&ReturnUrl=%2Fportal%2Fapps",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["UserName"] = "Minh@" + SamlDomain, ["__RequestVerificationToken"] = token }));
        // A page that navigates on (meta refresh + link), not a redirect of the form post (BUG-032: form-action 'self').
        name.StatusCode.Should().Be(HttpStatusCode.OK);
        var html = WebUtility.HtmlDecode(await name.Content.ReadAsStringAsync());
        var target = $"/federation/{_saml}/start?ReturnUrl=%2Fportal%2Fapps&login_hint=Minh%40{SamlDomain}";
        html.Should().Contain($"<meta http-equiv=\"refresh\" content=\"0;url={target}\">").And.Contain("Doitac SAML");

        // The old password is refused even when posted straight to the password step.
        var pw = await b.PostAsync("/login?handler=Password&ui_locales=en", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["UserName"] = "minh@" + SamlDomain, ["Password"] = StackFixture.UserPassword, ["__RequestVerificationToken"] = token }));
        SessionCookie(pw).Should().BeNull();
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"")]
    private static partial Regex TokenRegex();

    [Fact]
    public async Task The_idp_speaks_only_for_its_domains_with_its_key_and_in_this_browser()
    {
        await TenantAsync();
        using var c = Browser();
        var start = await StartSamlAsync(c, _saml);
        // A name in a domain that is not sent to this IdP (here: the admin domain).
        Refused(await PostAcsAsync(start, SignedResponse(start.RequestId, "evil-1", Admin)));

        var s2 = await StartSamlAsync(c, _saml);
        using var other = RSA.Create(2048);
        var otherCert = new CertificateRequest("CN=attacker", other, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        Refused(await PostAcsAsync(s2, SignedResponse(s2.RequestId, "evil-2", "evil2@" + SamlDomain, cert: otherCert)));

        // A response without this browser's state (login CSRF / unsolicited) is refused.
        var s3 = await StartSamlAsync(c, _saml);
        Refused(await PostAcsAsync(s3 with { Cookie = "bid_fed=forged" }, SignedResponse(s3.RequestId, "evil-3", "evil3@" + SamlDomain)));

        await using var scope = stack.WebScope();
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName.StartsWith("evil"))).Should().BeFalse();
    }

    // ---- OIDC ----

    /// <summary>A minimal OIDC provider: discovery, JWKS, token endpoint checking PKCE and the client secret.</summary>
    private sealed class FakeOidcIdp(Func<string, string, string> idToken) : HttpMessageHandler
    {
        public string? Challenge { get; set; }
        /// <summary>What the token endpoint does instead of answering properly.</summary>
        public Func<HttpResponseMessage>? TokenAnswer { get; set; }
        public Func<HttpResponseMessage>? MetadataAnswer { get; set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/.well-known/openid-configuration")
            {
                if (MetadataAnswer is { } odd)
                {
                    return odd();
                }

                return Json(new { issuer = OidcAuthority, authorization_endpoint = OidcAuthority + "/authorize", token_endpoint = OidcAuthority + "/token",
                    jwks_uri = OidcAuthority + "/jwks" });
            }

            if (path == "/jwks")
            {
                var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(OidcKey.ExportParameters(false)) { KeyId = "k1" });
                return Json(new { keys = new[] { new { kty = "RSA", kid = "k1", use = "sig", alg = "RS256", n = jwk.N, e = jwk.E } } });
            }

            if (path == "/token")
            {
                if (TokenAnswer is { } odd)
                {
                    return odd();
                }

                var form = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
                var basic = Encoding.UTF8.GetString(Convert.FromBase64String(request.Headers.Authorization!.Parameter!));
                var pkce = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"].ToString())));
                if (basic != "blueid:fed-client-secret-for-tests" || pkce != Challenge)
                {
                    return new HttpResponseMessage(HttpStatusCode.BadRequest);
                }

                return Json(new { id_token = idToken(form["code"].ToString(), "nonce"), token_type = "Bearer" });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(object o) => new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(o), Encoding.UTF8, "application/json") };
    }

    private static string IdToken(string sub, string email, string nonce, RSA? key = null, string aud = "blueid", bool emailVerified = true) =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = OidcAuthority,
            Audience = aud,
            Expires = DateTime.UtcNow.AddMinutes(5),
            Claims = new Dictionary<string, object> { ["sub"] = sub, ["email"] = email, ["email_verified"] = emailVerified, ["nonce"] = nonce, ["name"] = "Kenji Sato" },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key ?? OidcKey) { KeyId = "k1" }, SecurityAlgorithms.RsaSha256),
        });

    [Fact]
    public async Task Oidc_sign_in_uses_pkce_checks_the_id_token_and_needs_an_existing_person_without_jit()
    {
        var tenant = await TenantAsync();
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(tenant,
                new NewUser("kenji@" + OidcDomain, "Kenji Sato", Password: StackFixture.UserPassword), Actor.System, default);
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(tenant,
                new NewUser("ceo@" + OidcDomain, "The Chief", Password: StackFixture.UserPassword), Actor.System, default);
        }

        string nonce = "";
        Func<string, string> token = _ => IdToken("kenji-sub", "kenji@" + OidcDomain, nonce);
        var idp = new FakeOidcIdp((code, _) => token(code));
        stack.FederationTarget = idp;
        try
        {
            async Task<(HttpClient Client, string State)> StartAsync()
            {
                var c = Browser();
                var res = await c.GetAsync($"/federation/{_oidc}/start?login_hint=kenji%40{OidcDomain}");
                res.StatusCode.Should().Be(HttpStatusCode.Redirect);
                var q = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(res.Headers.Location!.Query);
                res.Headers.Location!.GetLeftPart(UriPartial.Path).Should().Be(OidcAuthority + "/authorize");
                q["code_challenge_method"].ToString().Should().Be("S256");
                q["redirect_uri"].ToString().Should().Be(StackFixture.Issuer + "federation/oidc/callback");
                q["login_hint"].ToString().Should().Be("kenji@" + OidcDomain);
                idp.Challenge = q["code_challenge"];
                nonce = q["nonce"]!;
                return (c, q["state"]!);
            }

            var (c1, state1) = await StartAsync();
            using (c1)
            {
                SignedIn(await c1.GetAsync($"/federation/oidc/callback?code=abc&state={state1}"));
            }

            // Wrong nonce, wrong audience, wrong key: refused.
            foreach (var bad in new Func<string, string>[]
                     {
                         _ => IdToken("kenji-sub", "kenji@" + OidcDomain, "other-nonce"),
                         _ => IdToken("kenji-sub", "kenji@" + OidcDomain, nonce, aud: "someone-else"),
                         _ => IdToken("kenji-sub", "kenji@" + OidcDomain, nonce, RSA.Create(2048)),
                     })
            {
                var (c, state) = await StartAsync();
                using (c)
                {
                    token = bad;
                    Refused(await c.GetAsync($"/federation/oidc/callback?code=abc&state={state}"));
                }
            }

            // An email the IdP has not verified names nobody (BUG-085): a self-registered account could claim the CEO's address.
            token = _ => IdToken("attacker-sub", "ceo@" + OidcDomain, nonce, emailVerified: false);
            var (cu, stateU) = await StartAsync();
            using (cu)
            {
                Refused(await cu.GetAsync($"/federation/oidc/callback?code=abc&state={stateU}"));
            }

            // BUG-178: a provider that is slow, down or answers nonsense is a refused sign-in, not an error page; nor is a person without "sub" anybody.
            token = _ => IdToken("", "kenji@" + OidcDomain, nonce);
            var (cn, stateN) = await StartAsync();
            using (cn)
            {
                Refused(await cn.GetAsync($"/federation/oidc/callback?code=abc&state={stateN}"));
            }

            token = _ => IdToken("kenji-sub", "kenji@" + OidcDomain, nonce);
            foreach (var answer in new Func<HttpResponseMessage>[]
                     {
                         () => throw new TaskCanceledException("HttpClient.Timeout"),
                         () => throw new HttpRequestException("connection refused"),
                         () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>maintenance</html>") },
                         () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("[]") },
                     })
            {
                var (c, state) = await StartAsync();
                using (c)
                {
                    idp.TokenAnswer = answer;
                    Refused(await c.GetAsync($"/federation/oidc/callback?code=abc&state={state}"));
                    idp.TokenAnswer = null;
                    idp.MetadataAnswer = answer;
                    Refused(await c.GetAsync($"/federation/{_oidc}/start"));
                    idp.MetadataAnswer = null;
                }
            }

            // No JIT on this provider: an unknown person is refused, and a wrong state never reaches the IdP.
            token = _ => IdToken("nobody-sub", "nobody@" + OidcDomain, nonce);
            var (c2, state2) = await StartAsync();
            using (c2)
            {
                Refused(await c2.GetAsync($"/federation/oidc/callback?code=abc&state={state2}"));
                Refused(await c2.GetAsync("/federation/oidc/callback?code=abc&state=forged"));
            }
        }
        finally
        {
            stack.FederationTarget = null;
        }

        await using var check = stack.WebScope();
        var db = check.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == "nobody@" + OidcDomain)).Should().BeFalse();
        var ceo = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == "ceo@" + OidcDomain);
        (await db.FederatedIdentities.IgnoreQueryFilters().AnyAsync(f => f.UserId == ceo.Id)).Should().BeFalse("an unverified email links nobody");
        var kenji = await db.Users.IgnoreQueryFilters().SingleAsync(u => u.UserPrincipalName == "kenji@" + OidcDomain);
        (await db.FederatedIdentities.IgnoreQueryFilters().SingleAsync(f => f.UserId == kenji.Id)).Subject.Should().Be("kenji-sub");
    }

    [Fact]
    public async Task Admin_sees_the_service_provider_details_and_cannot_delete_a_provider_in_use()
    {
        await TenantAsync();
        var cookie = await stack.CookieOfAsync(Admin);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/federation");
        status.Should().Be(HttpStatusCode.OK);
        var data = body.GetProperty("data");
        data.GetProperty("serviceProvider").GetProperty("samlAcsUrl").GetString().Should().Be(Acs);
        var saml = data.GetProperty("providers").EnumerateArray().Single(p => p.GetProperty("id").GetGuid() == _saml);
        saml.GetProperty("entityId").GetString().Should().Be(IdpEntity);
        saml.GetProperty("certificates")[0].GetProperty("thumbprint").GetString().Should().Be(IdpCert.Thumbprint);
        saml.GetProperty("domains").EnumerateArray().Select(d => d.GetString()).Should().Equal(SamlDomain);
        var oidc = data.GetProperty("providers").EnumerateArray().Single(p => p.GetProperty("id").GetGuid() == _oidc);
        oidc.GetProperty("hasClientSecret").GetBoolean().Should().BeTrue();
        oidc.ToString().Should().NotContain("fed-client-secret-for-tests");

        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/admin/v1/federation/providers/{_saml}")).Status.Should().Be(HttpStatusCode.Conflict);
        var (bad, _) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/federation/providers",
            new { name = "Broken", type = "saml", enabled = true, metadataXml = "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>" });
        bad.Should().Be(HttpStatusCode.BadRequest);

        using var c = Browser();
        var metadata = await c.GetStringAsync("/federation/saml/metadata");
        metadata.Should().Contain($"entityID=\"{SpEntity}\"").And.Contain($"Location=\"{Acs}\"");
    }
}
