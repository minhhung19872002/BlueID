using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BlueID.Application.Apps;
using BlueID.Application.Directory;
using BlueID.Application.Federation;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>Phase 11 (docs/06 P11): BlueID as SAML IdP, application assignment (SAML and OIDC), SCIM push to applications.</summary>
[Collection(StackCollection.Name)]
public sealed partial class Phase11Tests(StackFixture stack)
{
    private const string Domain = "apps11.test";
    private const string Admin = "owner@apps11.test";
    private const string SpEntity = "https://sp.apps11.example/metadata";
    private const string Acs = "https://sp.apps11.example/saml/acs";
    private const string OidcClient = "t-apps11-spa";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static Guid _tenant;
    private static Guid _app;
    private static Guid _member;
    private static Guid _group;

    private async Task<Guid> TenantAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenant != Guid.Empty)
            {
                return _tenant;
            }

            await using var scope = stack.WebScope();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("Apps Test", "apps11-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            var member = await w.CreateUserAsync(t.Id, new NewUser("ha@" + Domain, "Ha Do", "Ha", "Do", Password: StackFixture.UserPassword), Actor.System, default);
            var group = await w.CreateGroupAsync(t.Id, new NewGroup("SAML users"), Actor.System, default);
            await w.AddMemberAsync(t.Id, group.Id, member.Id, null, Actor.System, default);
            await w.CreateUserAsync(t.Id, new NewUser("outsider@" + Domain, "Out Sider", Password: StackFixture.UserPassword), Actor.System, default);
            await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(t.Id, new ClientDefinition(OidcClient, "Apps11 SPA",
                ApplicationKind.Public, [OAuthHelper.Redirect], [], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [], [.. ApplicationRegistry.OidcScopes], FirstParty: true), default);
            _member = member.Id;
            _group = group.Id;
            _tenant = t.Id;

            var cookie = await stack.CookieOfAsync(Admin);
            var (s, app) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/enterprise-apps/saml", new
            {
                name = "Expense tool", entityId = SpEntity, acsUrl = Acs, assignmentRequired = true, enabled = true,
                attributes = new[] { new { name = "email", value = "email" }, new { name = "groups", value = "groups" }, new { name = "givenName", value = "givenName" } },
            });
            s.Should().Be(HttpStatusCode.OK, app.ToString());
            _app = app.GetProperty("data").GetProperty("id").GetGuid();
            return _tenant;
        }
        finally
        {
            Lock.Release();
        }
    }

    private HttpClient Browser(string? cookie = null)
    {
        var c = stack.Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        if (cookie is not null)
        {
            c.DefaultRequestHeaders.Add("Cookie", cookie);
        }

        return c;
    }

    private async Task<(string EntityId, string Sso, IReadOnlyList<X509Certificate2> Certs)> MetadataAsync()
    {
        using var c = Browser();
        var xml = await c.GetStringAsync($"/saml/{_tenant}/metadata");
        var (entity, sso, certs) = SamlMessages.ParseIdpMetadata(xml);
        return (entity, sso, certs.Select(b => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b))).ToList());
    }

    [GeneratedRegex("name=\"SAMLResponse\" value=\"([^\"]+)\"")]
    private static partial Regex ResponseField();

    [GeneratedRegex("name=\"RelayState\" value=\"([^\"]+)\"")]
    private static partial Regex RelayField();

    [Fact]
    public async Task An_sp_initiated_sign_in_gives_a_response_the_hardened_sp_validator_accepts_only_when_assigned()
    {
        await TenantAsync();
        var (idpEntity, sso, certs) = await MetadataAsync();
        idpEntity.Should().Be($"http://id.test/saml/{_tenant}");
        sso.Should().Be($"http://id.test/saml/{_tenant}/sso");
        var (url, requestId) = SamlMessages.AuthnRequest(sso, SpEntity, Acs, "relay-42", DateTimeOffset.UtcNow);
        var path = new Uri(url).PathAndQuery;

        // Not signed in: to the sign-in page, then back here.
        using (var anon = Browser())
        {
            var res = await anon.GetAsync(path);
            res.StatusCode.Should().Be(HttpStatusCode.Redirect);
            res.Headers.Location!.ToString().Should().StartWith("/login?ReturnUrl=%2Fsaml%2F");
        }

        var outsider = await stack.CookieOfAsync("outsider@" + Domain);
        using (var c = Browser(outsider))
        {
            var res = await c.GetAsync(path);
            res.Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_not_assigned");
        }

        // Assigned through a group.
        var admin = await stack.CookieOfAsync(Admin);
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/enterprise-apps/{_app}/assignments", new { groupId = _group })).Status.Should().Be(HttpStatusCode.OK);
        var member = await stack.CookieOfAsync("ha@" + Domain);
        using var b = Browser(member);
        var page = await b.GetAsync(path);
        page.StatusCode.Should().Be(HttpStatusCode.OK);
        page.Headers.GetValues("Content-Security-Policy").Single().Should().Contain("form-action 'self' https://sp.apps11.example");
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync());
        html.Should().Contain($"action=\"{Acs}\"");
        RelayField().Match(html).Groups[1].Value.Should().Be("relay-42");
        var assertion = SamlResponseValidator.Validate(ResponseField().Match(html).Groups[1].Value,
            new SamlExpectation(idpEntity, certs, SpEntity, Acs, requestId, DateTimeOffset.UtcNow));
        assertion.NameId.Should().Be("ha@" + Domain);
        assertion.Attributes["email"].Should().Equal("ha@" + Domain);
        assertion.Attributes["groups"].Should().Equal("SAML users");
        assertion.Attributes["givenName"].Should().Equal("Ha");
    }

    [Fact]
    public async Task Requests_naming_another_acs_or_an_unknown_sp_are_refused_and_idp_initiated_works()
    {
        await TenantAsync();
        var (idpEntity, sso, certs) = await MetadataAsync();
        var admin = await stack.CookieOfAsync(Admin);
        await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/enterprise-apps/{_app}/assignments", new { userId = _member });
        var member = await stack.CookieOfAsync("ha@" + Domain);
        using var b = Browser(member);
        var (evil, _) = SamlMessages.AuthnRequest(sso, SpEntity, "https://evil.example/acs", "x", DateTimeOffset.UtcNow);
        (await b.GetAsync(new Uri(evil).PathAndQuery)).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_acs_mismatch");
        var (unknown, _) = SamlMessages.AuthnRequest(sso, "https://not-registered.example", Acs, "x", DateTimeOffset.UtcNow);
        (await b.GetAsync(new Uri(unknown).PathAndQuery)).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_application_unknown");
        (await b.GetAsync($"/saml/{_tenant}/sso?SAMLRequest=bm90LXhtbA%3D%3D")).Headers.Location!.ToString().Should().Be("/oauth-error?error=saml_request_invalid");

        var page = await b.GetAsync($"/saml/{_tenant}/apps/{_app}/start");
        var html = WebUtility.HtmlDecode(await page.Content.ReadAsStringAsync());
        var assertion = SamlResponseValidator.Validate(ResponseField().Match(html).Groups[1].Value,
            new SamlExpectation(idpEntity, certs, SpEntity, Acs, null, DateTimeOffset.UtcNow));
        assertion.NameId.Should().Be("ha@" + Domain);

        // Rotation: both certificates published; the response verifies with the new one only.
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/enterprise-apps/saml-certificate/rotate")).Status.Should().Be(HttpStatusCode.OK);
        var (_, _, rotated) = await MetadataAsync();
        rotated.Should().HaveCount(2);
        rotated[1].Thumbprint.Should().Be(certs[0].Thumbprint);
        var after = WebUtility.HtmlDecode(await (await b.GetAsync($"/saml/{_tenant}/apps/{_app}/start")).Content.ReadAsStringAsync());
        var signed = ResponseField().Match(after).Groups[1].Value;
        ((Action)(() => SamlResponseValidator.Validate(signed, new SamlExpectation(idpEntity, [certs[0]], SpEntity, Acs, null, DateTimeOffset.UtcNow))))
            .Should().Throw<SamlException>();
        SamlResponseValidator.Validate(signed, new SamlExpectation(idpEntity, [rotated[0]], SpEntity, Acs, null, DateTimeOffset.UtcNow)).NameId.Should().Be("ha@" + Domain);
    }

    [Fact]
    public async Task An_oidc_application_can_require_assignment_at_authorize_and_refresh()
    {
        var tenant = await TenantAsync();
        Guid appId;
        await using (var scope = stack.WebScope())
        {
            appId = (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters()
                .SingleAsync(a => a.ClientId == OidcClient)).Id;
        }

        var admin = await stack.CookieOfAsync(Admin);
        var oauth = new OAuthHelper(stack);
        var outsider = await stack.CookieOfAsync("outsider@" + Domain);
        var (_, probe) = OAuthHelper.Pkce();
        var first = await oauth.AuthorizeAsync(outsider, OAuthHelper.CodeRequest(OidcClient, "openid", null, probe));
        first.Location.Should().StartWith(OAuthHelper.Redirect, "no assignment needed yet: " + first.Location + " " + first.Body[..Math.Min(300, first.Body.Length)]);

        (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/oidc/{appId}/assignment-required", new { required = true })).Status
            .Should().Be(HttpStatusCode.OK);
        var (_, challenge) = OAuthHelper.Pkce();
        var refused = await oauth.AuthorizeAsync(outsider, OAuthHelper.CodeRequest(OidcClient, "openid", null, challenge));
        OAuthHelper.ErrorOf(refused).Should().Be(Errors.AccessDenied);

        var (s, assignment) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/enterprise-apps/{appId}/assignments", new { groupId = _group });
        s.Should().Be(HttpStatusCode.OK);
        var member = await stack.CookieOfAsync("ha@" + Domain);
        var tokens = await oauth.SignInAndGetTokensAsync(member, "openid offline_access", null, OidcClient);
        tokens.RefreshToken.Should().NotBeNull();
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/enterprise-apps/assignments/{assignment.GetProperty("data").GetProperty("id").GetGuid()}"))
            .Status.Should().Be(HttpStatusCode.OK);
        (await oauth.RefreshAsync(tokens.RefreshToken!, OidcClient)).Error.Should().Be(Errors.InvalidGrant, "unassigned people get no new tokens");
        _ = tenant;
    }

    /// <summary>A minimal SCIM application: users by id, filter userName eq, POST, PUT, PATCH active.</summary>
    private sealed class FakeScimApp : HttpMessageHandler
    {
        public ConcurrentDictionary<string, JsonObject> Users { get; } = new();
        public string? LastAuthorization { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastAuthorization = request.Headers.Authorization?.ToString();
            var path = request.RequestUri!.AbsolutePath;
            var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))?.AsObject();
            if (request.Method == HttpMethod.Get && path.EndsWith("/Users", StringComparison.Ordinal))
            {
                var filter = Uri.UnescapeDataString(request.RequestUri.Query.Replace("?filter=", "", StringComparison.Ordinal));
                var name = Regex.Match(filter, "userName eq \"([^\"]+)\"").Groups[1].Value;
                var hits = Users.Values.Where(u => u["userName"]!.ToString() == name).Select(u => (JsonNode)u.DeepClone()).ToArray();
                return Json(HttpStatusCode.OK, new JsonObject { ["totalResults"] = hits.Length, ["Resources"] = new JsonArray(hits) });
            }

            if (request.Method == HttpMethod.Post)
            {
                var id = Guid.NewGuid().ToString("N");
                body!["id"] = id;
                Users[id] = body;
                return Json(HttpStatusCode.Created, body);
            }

            var target = path[(path.LastIndexOf('/') + 1)..];
            if (!Users.TryGetValue(target, out var existing))
            {
                return Json(HttpStatusCode.NotFound, new JsonObject { ["detail"] = "not found" });
            }

            if (request.Method == HttpMethod.Put)
            {
                body!["id"] = target;
                Users[target] = body;
                return Json(HttpStatusCode.OK, body);
            }

            existing["active"] = false;
            return Json(HttpStatusCode.OK, existing);
        }

        private static HttpResponseMessage Json(HttpStatusCode s, JsonNode body) => new(s) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/scim+json") };
    }

    [Fact]
    public async Task Assigned_people_are_pushed_to_the_application_kept_up_to_date_and_switched_off_when_unassigned()
    {
        var tenant = await TenantAsync();
        var target = new FakeScimApp();
        target.Users["pre"] = new JsonObject { ["id"] = "pre", ["userName"] = "lien@" + Domain, ["active"] = true };
        stack.OutboundTarget = target;
        try
        {
            Guid lien, appId;
            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                lien = (await w.CreateUserAsync(tenant, new NewUser("lien@" + Domain, "Lien Ta", Password: StackFixture.UserPassword), Actor.System, default)).Id;
                appId = (await w.SaveSamlApplicationAsync(tenant, null, "HR portal", "https://hr.apps11.example", "https://hr.apps11.example/acs",
                    SamlNameIdFormat.Email, "[]", true, true, Actor.System, default)).Id;
                await w.AssignAppAsync(tenant, appId, lien, null, Actor.System, default);
                await w.AssignAppAsync(tenant, appId, null, _group, Actor.System, default);
            }

            var admin = await stack.CookieOfAsync(Admin);
            (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
                new { targetUrl = "https://hr.apps11.example/scim/v2", token = "hr-app-token-123", enabled = true })).Status.Should().Be(HttpStatusCode.OK);
            Guid provisioning;
            await using (var scope = stack.WebScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
                var row = await db.OutboundProvisionings.IgnoreQueryFilters().AsNoTracking().SingleAsync(o => o.AppId == appId);
                provisioning = row.Id;
                Encoding.UTF8.GetString(row.TokenCiphertext).Should().NotContain("hr-app-token-123", "the token is stored encrypted");
            }

            var push = stack.Web.Services.GetRequiredService<OutboundScim>();
            var first = await push.RunAsync(provisioning, default);
            (first.Created, first.Adopted, first.Failed).Should().Be((1, 1, 0), string.Join(" | ", first.Errors));
            target.LastAuthorization.Should().Be("Bearer hr-app-token-123");
            target.Users.Values.Select(u => u["userName"]!.ToString()).Should().BeEquivalentTo(["lien@" + Domain, "ha@" + Domain]);
            target.Users["pre"]["externalId"]!.ToString().Should().Be(lien.ToString(), "the existing account was taken over, not duplicated");

            (await push.RunAsync(provisioning, default)).Unchanged.Should().Be(2);

            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                await w.UpdateUserAsync(tenant, _member, new UserPatch(JobTitle: "Accountant"), Actor.System, default);
                var assignment = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().AppAssignments.IgnoreQueryFilters()
                    .SingleAsync(a => a.AppId == appId && a.UserId == lien && a.DeletedAt == null);
                await w.UnassignAppAsync(tenant, assignment.Id, Actor.System, default);
            }

            var third = await push.RunAsync(provisioning, default);
            (third.Updated, third.Deactivated, third.Failed).Should().Be((1, 1, 0));
            target.Users["pre"]["active"]!.GetValue<bool>().Should().BeFalse();
            target.Users.Values.Single(u => u["userName"]!.ToString() == "ha@" + Domain)["title"]!.ToString().Should().Be("Accountant");
            target.Users.Should().HaveCount(2, "nothing is deleted at the application");

            // Contract 1.67 (docs/00 D146): extra fields only when an administrator chose them, to the attribute the application expects.
            const string enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
            JsonObject Ha() => target.Users.Values.Single(u => u["userName"]!.ToString() == "ha@" + Domain);
            Ha()["schemas"]!.AsArray().Should().HaveCount(1);
            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                await w.SaveExtensionAttributeAsync(tenant, null, "badge11", "Badge", "INTEGER", null, Actor.System, default);
                await w.SaveExtensionAttributeAsync(tenant, null, "secret11", "Clearance", "STRING", null, Actor.System, default, true);
                await w.UpdateUserAsync(tenant, _member, new UserPatch(Department: "Finance",
                    Extensions: new Dictionary<string, JsonElement> { ["badge11"] = JsonSerializer.SerializeToElement(42) }), Actor.System, default);
            }

            (await push.RunAsync(provisioning, default)).Updated.Should().Be(0, "a change of a field nobody chose is not sent");
            async Task<HttpStatusCode> MapAsync(object? attributes) => (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
                new { targetUrl = "https://hr.apps11.example/scim/v2", enabled = true, attributes })).Status;
            foreach (var (source, to) in new[]
                     {
                         ("ext.secret11", "urn:x:y:User:a"), ("ext.nothing", "urn:x:y:User:a"), ("password", "urn:x:y:User:a"), ("department", "active"),
                         ("department", "userName"), ("department", "urn:ietf:params:scim:schemas:core:2.0:User:userName"), ("department", "roles"),
                     })
            {
                (await MapAsync(new[] { new { source, target = to } })).Should().Be(HttpStatusCode.BadRequest, source + " → " + to);
            }

            (await MapAsync(new[] { new { source = "department", target = "nickName" }, new { source = "ext.badge11", target = "nickName" } })).Should().Be(HttpStatusCode.BadRequest);
            (await MapAsync(new[]
            {
                new { source = "department", target = enterprise + ":department" }, new { source = "employee_id", target = enterprise + ":employeeNumber" },
                new { source = "ext.badge11", target = "urn:hr:scim:User:badge" },
            })).Should().Be(HttpStatusCode.OK);
            (await push.RunAsync(provisioning, default)).Updated.Should().Be(1);
            Ha()[enterprise]!.ToJsonString().Should().Be("{\"department\":\"Finance\"}", "a field the person does not have is left out");
            Ha()["urn:hr:scim:User"]!["badge"]!.GetValue<int>().Should().Be(42);
            Ha()["schemas"]!.AsArray().Select(x => x!.ToString()).Should().BeEquivalentTo(["urn:ietf:params:scim:schemas:core:2.0:User", enterprise, "urn:hr:scim:User"]);

            // A client that does not know the field keeps the choice; an empty list takes it back.
            (await MapAsync(null)).Should().Be(HttpStatusCode.OK);
            (await push.RunAsync(provisioning, default)).Unchanged.Should().Be(1);
            var listed = (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/enterprise-apps")).Body.GetProperty("data").GetProperty("saml").EnumerateArray()
                .Single(a => a.GetProperty("id").GetGuid() == appId);
            listed.GetProperty("provisioning").GetProperty("attributes").GetArrayLength().Should().Be(3);
            (await MapAsync(Array.Empty<object>())).Should().Be(HttpStatusCode.OK);
            (await push.RunAsync(provisioning, default)).Updated.Should().Be(1);
            Ha().ContainsKey(enterprise).Should().BeFalse();
        }
        finally
        {
            stack.OutboundTarget = null;
        }
    }
}
