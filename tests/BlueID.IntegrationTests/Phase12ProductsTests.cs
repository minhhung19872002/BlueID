using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.OAuth;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.16 (docs/05 3.1): BlueDrive and BlueSite are registered at start like BlueMail and BlueChat; product applications
/// come from the operator's BID_PRODUCT_CLIENTS_FILE (docs/00 D36).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12ProductsTests(StackFixture stack)
{
    private const string Drive = "https://api.drive.test";
    private const string Mail = "https://api.mail.test";
    private const string Secret = "product-backend-secret-0123456789";

    [Fact]
    public async Task BlueDrive_and_BlueSite_are_one_resource_with_both_scopes_licences_and_roles()
    {
        // Contract 1.19 (R2 of BlueDrive): one server, one sign-in — one resource; BlueSite's application roles for tenant apps too (R6).
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>();
        var row = await db.ApiResources.IgnoreQueryFilters().SingleAsync(r => r.Identifier == Drive && r.DeletedAt == null);
        row.Name.Should().Be("BlueDrive");
        Values(row.Scopes, "value").Should().BeEquivalentTo("drive.read", "drive.write", "site.read", "site.write", "site.manage", "drive.admin"); // 1.23: drive.admin
        JsonSerializer.Deserialize<string[]>(row.LicenseSkus).Should().Equal("drive.standard", "site.standard");
        Values(row.AppRoles, "value").Should().Equal("Drive.Admin", "Site.Admin", "Site.Read.All", "Site.ReadWrite.All", "Lists.ReadWrite.All", "AdminCenter.Read");
        (await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Name == "BlueSite" && r.DeletedAt == null)).Should().BeFalse();
    }

    [Fact]
    public async Task A_product_backend_gets_one_token_with_drive_and_site_scopes_and_never_another_products()
    {
        await using (var scope = stack.WebScope())
        {
            var sp = scope.ServiceProvider;
            var platform = sp.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>().IgnoreQueryFiltersFirst(TenantType.Platform);
            await sp.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(platform, new ClientDefinition("t-products", "Drive and Site backend",
                ApplicationKind.Confidential, [], [], [GrantTypes.ClientCredentials], [Drive, Mail],
                ["drive.read", "drive.write", "site.read", "site.write", "site.manage", "mail.read"], ClientSecret: Secret, FirstParty: true, MultiTenant: true), default);
        }

        var oauth = new OAuthHelper(stack);
        foreach (var (resource, scopes) in new[] { (Drive, "drive.read drive.write site.read site.write site.manage"), (Mail, "mail.read") })
        {
            var t = await oauth.TokenAsync(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = scopes, ["resource"] = resource },
                ("t-products", Secret));
            t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
            var at = OAuthHelper.Read(t.AccessToken!);
            at.Audiences.Should().Equal(resource);
            at.GetClaim("scope").Value.Split(' ').Should().BeEquivalentTo(scopes.Split(' '));
        }

        // A scope of one product never goes into a token for the other (docs/05 3.2).
        var mixed = await oauth.TokenAsync(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = "drive.read", ["resource"] = Mail },
            ("t-products", Secret));
        mixed.Status.Should().Be(HttpStatusCode.BadRequest);
        mixed.Error.Should().BeOneOf("invalid_scope", "invalid_target");
    }

    [Fact]
    public async Task The_product_application_from_the_operator_file_signs_with_its_key_and_reaches_the_internal_api()
    {
        var oauth = new OAuthHelper(stack);
        Dictionary<string, string> Form(string scope, string resource, RSA key) => new()
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Assertion(key), ["scope"] = scope, ["resource"] = resource, ["client_id"] = "bluedrive",
        };

        var drive = await oauth.TokenAsync(Form("drive.read drive.write", Drive, stack.DriveKey));
        drive.Status.Should().Be(HttpStatusCode.OK, drive.Body.ToString());
        OAuthHelper.Read(drive.AccessToken!).Audiences.Should().Equal(Drive);

        // First party and bound to its resource: the internal API answers it (docs/05 10).
        var directory = await oauth.TokenAsync(Form("internal.users.lookup", StackFixture.Issuer.TrimEnd('/') + "/directory", stack.DriveKey));
        directory.Status.Should().Be(HttpStatusCode.OK, directory.Body.ToString());
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var lookup = new HttpRequestMessage(HttpMethod.Get, "/internal/v1/users/by-address?address=" + Uri.EscapeDataString("admin@acme.test"));
        lookup.Headers.Authorization = new AuthenticationHeaderValue("Bearer", directory.AccessToken);
        (await api.SendAsync(lookup)).StatusCode.Should().Be(HttpStatusCode.OK);

        // Only its own product's scopes, and only with its own key.
        (await oauth.TokenAsync(Form("mail.read", Mail, stack.DriveKey))).Status.Should().Be(HttpStatusCode.BadRequest);
        using var other = RSA.Create(2048);
        (await oauth.TokenAsync(Form("drive.read", Drive, other))).Error.Should().Be("invalid_client");

        await using var scope = stack.WebScope();
        var app = await scope.ServiceProvider.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>().ClientApplications.IgnoreQueryFilters()
            .SingleAsync(a => a.ClientId == "bluedrive" && a.DeletedAt == null);
        app.FirstParty.Should().BeTrue();
    }

    [Fact]
    public async Task Event_type_patterns_of_a_resource_choose_its_deliveries_with_prefix_wildcards()
    {
        await using var scope = stack.WebScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>();
        var platform = db.IgnoreQueryFiltersFirst(TenantType.Platform);
        var acme = db.IgnoreQueryFiltersBySlug("acme");
        var registry = sp.GetRequiredService<ApplicationRegistry>();
        // Poll-only resources (events on, no push endpoint), one per pattern of docs/05 3.1.
        async Task<Guid> Resource(string name, params string[] types) => (await registry.EnsureResourceAsync(platform,
            new ResourceDefinition($"https://api.{name}.events.test", name, [new($"{name}.read", "Read")], EventsEnabled: true, EventTypes: types), default)).Id;
        var users = await Resource("evuser", "user.*");
        var groups = await Resource("evgroup", "group.*");
        var disabledOnly = await Resource("evdisabled", "user.disabled");
        var similar = await Resource("evsimilar", "use.*");

        var writer = sp.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
        var person = await writer.CreateUserAsync(acme, new BlueID.Application.Directory.NewUser($"events-{Guid.NewGuid():N}@acme.test", "Events Wildcard"),
            BlueID.Application.Directory.Actor.System, default);
        await writer.SetUserEnabledAsync(acme, person.Id, false, "admin_action", BlueID.Application.Directory.Actor.System, default);

        async Task<int> Deliveries(Guid resource) =>
            await db.EventDeliveries.IgnoreQueryFilters().CountAsync(d => d.ResourceId == resource && d.SubjectId == person.Id);
        (await Deliveries(users)).Should().Be(2, "user.created and user.disabled both match user.*");
        (await Deliveries(disabledOnly)).Should().Be(1);
        (await Deliveries(groups)).Should().Be(0);
        (await Deliveries(similar)).Should().Be(0, "a pattern matches whole name segments: use.* is not user.*");
    }

    [Fact]
    public async Task A_platform_product_hears_every_tenant_and_a_tenant_resource_only_its_own()
    {
        await using var scope = stack.WebScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>();
        var platform = db.IgnoreQueryFiltersFirst(TenantType.Platform);
        var acme = db.IgnoreQueryFiltersBySlug("acme");
        var bluemail = db.IgnoreQueryFiltersBySlug("bluemail");
        var registry = sp.GetRequiredService<ApplicationRegistry>();
        var product = (await registry.EnsureResourceAsync(platform, new ResourceDefinition("https://api.evplatform.events.test", "Platform product",
            [new("evplatform.read", "Read")], EventsEnabled: true), default)).Id;
        var acmeOwn = (await registry.EnsureResourceAsync(acme, new ResourceDefinition("https://api.evacme.events.test", "Acme's own API",
            [new("evacme.read", "Read")], EventsEnabled: true), default)).Id;

        var writer = sp.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
        var inAcme = await writer.CreateUserAsync(acme, new BlueID.Application.Directory.NewUser($"scope-{Guid.NewGuid():N}@acme.test", "Scope A"),
            BlueID.Application.Directory.Actor.System, default);
        var inBluemail = await writer.CreateUserAsync(bluemail, new BlueID.Application.Directory.NewUser($"scope-{Guid.NewGuid():N}@bluemail.test", "Scope B"),
            BlueID.Application.Directory.Actor.System, default);

        async Task<int> Deliveries(Guid resource, Guid subject) =>
            await db.EventDeliveries.IgnoreQueryFilters().CountAsync(d => d.ResourceId == resource && d.SubjectId == subject);
        (await Deliveries(product, inAcme.Id)).Should().Be(1);
        (await Deliveries(product, inBluemail.Id)).Should().Be(1, "a platform product serves every tenant (PROMPT 2.4, docs/05 7.1)");
        (await Deliveries(acmeOwn, inAcme.Id)).Should().Be(1);
        (await Deliveries(acmeOwn, inBluemail.Id)).Should().Be(0, "a tenant's own resource never hears of another tenant's people");
    }

    [Fact]
    public async Task Token_lifetimes_follow_the_tenant_policy_and_the_resource_whichever_is_shorter()
    {
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var admin = await stack.CookieOfAsync("admin@acme.test");
        (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/tokens", new { accessTokenMinutes = 120 })).Status
            .Should().Be(HttpStatusCode.BadRequest, "docs/05 5.4: 5–60 minutes");
        try
        {
            var (set, body) = await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/tokens", new { accessTokenMinutes = 7, refreshTokenDays = 3 });
            set.Should().Be(HttpStatusCode.OK, body.ToString());
            body.GetProperty("data").GetProperty("accessTokenMinutes").GetInt32().Should().Be(7);

            var cookie = await stack.CookieOfAsync("admin@acme.test");
            var tokens = await oauth.SignInAndGetTokensAsync(cookie);
            tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
            tokens.Body.GetProperty("expires_in").GetInt32().Should().BeInRange(7 * 60 - 5, 7 * 60);
            var at = OAuthHelper.Read(tokens.AccessToken!);
            (at.ValidTo - at.IssuedAt).Should().Be(TimeSpan.FromMinutes(7));

            // The refresh token row: 3 days without use instead of 14.
            await using (var scope = stack.WebScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>();
                // This flow's own refresh token (its person and application): the newest one of the whole database can belong to
                // another test's flow (CI failure of b2001a6: 14 days read from someone else's token).
                var sub = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@acme.test" && u.DeletedAt == null)
                    .Select(u => u.Id.ToString()).SingleAsync();
                var refresh = await db.Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken<Guid>>().AsNoTracking()
                    .Where(t => t.Type == "urn:ietf:params:oauth:token-type:refresh_token" && t.Subject == sub && t.Application!.ClientId == "t-spa")
                    .OrderByDescending(t => t.CreationDate).FirstAsync();
                (refresh.ExpirationDate - refresh.CreationDate).Should().Be(TimeSpan.FromDays(3));
            }

            // A refresh reads the policy again (lesson 5): back to the default once the policy is cleared.
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/tokens", new { accessTokenMinutes = (int?)null, refreshTokenDays = (int?)null })).Status
                .Should().Be(HttpStatusCode.OK);
            var refreshed = await oauth.TokenAsync(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.RefreshToken!, ["client_id"] = "t-spa",
            });
            refreshed.Status.Should().Be(HttpStatusCode.OK, refreshed.Body.ToString());
            refreshed.Body.GetProperty("expires_in").GetInt32().Should().BeInRange(15 * 60 - 5, 15 * 60);
        }
        finally
        {
            await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/tokens", new { accessTokenMinutes = (int?)null, refreshTokenDays = (int?)null });
        }

        // The resource side: Api2 asks for 6 minutes; the platform tenant (t-conf's) has no policy, so 6 it is.
        await using (var scope = stack.WebScope())
        {
            var sp = scope.ServiceProvider;
            var platform = sp.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>().IgnoreQueryFiltersFirst(TenantType.Platform);
            var registry = sp.GetRequiredService<ApplicationRegistry>();
            await registry.EnsureResourceAsync(platform, new ResourceDefinition(OAuthHelper.Api2, "Other API", [new("o.read", "Read other data")], AccessTokenMinutes: 6), default);
            try
            {
                var app = await oauth.TokenAsync(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = "o.read", ["resource"] = OAuthHelper.Api2 },
                    ("t-conf", OAuthHelper.Secret));
                app.Status.Should().Be(HttpStatusCode.OK, app.Body.ToString());
                app.Body.GetProperty("expires_in").GetInt32().Should().BeInRange(6 * 60 - 5, 6 * 60);
            }
            finally
            {
                await registry.EnsureResourceAsync(platform, new ResourceDefinition(OAuthHelper.Api2, "Other API", [new("o.read", "Read other data")]), default);
            }
        }
    }

    private static string Assertion(RSA key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Issuer = "bluedrive", Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
        Claims = new Dictionary<string, object> { ["sub"] = "bluedrive", ["jti"] = Guid.NewGuid().ToString("N") },
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = "drive-test" }, SecurityAlgorithms.RsaSha256),
    });

    private static string[] Values(string json, string property) =>
        JsonDocument.Parse(json).RootElement.EnumerateArray().Select(e => e.GetProperty(property).GetString()!).ToArray();
}
