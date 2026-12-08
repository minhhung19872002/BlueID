using System.Net;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>Security review of the OIDC core (2026-11-30, BUG-103..109).</summary>
[Collection(StackCollection.Name)]
public sealed class Phase2HardeningTests(StackFixture stack)
{
    private readonly OAuthHelper oauth = new(stack);

    private async Task<(Guid Tenant, string Admin, User Person)> OwnTenantAsync(string prefix)
    {
        var slug = prefix + Guid.NewGuid().ToString("N")[..6];
        var domain = slug + ".test";
        User person;
        Guid tenant;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("Core review " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, domain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t.Id, new NewUser("admin@" + domain, "Admin", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            person = await w.CreateUserAsync(t.Id, new NewUser("person@" + domain, "Person", Password: StackFixture.UserPassword), Actor.System, default);
            tenant = t.Id;
        }

        var cookie = await stack.CookieOfAsync("admin@" + domain);
        await HardeningPolicies.EmergencyAccountAsync(stack, tenant, domain, cookie);
        return (tenant, cookie, person);
    }

    [Fact]
    public async Task Permissions_needing_an_administrator_are_granted_only_by_one()
    {
        var (_, admin, person) = await OwnTenantAsync("adm");
        var (st, reg) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Directory tool", kind = "public", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid", "directory.readwrite" },
        });
        st.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.Created);
        var app = reg.GetProperty("data").GetProperty("app");
        var clientId = app.GetProperty("clientId").GetString()!;
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var (_, challenge) = OAuthHelper.Pkce();

        // BUG-103: "directory.readwrite" needs an administrator's consent. Contract 1.33 (B-28): the consent page only lets the
        // person ask an administrator (request mode), never grant it; prompt=none keeps access_denied.
        var refused = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(clientId, "openid directory.readwrite", DirectoryWorld.DirectoryResource, challenge));
        refused.Location.Should().StartWith("/consent?ReturnUrl=").And.NotContain("code=");
        var silentRequest = OAuthHelper.CodeRequest(clientId, "openid directory.readwrite", DirectoryWorld.DirectoryResource, challenge);
        silentRequest["prompt"] = "none";
        var silent = await oauth.AuthorizeAsync(cookie, silentRequest);
        OAuthHelper.ErrorOf(silent).Should().Be(Errors.AccessDenied);

        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/consents",
            new { applicationId = app.GetProperty("id").GetString(), scopes = new[] { "openid", "directory.readwrite" } })).Status.Should().Be(HttpStatusCode.OK);
        var allowed = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest(clientId, "openid directory.readwrite", DirectoryWorld.DirectoryResource, challenge));
        allowed.Location.Should().Contain("code=", "the administrator approved it");

        // The products' back-office scopes are never given to a tenant's own application.
        var (bad, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Lookup tool", kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid", "internal.users.lookup" },
        });
        bad.Should().Be(HttpStatusCode.BadRequest);
        body.ToString().Should().Contain("scope_product_only");
    }

    [Fact]
    public async Task A_refused_refresh_leaves_the_token_usable_once_the_policy_allows_again()
    {
        await oauth.EnsureClientsAsync();
        var (tenant, admin, person) = await OwnTenantAsync("rfr");
        var tokens = await oauth.SignInAndGetTokensAsync(await stack.CookieOfAsync(person.UserPrincipalName));
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/access/policies", new
        {
            name = "Pause the app", state = "ON",
            conditions = new { users = new { include = new { users = new[] { person.Id } } }, applications = new { include = new[] { "t-spa" } } },
            grant = new { block = true },
        })).Status.Should().Be(HttpStatusCode.OK);
        (await oauth.RefreshAsync(tokens.RefreshToken!)).Error.Should().Be(Errors.InvalidGrant);

        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().AccessPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenant)
                .ExecuteUpdateAsync(p => p.SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow));
        }

        // BUG-104: the refusal did not spend the token; the retry is honest, not a reuse that ends the session.
        var again = await oauth.RefreshAsync(tokens.RefreshToken!);
        again.Status.Should().Be(HttpStatusCode.OK, again.Body.ToString());
        await using var check = stack.WebScope();
        (await check.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters()
            .AnyAsync(s => s.UserId == person.Id && s.RevokedAt == null)).Should().BeTrue();
    }

    [Fact]
    public async Task Introspection_reports_the_token_of_an_ended_session_inactive()
    {
        await oauth.EnsureClientsAsync();
        var (tenant, _, person) = await OwnTenantAsync("int");
        // Tokens of the confidential test client: it may introspect what it was given (OpenIddict: presenter or audience).
        var (verifier, challenge) = OAuthHelper.Pkce();
        var a = await oauth.AuthorizeAsync(await stack.CookieOfAsync(person.UserPrincipalName), OAuthHelper.CodeRequest("t-conf", "openid t.read", OAuthHelper.Api, challenge));
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = OAuthHelper.QueryOf(a.Location!)["code"], ["redirect_uri"] = OAuthHelper.Redirect,
            ["code_verifier"] = verifier, ["resource"] = OAuthHelper.Api,
        }, ("t-conf", OAuthHelper.Secret));
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());
        (await oauth.IntrospectAsync(tokens.AccessToken!)).GetProperty("active").GetBoolean().Should().BeTrue();
        await using (var scope = stack.WebScope())
        {
            var sid = Guid.Parse(OAuthHelper.Read(tokens.AccessToken!).GetClaim("sid").Value);
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().RevokeSessionsAsync(tenant, person.Id, [sid], "admin_revoked", Actor.System, default);
        }

        // BUG-108: as userinfo and refresh already do.
        (await oauth.IntrospectAsync(tokens.AccessToken!)).GetProperty("active").GetBoolean().Should().BeFalse();
    }
}
