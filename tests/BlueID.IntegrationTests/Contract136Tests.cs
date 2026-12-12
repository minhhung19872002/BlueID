using System.Net;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.36 (BlueChat R7, docs/00 D76): an organisation's confidential application acts as itself (client credentials) with the application
/// roles its organisation assigned it — a bot of the tenant gets a Chat.Bot token. No scopes, only its own organisation, only assigned resources.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract136Tests(StackFixture stack)
{
    [Fact]
    public async Task An_organisations_application_acts_as_itself_with_the_roles_its_organisation_assigned()
    {
        var (tenantId, admin) = await TenantAsync("cc");
        var cookie = await stack.CookieOfAsync(admin);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name = "Ops bot", kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid", "sample.read" } });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var data = body.GetProperty("data");
        var appId = data.GetProperty("app").GetProperty("id").GetGuid();
        var clientId = data.GetProperty("app").GetProperty("clientId").GetString()!;
        var secret = data.GetProperty("clientSecret").GetString()!;
        var oauth = new OAuthHelper(stack);
        Dictionary<string, string> Form(string? scope = null, string? tenant = null)
        {
            var f = new Dictionary<string, string> { ["grant_type"] = GrantTypes.ClientCredentials, ["resource"] = StackFixture.SampleApi };
            if (scope is not null)
            {
                f["scope"] = scope;
            }

            if (tenant is not null)
            {
                f["tenant"] = tenant;
            }

            return f;
        }

        // Nothing assigned yet: no token.
        (await oauth.TokenAsync(Form(), (clientId, secret))).Error.Should().Be(Errors.UnauthorizedClient);

        var resourceId = await DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-role-assignments", new { resourceId, role = "Sample.Admin", applicationId = appId })).Status
            .Should().Be(HttpStatusCode.OK);

        var issued = await oauth.TokenAsync(Form(), (clientId, secret));
        issued.Status.Should().Be(HttpStatusCode.OK, issued.Body.ToString());
        var token = new JsonWebToken(issued.AccessToken);
        token.GetClaim("idtyp").Value.Should().Be("app");
        token.GetClaim("tid").Value.Should().Be(tenantId.ToString("D"));
        token.Audiences.Should().Equal(StackFixture.SampleApi);
        token.Claims.Where(c => c.Type == "roles").Select(c => c.Value).Should().Equal("Sample.Admin");
        token.TryGetClaim("scp", out _).Should().BeFalse("an application acting as itself has roles, not delegated scopes");

        // Roles only, its own organisation only, and only resources it holds a role of.
        (await oauth.TokenAsync(Form(scope: "sample.read"), (clientId, secret))).Error.Should().Be(Errors.InvalidScope);
        (await oauth.TokenAsync(Form(tenant: Guid.NewGuid().ToString("D")), (clientId, secret))).Error.Should().Be(Errors.InvalidRequest);
        var other = new Dictionary<string, string> { ["grant_type"] = GrantTypes.ClientCredentials, ["resource"] = OAuthHelper.Api };
        (await oauth.TokenAsync(other, (clientId, secret))).Error.Should().Be(Errors.UnauthorizedClient);

        // Removing the role ends it; blocking the application too (1.34).
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-role-assignments/remove", new { resourceId, role = "Sample.Admin", applicationId = appId }))
            .Status.Should().Be(HttpStatusCode.OK);
        (await oauth.TokenAsync(Form(), (clientId, secret))).Error.Should().Be(Errors.UnauthorizedClient);
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-role-assignments", new { resourceId, role = "Sample.Admin", applicationId = appId })).Status
            .Should().Be(HttpStatusCode.OK);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().BlockApplicationAsync(tenantId, appId, null, Actor.System, default);
        }

        (await oauth.TokenAsync(Form(), (clientId, secret))).Error.Should().Be(Errors.AccessDenied);
    }

    [Fact]
    public async Task Applications_registered_before_1_36_get_the_grant_at_start_and_public_ones_never()
    {
        var (tenantId, _) = await TenantAsync("old");
        var slug = Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var registry = scope.ServiceProvider.GetRequiredService<ApplicationRegistry>();
        await registry.EnsureClientAsync(tenantId, new ClientDefinition("old-conf-" + slug, "Old server app", ApplicationKind.Confidential, [OAuthHelper.Redirect], [],
            [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [], ["openid"], ClientSecret: OAuthHelper.Secret), default);
        await registry.EnsureClientAsync(tenantId, new ClientDefinition("old-spa-" + slug, "Old SPA", ApplicationKind.Public, [OAuthHelper.Redirect], [],
            [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [], ["openid"]), default);
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        async Task<bool> GrantedAsync(string clientId) =>
            await manager.HasPermissionAsync((await manager.FindByClientIdAsync("" + clientId))!, Permissions.GrantTypes.ClientCredentials);

        (await GrantedAsync("old-conf-" + slug)).Should().BeFalse();
        await registry.GrantClientCredentialsToTenantAppsAsync(default);
        await registry.GrantClientCredentialsToTenantAppsAsync(default);
        (await GrantedAsync("old-conf-" + slug)).Should().BeTrue();
        (await GrantedAsync("old-spa-" + slug)).Should().BeFalse("public clients never act as themselves");
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }

    private async Task<(Guid Id, string Admin)> TenantAsync(string tag)
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        var slug = "c136" + tag + "-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return (tenant.Id, admin);
    }
}
