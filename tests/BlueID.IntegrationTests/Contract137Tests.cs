using System.Net;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using static OpenIddict.Abstractions.OpenIddictConstants;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.37 (BlueChat R8, docs/00 D78): a token of an application acting as itself carries the application's registered name in
/// <c>app_displayname</c>, so a product can show who made a change; user tokens do not carry it.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract137Tests(StackFixture stack)
{
    [Fact]
    public async Task An_application_token_carries_the_applications_registered_name()
    {
        var (_, admin) = await TenantAsync();
        var cookie = await stack.CookieOfAsync(admin);
        const string name = "Bot vận hành Đà Nẵng";
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/applications",
            new { name, kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid" } });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var data = body.GetProperty("data");
        var appId = data.GetProperty("app").GetProperty("id").GetGuid();
        var clientId = data.GetProperty("app").GetProperty("clientId").GetString()!;
        var secret = data.GetProperty("clientSecret").GetString()!;

        Guid resourceId;
        await using (var scope = stack.WebScope())
        {
            resourceId = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ApiResources.IgnoreQueryFilters()
                .Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync();
        }

        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/app-role-assignments", new { resourceId, role = "Sample.Admin", applicationId = appId })).Status
            .Should().Be(HttpStatusCode.OK);
        var issued = await new OAuthHelper(stack).TokenAsync(
            new Dictionary<string, string> { ["grant_type"] = GrantTypes.ClientCredentials, ["resource"] = StackFixture.SampleApi }, (clientId, secret));
        issued.Status.Should().Be(HttpStatusCode.OK, issued.Body.ToString());
        var token = new JsonWebToken(issued.AccessToken);
        token.GetClaim("idtyp").Value.Should().Be("app");
        token.GetClaim("app_displayname").Value.Should().Be(name);

        // A user's token names the application through azp/client_id as before, without app_displayname.
        var userToken = await new OAuthHelper(stack).SignInAndGetTokensAsync(cookie);
        userToken.Status.Should().Be(HttpStatusCode.OK, userToken.Body.ToString());
        new JsonWebToken(userToken.AccessToken).TryGetClaim("app_displayname", out _).Should().BeFalse();
    }

    private async Task<(Guid Id, string Admin)> TenantAsync()
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        var slug = "c137-" + Guid.NewGuid().ToString("N")[..8];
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
