using System.Net;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 6.5: another publisher's multi-tenant application is used by a tenant only after its administrator added it.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12ExternalAppTests(StackFixture stack)
{
    [Fact]
    public async Task A_multi_tenant_application_of_another_publisher_needs_adding_by_the_tenant()
    {
        // The publisher: a tenant of its own registers a multi-tenant application.
        var slug = "pub" + Guid.NewGuid().ToString("N")[..8];
        var publisherAdmin = "admin@" + slug + ".test";
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Publisher Org", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, slug + ".test", verified: true, isDefault: true, Actor.System, default);
            var admin = await w.CreateUserAsync(tenant.Id, new NewUser(publisherAdmin, "Publisher Admin", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
        }

        var publisher = await stack.CookieOfAsync(publisherAdmin);
        var (created, body) = await stack.ApiAsync(publisher, HttpMethod.Post, "/admin/v1/applications", new
        {
            name = "Expense SaaS", kind = "public", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { "openid", "profile" }, multiTenant = true,
        });
        created.Should().Be(HttpStatusCode.Created, body.ToString());
        var app = body.GetProperty("data").GetProperty("app");
        app.GetProperty("multiTenant").GetBoolean().Should().BeTrue();
        var clientId = app.GetProperty("clientId").GetString()!;

        // acme has not added it: its people are refused before any consent page.
        var person = await stack.CookieOfAsync("admin@acme.test");
        var oauth = new OAuthHelper(stack);
        var (_, challenge) = OAuthHelper.Pkce();
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(person, OAuthHelper.CodeRequest(clientId, "openid profile", null, challenge))).Should().Be(Errors.AccessDenied);

        // A publisher cannot "add" its own application; a first-party product needs no adding.
        (await stack.ApiAsync(publisher, HttpMethod.Post, "/admin/v1/applications/external", new { clientId })).Status.Should().Be(HttpStatusCode.UnprocessableEntity);
        var acmeAdmin = await stack.CookieOfAsync("admin@acme.test");
        (await stack.ApiAsync(acmeAdmin, HttpMethod.Post, "/admin/v1/applications/external", new { clientId = "sample-product" })).Status
            .Should().Be(HttpStatusCode.UnprocessableEntity);

        // acme adds it: its people reach the consent step (the application is not first-party).
        var (added, addedBody) = await stack.ApiAsync(acmeAdmin, HttpMethod.Post, "/admin/v1/applications/external", new { clientId });
        added.Should().Be(HttpStatusCode.OK, addedBody.ToString());
        addedBody.GetProperty("data").GetProperty("publisher").GetString().Should().Be("Publisher Org");
        (await stack.ApiAsync(acmeAdmin, HttpMethod.Post, "/admin/v1/applications/external", new { clientId })).Status.Should().Be(HttpStatusCode.Conflict);
        var reached = await oauth.AuthorizeAsync(person, OAuthHelper.CodeRequest(clientId, "openid profile", null, challenge));
        reached.Location.Should().StartWith("/consent");

        // Removed again: refused again.
        var appId = addedBody.GetProperty("data").GetProperty("applicationId").GetString();
        (await stack.ApiAsync(acmeAdmin, HttpMethod.Delete, $"/admin/v1/applications/external/{appId}")).Status.Should().Be(HttpStatusCode.OK);
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(person, OAuthHelper.CodeRequest(clientId, "openid profile", null, challenge))).Should().Be(Errors.AccessDenied);
    }
}
