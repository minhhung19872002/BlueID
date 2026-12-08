using System.Net;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 6.5: a tenant can keep people from consenting themselves; an administrator's consent then lets the application in.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12ConsentPolicyTests(StackFixture stack)
{
    [Fact]
    public async Task Without_user_consent_only_an_administrators_consent_lets_a_third_party_application_in()
    {
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var admin = await stack.CookieOfAsync("admin@acme.test");
        string upn;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var acme = await db.Tenants.IgnoreQueryFilters().Where(t => t.Slug == "acme").Select(t => t.Id).SingleAsync();
            upn = "consent." + Guid.NewGuid().ToString("N")[..8] + "@acme.test";
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
                .CreateUserAsync(acme, new NewUser(upn, "Consent Person", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var (_, apps) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/applications");
        var third = apps.GetProperty("data").EnumerateArray().Single(a => a.GetProperty("clientId").GetString() == "t-third");
        string? consentId = null;
        try
        {
            (await stack.ApiAsync(admin, HttpMethod.Patch, "/admin/v1/tenant", new { usersMayConsent = false })).Status.Should().Be(HttpStatusCode.OK);
            var (_, settings) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/tenant");
            settings.GetProperty("data").GetProperty("usersMayConsent").GetBoolean().Should().BeFalse();

            var cookie = await stack.CookieOfAsync(upn);
            var (_, challenge) = OAuthHelper.Pkce();
            var refused = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("t-third", "openid t.read", OAuthHelper.Api, challenge));
            // Contract 1.33 (B-28): people of the tenant may not consent themselves; the consent page lets them ask an administrator.
            refused.Location.Should().StartWith("/consent?ReturnUrl=").And.NotContain("code=");

            var (granted, grant) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/consents",
                new { applicationId = third.GetProperty("id").GetString(), scopes = new[] { "openid", "t.read" } });
            granted.Should().Be(HttpStatusCode.OK, grant.ToString());
            consentId = grant.GetProperty("data").GetProperty("id").GetString();

            var allowed = await oauth.AuthorizeAsync(cookie, OAuthHelper.CodeRequest("t-third", "openid t.read", OAuthHelper.Api, challenge));
            allowed.Location.Should().Contain("code=", "the administrator approved it for everyone");
        }
        finally
        {
            await stack.ApiAsync(admin, HttpMethod.Patch, "/admin/v1/tenant", new { usersMayConsent = true });
            if (consentId is not null)
            {
                await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/consents/{consentId}");
            }
        }
    }
}
