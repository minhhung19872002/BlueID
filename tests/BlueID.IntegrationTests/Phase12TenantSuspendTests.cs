using System.Net;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 3.2 / docs/05 7.2: a platform operator suspends and resumes a customer tenant.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12TenantSuspendTests(StackFixture stack)
{
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public async Task Suspending_a_tenant_ends_its_sessions_refuses_it_and_tells_products_resuming_lets_it_back()
    {
        await oauth.EnsureClientsAsync();
        // A platform operator of its own (the seeded platform administrator must change its password first).
        var operatorUpn = "op-" + Guid.NewGuid().ToString("N")[..8] + "@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var platformTenant = await db.Tenants.IgnoreQueryFilters().SingleAsync(t => t.Type == TenantType.Platform);
            var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var op = await writer.CreateUserAsync(platformTenant.Id, new NewUser(operatorUpn, "Platform Operator", Password: StackFixture.UserPassword), Actor.System, default);
            await writer.AssignAdminRoleAsync(platformTenant.Id, op.Id, BlueID.Application.Security.AdminRoles.PlatformAdmin, Actor.System, default);
        }

        var platform = await stack.CookieOfAsync(operatorUpn);
        var slug = "sus" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var (created, body) = await stack.ApiAsync(platform, HttpMethod.Post, "/admin/v1/platform/tenants", new
        {
            name = "Suspended Org", slug, domain, defaultLocale = "en", defaultTimeZone = "UTC",
            adminUserPrincipalName = "admin@" + domain, adminDisplayName = "Org Admin", adminPassword = "Kestrel-Harbour-2026-qz",
        });
        created.Should().Be(HttpStatusCode.Created, body.ToString());
        var tenantId = Guid.Parse(body.GetProperty("data").GetProperty("id").GetString()!);
        var upn = "person@" + domain;
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(tenantId,
                new NewUser(upn, "Some Person", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(upn);
        var tokens = await oauth.SignInAndGetTokensAsync(cookie);
        tokens.RefreshToken.Should().NotBeNullOrEmpty();

        // An application of the tenant holds a directory token from before the suspension (docs/05 12: then 403 tenant_suspended).
        var appId = "sus-app-" + slug;
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<BlueID.Application.OAuth.ApplicationRegistry>().EnsureClientAsync(tenantId,
                new BlueID.Application.OAuth.ClientDefinition(appId, "Suspended org app", ApplicationKind.Confidential, [], [],
                    [OpenIddict.Abstractions.OpenIddictConstants.GrantTypes.ClientCredentials], [DirectoryWorld.DirectoryResource], ["directory.read.all"],
                    ClientSecret: OAuthHelper.Secret, FirstParty: true), default);
        }

        var appToken = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["scope"] = "directory.read.all", ["resource"] = DirectoryWorld.DirectoryResource,
        }, (appId, OAuthHelper.Secret));
        appToken.Status.Should().Be(HttpStatusCode.OK, appToken.Body.ToString());
        async Task<(HttpStatusCode Status, string Body)> DirectoryCallAsync()
        {
            using var api = stack.Api.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
            using var req = new HttpRequestMessage(HttpMethod.Get, "/directory/v1/users?top=1");
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", appToken.AccessToken);
            var res = await api.SendAsync(req);
            return (res.StatusCode, await res.Content.ReadAsStringAsync());
        }

        (await DirectoryCallAsync()).Status.Should().Be(HttpStatusCode.OK);

        // Only platform operators, never the platform tenant itself.
        var acme = await stack.CookieOfAsync("admin@acme.test");
        (await stack.ApiAsync(acme, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenantId}/suspend", new { reason = "x" })).Status.Should().Be(HttpStatusCode.Forbidden);
        Guid platformId;
        await using (var scope = stack.WebScope())
        {
            platformId = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Tenants.IgnoreQueryFilters()
                .Where(t => t.Type == TenantType.Platform).Select(t => t.Id).SingleAsync();
        }

        var (refused, error) = await stack.ApiAsync(platform, HttpMethod.Post, $"/admin/v1/platform/tenants/{platformId}/suspend", new { reason = "x" });
        refused.Should().Be(HttpStatusCode.UnprocessableEntity, error.ToString());

        var (suspended, after) = await stack.ApiAsync(platform, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenantId}/suspend", new { reason = "billing" });
        suspended.Should().Be(HttpStatusCode.OK, after.ToString());
        after.GetProperty("data").GetProperty("status").GetString().Should().BeOneOf("Suspended", "SUSPENDED");
        var whileSuspended = await DirectoryCallAsync();
        whileSuspended.Status.Should().Be(HttpStatusCode.Forbidden);
        whileSuspended.Body.Should().Contain("\"tenant_suspended\"");

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.Sessions.IgnoreQueryFilters().CountAsync(s => s.TenantId == tenantId && s.RevokedAt == null)).Should().Be(0, "every session ends");
            var events = await db.Outbox.IgnoreQueryFilters().Where(o => o.SubjectId == tenantId).ToListAsync();
            events.Should().ContainSingle(o => o.EventType == "tenant.suspended").Which.Payload.Should().Contain("billing");
        }

        (await oauth.RefreshAsync(tokens.RefreshToken!)).Error.Should().Be("invalid_grant");
        (await stack.SignInAsync(upn, StackFixture.UserPassword)).Cookie.Should().BeNull("nobody of a suspended tenant signs in");
        // Suspending again changes nothing (no second event).
        (await stack.ApiAsync(platform, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenantId}/suspend", new { reason = "again" })).Status.Should().Be(HttpStatusCode.OK);

        var (resumed, back) = await stack.ApiAsync(platform, HttpMethod.Post, $"/admin/v1/platform/tenants/{tenantId}/resume");
        resumed.Should().Be(HttpStatusCode.OK, back.ToString());
        back.GetProperty("data").GetProperty("status").GetString().Should().BeOneOf("Active", "ACTIVE");
        (await stack.SignInAsync(upn, StackFixture.UserPassword)).Cookie.Should().NotBeNull("a resumed tenant signs in again");
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var kinds = await db.Outbox.IgnoreQueryFilters().Where(o => o.SubjectId == tenantId && o.EventType.StartsWith("tenant.s") || o.SubjectId == tenantId && o.EventType == "tenant.resumed")
                .OrderBy(o => o.Id).Select(o => o.EventType).ToListAsync();
            kinds.Should().Equal("tenant.suspended", "tenant.resumed");
        }
    }
}
