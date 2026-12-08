using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static OpenIddict.Abstractions.OpenIddictConstants;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.34 (BlueAdmin B-29, docs/00 D74): an organisation blocks an application. No one signs in to it or refreshes its tokens there,
/// the consent page offers neither consent nor a request; consents are kept, so unblocking restores the application as it was.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract134Tests(StackFixture stack)
{
    private const string Scope = "openid offline_access t.read";

    [Fact]
    public async Task A_blocked_application_signs_no_one_in_refreshes_nothing_and_comes_back_as_it_was_when_unblocked()
    {
        var t = await TenantAsync("blk");
        var person = await PersonAsync(t, "kiri");
        using var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        var oauth = new OAuthHelper(stack);
        var admin = await stack.CookieOfAsync(t.Admin);

        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/consents", new { applicationId = t.AppId, scopes = Scope.Split(' ') })).Status
            .Should().Be(HttpStatusCode.OK);
        var tokens = await oauth.SignInAndGetTokensAsync(browser.Session!, Scope, OAuthHelper.Api, t.ClientId);
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());

        // A refresh token that outlived the block (a refresh racing it): the block itself refuses it. Blocked here through the writer only,
        // without the revocation the API adds.
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().BlockApplicationAsync(t.Id, t.AppId, null, Actor.System, default);
        }

        var refused = await oauth.RefreshAsync(tokens.RefreshToken!, t.ClientId);
        refused.Error.Should().Be(Errors.AccessDenied, refused.Body.ToString());
        refused.Body.GetProperty("error_description").GetString().Should().Be(BlockedApps.Description);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().UnblockApplicationAsync(t.Id, t.AppId, Actor.System, default);
        }

        var (blocked, item) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = t.AppId, reason = "Not approved by IT" });
        blocked.Should().Be(HttpStatusCode.OK, item.ToString());
        var data = item.GetProperty("data");
        data.GetProperty("applicationId").GetString().Should().Be(t.AppId.ToString("D"));
        data.GetProperty("application").GetString().Should().Be("Notes " + t.Domain);
        data.GetProperty("reason").GetString().Should().Be("Not approved by IT");
        data.GetProperty("blockedBy").GetString().Should().NotBeNullOrEmpty();

        // Blocking again updates the reason; still one block.
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = t.AppId })).Status.Should().Be(HttpStatusCode.OK);
        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/applications/blocked");
        list.GetProperty("data").EnumerateArray().Should().ContainSingle().Which.GetProperty("reason").ValueKind.Should().Be(JsonValueKind.Null);

        // Blocking through the API revoked the refresh tokens issued before.
        (await oauth.RefreshAsync(tokens.RefreshToken!, t.ClientId)).Error.Should().Be(Errors.InvalidGrant);

        // Signing in is refused, with prompt=none too, and logged with the reason app_blocked.
        var (_, challenge) = OAuthHelper.Pkce();
        var request = OAuthHelper.CodeRequest(t.ClientId, Scope, OAuthHelper.Api, challenge);
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(browser.Session, request)).Should().Be(Errors.AccessDenied);
        var silent = new Dictionary<string, string?>(request) { ["prompt"] = "none" };
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(browser.Session, silent)).Should().Be(Errors.AccessDenied);
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.SignInLogs.IgnoreQueryFilters().CountAsync(l => l.UserId == person.Id && l.FailureCode == BlockedApps.LogReason && l.ClientId == t.ClientId))
                .Should().BeGreaterThanOrEqualTo(3, "authorize twice and the refresh");
        }

        // The consent page says so and offers neither a consent nor a request; a direct POST writes nothing.
        var consentUrl = "/consent?ReturnUrl=" + Uri.EscapeDataString("/connect/authorize?" + string.Join("&",
            request.Where(kv => kv.Value is not null).Select(kv => kv.Key + "=" + Uri.EscapeDataString(kv.Value!)))) + "&ui_locales=en";
        await browser.GetAsync(consentUrl);
        browser.Html.Should().Contain("consent-blocked").And.NotContain("value=\"allow\"").And.NotContain("name=\"Reason\"");
        await browser.PostAsync(consentUrl, ("ReturnUrl", browser.Hidden("ReturnUrl")), ("decision", "allow"));
        (browser.Location ?? browser.Html).Should().Contain(BlueID.Web.Controllers.OidcController.DeniedMarker);
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.Consents.IgnoreQueryFilters().AnyAsync(c => c.UserId == person.Id)).Should().BeFalse();
            var app = await db.ClientApplications.IgnoreQueryFilters().SingleAsync(a => a.Id == t.AppId);
            var ask = () => scope.ServiceProvider.GetRequiredService<ConsentRequests>().RequestAsync(t.Id, person.Id, app, ["t.read"], "Please",
                new Actor(person.Id, null, null, null), default);
            (await ask.Should().ThrowAsync<AppException>()).Which.Code.Should().Be("app_blocked");
        }

        // Unblocked: the organisation's consent still holds; the tokens revoked at the block stay revoked.
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/applications/blocked/{t.AppId}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/applications/blocked/{t.AppId}")).Status.Should().Be(HttpStatusCode.NotFound);
        (await oauth.RefreshAsync(tokens.RefreshToken!, t.ClientId)).Error.Should().Be(Errors.InvalidGrant, "tokens revoked at the block stay revoked");
        (await oauth.SignInAndGetTokensAsync(browser.Session!, Scope, OAuthHelper.Api, t.ClientId)).Status.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Platform_applications_cannot_be_blocked_and_only_administrators_block()
    {
        var t = await TenantAsync("fp");
        var admin = await stack.CookieOfAsync(t.Admin);
        Guid firstParty;
        await using (var scope = stack.WebScope())
        {
            firstParty = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters()
                .Where(a => a.FirstParty && a.DeletedAt == null).Select(a => a.Id).FirstAsync();
        }

        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = firstParty });
        status.Should().Be(HttpStatusCode.UnprocessableEntity, body.ToString());
        body.ToString().Should().Contain("app_not_blockable");
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = Guid.NewGuid() })).Status
            .Should().Be(HttpStatusCode.NotFound);
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = t.AppId, reason = new string('x', 501) })).Status
            .Should().Be(HttpStatusCode.BadRequest);

        var member = await PersonAsync(t, "member");
        var memberCookie = await stack.CookieOfAsync(member.UserPrincipalName);
        (await stack.ApiAsync(memberCookie, HttpMethod.Post, "/admin/v1/applications/blocked", new { applicationId = t.AppId })).Status
            .Should().Be(HttpStatusCode.Forbidden);
        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/applications/blocked");
        list.GetProperty("data").EnumerateArray().Should().BeEmpty();
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin, string ClientId, Guid AppId);

    private async Task<TestTenant> TenantAsync(string tag)
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        var slug = "c134" + tag + "-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var clientId = "t-notes-" + slug;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(tenant.Id, new ClientDefinition(clientId, "Notes " + domain,
            ApplicationKind.Public, [OAuthHelper.Redirect], [], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [OAuthHelper.Api],
            [.. ApplicationRegistry.OidcScopes, "t.read"]), default);
        var appId = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters()
            .Where(a => a.ClientId == clientId).Select(a => a.Id).SingleAsync();
        return new TestTenant(tenant.Id, domain, admin, clientId, appId);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
    }
}
