using System.Net;
using System.Text.Json;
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
/// Contract 1.33 (BlueAdmin B-28, docs/05 6.x, docs/00 D73): a person who may not consent asks the organisation's administrators on the
/// consent page; administrators list, approve (organisation-wide consent) or deny the requests; everyone concerned gets a mail.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract133Tests(StackFixture stack)
{
    [Fact]
    public async Task A_person_asks_an_administrator_who_approves_the_application_for_the_organisation()
    {
        var t = await TenantAsync("ok");
        var person = await PersonAsync(t, "asker");
        using var browser = await SignedInAsync(person);
        var oauth = new OAuthHelper(stack);
        var (_, challenge) = OAuthHelper.Pkce();
        var authorize = OAuthHelper.CodeRequest(t.ClientId, "openid t.read", OAuthHelper.Api, challenge);

        // No immediate refusal: the consent page in request mode.
        var first = await oauth.AuthorizeAsync(browser.Session, authorize);
        first.Location.Should().StartWith("/consent?ReturnUrl=", first.Body);
        await browser.GetAsync(first.Location! + "&ui_locales=en");
        browser.Html.Should().Contain("name=\"Reason\"").And.NotContain("value=\"allow\"");

        // A consent POST in request mode is refused (back to the application with access_denied).
        await browser.PostAsync(first.Location! + "&ui_locales=en", ("ReturnUrl", browser.Hidden("ReturnUrl")), ("decision", "allow"));
        // (A meta-refresh page continues the protocol, BUG-122.)
        (browser.Location ?? browser.Html).Should().Contain("/connect/authorize?").And.Contain(BlueID.Web.Controllers.OidcController.DeniedMarker);

        await browser.GetAsync(first.Location! + "&ui_locales=en");
        await browser.PostAsync(first.Location! + "&ui_locales=en", ("ReturnUrl", browser.Hidden("ReturnUrl")), ("Reason", "  "), ("decision", "request"));
        browser.Html.Should().Contain("reason-error", "a reason is required");
        await browser.PostAsync(first.Location! + "&ui_locales=en", ("ReturnUrl", browser.Hidden("ReturnUrl")), ("Reason", "Expense reports for the trip"),
            ("decision", "request"));
        browser.Html.Should().Contain("consent-request-pending");

        // Asking again shows the waiting request; no second request, no second mail.
        var again = await oauth.AuthorizeAsync(browser.Session, authorize);
        await browser.GetAsync(again.Location! + "&ui_locales=en");
        browser.Html.Should().Contain("consent-request-pending");
        var adminMail = await stack.MailToAsync(t.Admin);
        adminMail.Should().ContainSingle(m => m.Subject.Contains("asks to use")).Which.Body.Should().Contain(person.DisplayName).And.Contain("Expense reports for the trip").And.Contain("t.read");

        var admin = await stack.CookieOfAsync(t.Admin);
        var (status, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/consent-requests?status=PENDING");
        status.Should().Be(HttpStatusCode.OK, list.ToString());
        var item = list.GetProperty("data").EnumerateArray().Should().ContainSingle().Subject;
        item.GetProperty("application").GetString().Should().Be("Expense " + t.Domain);
        item.GetProperty("publisher").ValueKind.Should().Be(JsonValueKind.Null);
        item.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()).Should().BeEquivalentTo("openid", "t.read");
        item.GetProperty("requestedBy").GetProperty("userId").GetString().Should().Be(person.Id.ToString("D"));
        item.GetProperty("requestedBy").GetProperty("userPrincipalName").GetString().Should().Be(person.UserPrincipalName);
        item.GetProperty("reason").GetString().Should().Be("Expense reports for the trip");
        item.GetProperty("status").GetString().Should().Be("PENDING");
        var id = item.GetProperty("id").GetString();

        var (approved, decision) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/consent-requests/{id}/approve");
        approved.Should().Be(HttpStatusCode.OK, decision.ToString());
        decision.GetProperty("data").GetProperty("status").GetString().Should().Be("APPROVED");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/consent-requests/{id}/approve")).Status.Should().Be(HttpStatusCode.Conflict);
        var (_, consents) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/consents");
        consents.GetProperty("data").EnumerateArray().Should().Contain(c => c.GetProperty("application").GetString() == "Expense " + t.Domain &&
                                                                            c.GetProperty("userId").ValueKind == JsonValueKind.Null);
        (await stack.MailToAsync(person.UserPrincipalName)).Should().ContainSingle(m => m.Subject.Contains("was approved"));

        var allowed = await oauth.AuthorizeAsync(browser.Session, authorize);
        allowed.Location.Should().Contain("code=", "the organisation approved it");
    }

    [Fact]
    public async Task Denying_settles_every_pending_request_for_the_application()
    {
        var t = await TenantAsync("no");
        var first = await PersonAsync(t, "one");
        var second = await PersonAsync(t, "two");
        foreach (var p in new[] { first, second })
        {
            await using var scope = stack.WebScope();
            var app = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ClientApplications.IgnoreQueryFilters().SingleAsync(a => a.ClientId == t.ClientId);
            await scope.ServiceProvider.GetRequiredService<ConsentRequests>().RequestAsync(t.Id, p.Id, app, ["openid", "t.read", "no.such.scope"], "Need it",
                new Actor(p.Id, null, null, null), default);
        }

        var admin = await stack.CookieOfAsync(t.Admin);
        (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/consent-requests?status=MAYBE")).Status.Should().Be(HttpStatusCode.BadRequest);
        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/consent-requests");
        var items = list.GetProperty("data").EnumerateArray().ToList();
        items.Should().HaveCount(2);
        items[0].GetProperty("scopes").EnumerateArray().Select(s => s.GetString()).Should().BeEquivalentTo(["openid", "t.read"], "unknown scopes are dropped");

        // Someone without an administrator role cannot decide.
        var member = await stack.CookieOfAsync(first.UserPrincipalName);
        (await stack.ApiAsync(member, HttpMethod.Post, $"/admin/v1/consent-requests/{items[0].GetProperty("id").GetString()}/deny", new { reason = "x" }))
            .Status.Should().Be(HttpStatusCode.Forbidden);

        var (denied, decision) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/consent-requests/{items[0].GetProperty("id").GetString()}/deny",
            new { reason = "Use the company expense tool" });
        denied.Should().Be(HttpStatusCode.OK, decision.ToString());
        decision.GetProperty("data").GetProperty("decisionReason").GetString().Should().Be("Use the company expense tool");
        var (_, after) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/consent-requests?status=DENIED");
        after.GetProperty("data").EnumerateArray().Should().HaveCount(2, "one decision per application");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/consent-requests/{items[1].GetProperty("id").GetString()}/approve"))
            .Status.Should().Be(HttpStatusCode.Conflict);
        foreach (var p in new[] { first, second })
        {
            (await stack.MailToAsync(p.UserPrincipalName)).Should().ContainSingle(m => m.Subject.Contains("was not approved") && m.Body.Contains("Use the company expense tool"));
        }

        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/consent-requests/{Guid.NewGuid()}/deny", new { reason = "x" })).Status
            .Should().Be(HttpStatusCode.NotFound);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin, string ClientId);

    /// <summary>A tenant that keeps people from consenting, with a global administrator and its own third-party application.</summary>
    private async Task<TestTenant> TenantAsync(string tag)
    {
        await new OAuthHelper(stack).EnsureClientsAsync();
        var slug = "c133" + tag + "-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var clientId = "t-exp-" + slug;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        await w.UpdateTenantAsync(tenant.Id, null, null, null, Actor.System, default, usersMayConsent: false);
        await scope.ServiceProvider.GetRequiredService<ApplicationRegistry>().EnsureClientAsync(tenant.Id, new ClientDefinition(clientId, "Expense " + domain,
            ApplicationKind.Public, [OAuthHelper.Redirect], [], [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken], [OAuthHelper.Api],
            [.. ApplicationRegistry.OidcScopes, "t.read"]), default);
        return new TestTenant(tenant.Id, domain, admin, clientId);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}@{t.Domain}", "Person " + local + " " + t.Domain[..10], Password: StackFixture.UserPassword), Actor.System, default);
    }

    private async Task<Browser> SignedInAsync(User person)
    {
        var browser = new Browser(stack);
        await browser.PasswordAsync(person.UserPrincipalName, StackFixture.UserPassword);
        browser.Session.Should().NotBeNull();
        return browser;
    }
}
