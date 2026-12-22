using System.Net;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Conditional access "require password change" for risky people (contract 1.42, docs/00 D119, docs/13 row 14e).</summary>
[Collection(StackCollection.Name)]
public sealed class PasswordChangeGrantTests(StackFixture stack)
{
    private sealed record World(Guid Tenant, string AdminCookie, User Person, IReadOnlyList<string> Codes, string NewPassword);

    private async Task<World> WorldAsync(string prefix)
    {
        var slug = prefix + "-" + Guid.NewGuid().ToString("N")[..8];
        Guid tenantId;
        User owner, person;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            tenantId = tenant.Id;
            await w.AddDomainAsync(tenant.Id, slug + ".test", true, true, Actor.System, default);
            owner = await w.CreateUserAsync(tenant.Id, new NewUser("owner@" + slug + ".test", "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            person = await w.CreateUserAsync(tenant.Id, new NewUser("member@" + slug + ".test", "Member", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync(owner.UserPrincipalName);
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = new[] { owner.Id } })).Status.Should().Be(HttpStatusCode.OK);
        await Phase3Tenant.EnrolTotpAsync(stack, await stack.CookieOfAsync(person.UserPrincipalName));
        await using var s = stack.WebScope();
        var codes = await s.ServiceProvider.GetRequiredService<MfaService>().RegenerateRecoveryCodesAsync(person, Actor.System, default);
        return new World(tenantId, cookie, person, codes, "Lantern-orbit-" + slug + "-41");
    }

    private static object Policy(Guid person, object applications, object grant, string[]? userRisk) => new
    {
        name = "Risky people change their password", state = "ON",
        conditions = new { users = new { include = new { users = new[] { person } } }, applications, userRisk },
        grant,
    };

    private async Task RiskAsync(World w)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().RaiseUserRiskAsync(w.Tenant, w.Person.Id, "HIGH", "success_after_failures", default);
    }

    private async Task<string> RiskStateAsync(World w) =>
        await new DirectoryWorld(stack).DbAsync(db => db.UserRisks.IgnoreQueryFilters().Where(r => r.UserId == w.Person.Id).Select(r => r.State).SingleAsync());

    /// <summary>Password and a recovery code; the browser is left on the answer of the second step.</summary>
    private static async Task SignInAsync(Browser b, World w, string password, int code)
    {
        await b.PasswordAsync(w.Person.UserPrincipalName, password);
        await b.FollowAsync();
        await b.PostAsync("/login/mfa?handler=Recovery&ui_locales=en", ("t", b.Hidden("t")), ("Code", w.Codes[code]));
        b.Session.Should().NotBeNull(b.Html);
    }

    [Fact]
    public async Task A_risky_person_changes_the_password_before_an_application_opens_and_the_risk_is_gone()
    {
        var oauth = new OAuthHelper(stack);
        await oauth.EnsureClientsAsync();
        var w = await WorldAsync("pwc");
        var (made, saml) = await stack.ApiAsync(w.AdminCookie, HttpMethod.Post, "/admin/v1/enterprise-apps/saml",
            new { name = "Wiki", entityId = "https://wiki." + w.Tenant.ToString("N") + ".test", acsUrl = "https://wiki.test/acs", assignmentRequired = false, enabled = true });
        made.Should().Be(HttpStatusCode.OK, saml.ToString());
        var samlId = saml.GetProperty("data").GetProperty("id").GetGuid();
        var apps = new { include = new[] { "t-spa", "blueadmin-cli", saml.GetProperty("data").GetProperty("entityId").GetString()! } };
        var good = new { requireMfa = true, requirePasswordChange = true };

        // Only with a live user risk to clear, a second factor, and no block.
        foreach (var (grant, risk) in new (object, string[]?)[]
                 {
                     (good, null), (good, ["none", "high"]), (new { requirePasswordChange = true }, ["high"]),
                     (new { block = true, requireMfa = true, requirePasswordChange = true }, ["high"]),
                 })
        {
            var bad = await stack.ApiAsync(w.AdminCookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(w.Person.Id, apps, grant, risk));
            bad.Status.Should().Be(HttpStatusCode.BadRequest);
            bad.Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("policy_password_change_invalid");
        }

        var saved = await stack.ApiAsync(w.AdminCookie, HttpMethod.Post, "/admin/v1/access/policies", Policy(w.Person.Id, apps, good, ["medium", "high"]));
        saved.Status.Should().Be(HttpStatusCode.OK, saved.Body.ToString());
        saved.Body.GetProperty("data").GetProperty("grant").GetProperty("requirePasswordChange").GetBoolean().Should().BeTrue();

        // Not at risk: nothing is asked.
        using var b = new Browser(stack);
        await SignInAsync(b, w, StackFixture.UserPassword, 0);
        b.Location.Should().Be("/portal/");
        var tokens = await oauth.SignInAndGetTokensAsync(b.Session!);
        tokens.Status.Should().Be(HttpStatusCode.OK, tokens.Body.ToString());

        await RiskAsync(w);
        async Task<string> WhatIfAsync(params string[] amr) =>
            (await stack.ApiAsync(w.AdminCookie, HttpMethod.Post, "/admin/v1/access/what-if", new { userId = w.Person.Id, clientId = "t-spa", amr }))
            .Body.GetProperty("data").GetProperty("policies")[0].GetProperty("result").GetString()!;
        (await WhatIfAsync("pwd")).Should().Be("mfaRequired", "whoever only knows the password cannot clear the risk with it");
        (await WhatIfAsync("pwd", "otp", "mfa")).Should().Be("passwordChangeRequired");

        // No page to show: refused. With a page: the password page, then the same request.
        (await oauth.RefreshAsync(tokens.Body.GetProperty("refresh_token").GetString()!)).Body.GetProperty("error").GetString().Should().Be("invalid_grant");
        var request = OAuthHelper.CodeRequest("t-spa", "openid", null, OAuthHelper.Pkce().Challenge);
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(b.Session, new Dictionary<string, string?>(request) { ["prompt"] = "none" })).Should().Be("interaction_required");
        await b.GetAsync($"/saml/{w.Tenant}/apps/{samlId}/start");
        b.Location.Should().StartWith("/password/change?risk=true&ReturnUrl=%2Fsaml%2F");
        using (var http = stack.Web.CreateClient())
        {
            var res = await http.PostAsync("/connect/device", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = "blueadmin-cli", ["scope"] = "openid offline_access admin.center", ["resource"] = StackFixture.AdminCenterResource,
            }));
            var userCode = System.Text.Json.JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("user_code").GetString()!;
            await b.GetAsync("/device?user_code=" + Uri.EscapeDataString(userCode) + "&ui_locales=en");
            await b.PostAsync("/device?ui_locales=en", ("user_code", userCode), ("decision", "allow"));
            (b.Location ?? b.Html).Should().Contain("/password/change?risk=true");
        }

        // The policy names applications only: BlueID's own pages stay open.
        (await stack.ApiAsync(b.Session!, HttpMethod.Get, "/me/v1/terms")).Status.Should().Be(HttpStatusCode.OK);
        await b.GetAsync(QueryHelpers.AddQueryString("/connect/authorize", request));
        b.Location.Should().StartWith("/password/change?risk=true&ReturnUrl=%2Fconnect%2Fauthorize");
        await b.FollowAsync();
        b.Html.Should().Contain("id=\"cp-risk\"");
        var back = b.Hidden("ReturnUrl");
        back.Should().StartWith("/connect/authorize");
        (string, string?)[] Form(string current) =>
            [("ReturnUrl", back), ("Risk", "true"), ("CurrentPassword", current), ("NewPassword", w.NewPassword), ("ConfirmPassword", w.NewPassword)];
        await b.PostAsync("/password/change", Form("wrong-" + w.NewPassword));
        b.Html.Should().Contain("id=\"cp-error\"").And.Contain("id=\"cp-risk\"");
        (await RiskStateAsync(w)).Should().Be("AT_RISK");
        await b.PostAsync("/password/change", Form(StackFixture.UserPassword));
        b.Html.Should().Contain("http-equiv=\"refresh\" content=\"0;url=/connect/authorize", "the request continues (BUG-122)");
        (await RiskStateAsync(w)).Should().Be("REMEDIATED");
        OAuthHelper.ErrorOf(await oauth.AuthorizeAsync(b.Session, request)).Should().Be("none", "the new session keeps the second factor");
    }

    [Fact]
    public async Task A_policy_for_every_application_keeps_the_portal_closed_until_the_password_is_changed()
    {
        var w = await WorldAsync("pwa");
        var saved = await stack.ApiAsync(w.AdminCookie, HttpMethod.Post, "/admin/v1/access/policies",
            Policy(w.Person.Id, new { all = true }, new { requireMfa = true, requirePasswordChange = true }, ["high"]));
        saved.Status.Should().Be(HttpStatusCode.OK, saved.Body.ToString());
        await RiskAsync(w);

        // The sign-in leads to the password page; going around it to the portal's API gets nothing.
        using (var around = new Browser(stack))
        {
            await SignInAsync(around, w, StackFixture.UserPassword, 0);
            around.Location.Should().Be("/password/change?risk=true&ReturnUrl=%2Fportal%2F");
            (await stack.ApiAsync(around.Session!, HttpMethod.Get, "/me/v1/terms")).Status.Should().Be(HttpStatusCode.Unauthorized);
        }

        using var b = new Browser(stack);
        await SignInAsync(b, w, StackFixture.UserPassword, 1);
        await b.FollowAsync();
        b.Status.Should().Be(HttpStatusCode.OK, "the password page itself stays reachable");
        await b.PostAsync("/password/change", ("ReturnUrl", b.Hidden("ReturnUrl")), ("Risk", "true"), ("CurrentPassword", StackFixture.UserPassword),
            ("NewPassword", w.NewPassword), ("ConfirmPassword", w.NewPassword));
        b.Location.Should().Be("/portal/", b.Html);
        (await RiskStateAsync(w)).Should().Be("REMEDIATED");
        (await stack.ApiAsync(b.Session!, HttpMethod.Get, "/me/v1/terms")).Status.Should().Be(HttpStatusCode.OK);

        // BlueID keeps no password of theirs: nothing to change here, an administrator decides.
        await RiskAsync(w);
        await new DirectoryWorld(stack).DbAsync(db => db.Passwords.IgnoreQueryFilters().Where(p => p.UserId == w.Person.Id).ExecuteDeleteAsync());
        await b.GetAsync("/password/change?risk=true&ui_locales=en");
        b.Html.Should().Contain("id=\"cp-not-here\"").And.Contain("id=\"cp-risk\"");
        (await stack.ApiAsync(b.Session!, HttpMethod.Get, "/me/v1/terms")).Status.Should().Be(HttpStatusCode.Unauthorized);
        (await stack.ApiAsync(w.AdminCookie, HttpMethod.Post, $"/admin/v1/access/risky-users/{w.Person.Id}/dismiss")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(b.Session!, HttpMethod.Get, "/me/v1/terms")).Status.Should().Be(HttpStatusCode.OK, "the risk is dismissed");
    }
}
