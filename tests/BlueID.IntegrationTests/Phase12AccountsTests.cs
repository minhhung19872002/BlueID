using System.Net;
using System.Text.RegularExpressions;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 3 "trang chọn tài khoản khi trình duyệt có nhiều phiên", docs/00 D33.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12AccountsTests(StackFixture stack)
{
    private readonly OAuthHelper oauth = new(stack);

    [Fact]
    public async Task Two_accounts_on_one_browser_are_picked_switched_and_signed_out_together()
    {
        var anh = await Phase3Tenant.NewUserAsync(stack, "pick.anh");
        var binh = await Phase3Tenant.NewUserAsync(stack, "pick.binh");
        using var browser = new Browser(stack);
        await browser.PasswordAsync(anh.UserPrincipalName, StackFixture.UserPassword);
        browser.Status.Should().Be(HttpStatusCode.Redirect);
        // "Use another account": the sign-in page again, while signed in.
        await browser.PasswordAsync(binh.UserPrincipalName, StackFixture.UserPassword, "&fresh=true");
        browser.Status.Should().Be(HttpStatusCode.Redirect);

        await browser.GetAsync("/accounts?ui_locales=en&ReturnUrl=%2Fportal%2F");
        browser.Status.Should().Be(HttpStatusCode.OK);
        browser.Html.Should().Contain(anh.UserPrincipalName).And.Contain(binh.UserPrincipalName);
        Regex.Count(browser.Html, "in use").Should().Be(1, "the active account is Binh's");

        // Switch to Anh: Anh's session, Binh kept in the list.
        Guid anhSession;
        await using (var scope = stack.WebScope())
        {
            anhSession = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Sessions.IgnoreQueryFilters()
                .Where(s => s.UserId == anh.Id && s.RevokedAt == null).OrderByDescending(s => s.CreatedAt).Select(s => s.Id).FirstAsync();
        }

        await browser.PostAsync("/accounts?ui_locales=en", ("Session", anhSession.ToString("D")), ("ReturnUrl", "/portal/"));
        browser.Status.Should().Be(HttpStatusCode.Redirect);
        browser.Location.Should().Be("/portal/");
        var (_, me) = await stack.ApiAsync(browser.Session!, HttpMethod.Get, "/me/v1");
        me.GetProperty("data").GetProperty("user").GetProperty("id").GetString().Should().Be(anh.Id.ToString("D"));
        await browser.GetAsync("/accounts?ui_locales=en");
        browser.Html.Should().Contain(binh.UserPrincipalName, "the account switched away from stays on the browser");

        // prompt=select_account: the picker first, then back to authorize (marker against a loop).
        await oauth.EnsureClientsAsync();
        var (_, challenge) = OAuthHelper.Pkce();
        var q = OAuthHelper.CodeRequest("t-spa", "openid", null, challenge);
        q["prompt"] = "select_account";
        await browser.GetAsync("/connect/authorize" + Microsoft.AspNetCore.Http.QueryString.Create(q));
        browser.Status.Should().Be(HttpStatusCode.Redirect);
        browser.Location.Should().StartWith("/accounts?ReturnUrl=").And.Contain("bid_sa%3D1").And.NotContain("select_account");

        // Signing out signs out both accounts.
        await browser.GetAsync("/logout?ui_locales=en");
        await browser.PostAsync("/logout?ui_locales=en");
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            (await db.Sessions.IgnoreQueryFilters().CountAsync(s => (s.UserId == anh.Id || s.UserId == binh.Id) && s.RevokedAt == null)).Should().Be(0);
        }

        await browser.GetAsync("/accounts?ui_locales=en");
        browser.Status.Should().Be(HttpStatusCode.Redirect, "nobody is left: straight to the sign-in page");
        browser.Location.Should().StartWith("/login?fresh=true");
    }
}
