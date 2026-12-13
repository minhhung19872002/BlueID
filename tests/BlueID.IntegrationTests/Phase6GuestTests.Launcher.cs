using System.Net;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.38 (BlueAdmin B-31, docs/00 D79): a guest has no app launcher of the organisation — no <c>launcher.read</c> token.</summary>
public sealed partial class Phase6GuestTests
{
    [Fact]
    public async Task A_guest_gets_no_launcher_token_of_the_organisation()
    {
        await TenantsAsync();
        var visitor = await HomeUserAsync("b31.vis" + Guid.NewGuid().ToString("N")[..6]);
        var (status, body) = await InviteAsync(visitor.UserPrincipalName);
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var token = await InvitationTokenAsync(visitor.UserPrincipalName);

        using var browser = new Browser(stack);
        await browser.GetAsync("/invite?token=" + token + "&ui_locales=en");
        await browser.PasswordAsync(visitor.UserPrincipalName, StackFixture.UserPassword);
        await browser.GetAsync("/invite?token=" + token + "&ui_locales=en");
        await browser.PostAsync("/invite?handler=Accept&ui_locales=en", ("token", token));
        await browser.FollowAsync();

        var oauth = new OAuthHelper(stack);
        var desktop = await Contract138Tests.DriveDesktopTokenAsync(oauth, browser.Session!);
        OAuthHelper.Read(desktop).GetClaim("acct").Value.Should().Be("guest");
        var exchanged = await Contract138Tests.ExchangeAsync(oauth, stack, desktop, "launcher.read");
        exchanged.Status.Should().Be(HttpStatusCode.BadRequest, exchanged.Body.ToString());
        exchanged.Body.GetProperty("error").GetString().Should().Be("invalid_grant");
    }
}
