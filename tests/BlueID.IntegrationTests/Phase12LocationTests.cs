using BlueID.Application.Auth;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>PROMPT 3 "thông báo … đăng nhập từ thiết bị/vị trí mới", docs/00 D32: a new network is told, at most one mail per sign-in.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12LocationTests(StackFixture stack)
{
    private const string NewNetwork = "Sign-in to your account from a new network";
    private const string NewDevice = "New sign-in to your account";

    [Fact]
    public async Task A_sign_in_from_a_new_network_is_told_once_and_never_on_top_of_a_new_device_notice()
    {
        var user = await Phase3Tenant.NewUserAsync(stack, "where.one");
        async Task SignInAsync(string ip, string device)
        {
            await using var scope = stack.WebScope();
            var svc = scope.ServiceProvider.GetRequiredService<SignInService>();
            (await svc.PasswordSignInAsync(new SignInRequest(user.UserPrincipalName, StackFixture.UserPassword, ip, "Mozilla/5.0 (Windows NT 10.0) Chrome/130",
                DeviceHash: SignInService.DeviceHash(device + "-device-cookie-value-0000000000000000000000")), default)).Session.Should().NotBeNull();
        }

        async Task<(int Network, int Device)> MailsAsync()
        {
            var mails = await stack.MailToAsync(user.UserPrincipalName);
            return (mails.Count(m => m.Subject == NewNetwork), mails.Count(m => m.Subject == NewDevice));
        }

        await SignInAsync("203.0.113.10", "laptop");
        (await MailsAsync()).Should().Be((0, 0), "nothing on the very first sign-in");
        await SignInAsync("203.0.113.99", "laptop");
        (await MailsAsync()).Should().Be((0, 0), "the same /24 is the same network");

        await SignInAsync("198.51.100.7", "laptop");
        (await MailsAsync()).Should().Be((1, 0));
        (await stack.MailToAsync(user.UserPrincipalName)).Single(m => m.Subject == NewNetwork).Body.Should().Contain("198.51.100.0/24");
        await SignInAsync("198.51.100.8", "laptop");
        (await MailsAsync()).Should().Be((1, 0), "a network seen in the last 90 days is known");

        // A new device on a new network: one mail (the device notice), not two.
        await SignInAsync("2001:db8:aa::1", "phone");
        (await MailsAsync()).Should().Be((1, 1));
    }

    [Theory]
    [InlineData("203.0.113.77", "203.0.113.0/24")]
    [InlineData("::ffff:203.0.113.77", "203.0.113.0/24")]
    [InlineData("2001:db8:1234:5678::9", "2001:db8:1234::/48")]
    [InlineData("not an address", null)]
    [InlineData(null, null)]
    public void Networks_are_ipv4_slash_24_and_ipv6_slash_48(string? ip, string? network) => SignInService.NetworkOf(ip).Should().Be(network);
}
