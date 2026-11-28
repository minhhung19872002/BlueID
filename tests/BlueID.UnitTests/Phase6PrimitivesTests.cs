using BlueID.Application.Guests;
using BlueID.Application.OAuth;
using BlueID.Domain;

namespace BlueID.UnitTests;

public sealed class LoopbackRedirectTests
{
    [Theory]
    [InlineData("http://127.0.0.1:51734/cb", "http://127.0.0.1/cb", true)]
    [InlineData("http://[::1]:8080/cb", "http://[::1]/cb", true)]
    [InlineData("http://127.0.0.1:51734/cb?x=1", "http://127.0.0.1/cb?x=1", true)]
    [InlineData("http://127.0.0.1:51734/other", "http://127.0.0.1/cb", false)]
    [InlineData("http://127.0.0.1:51734/cb?x=2", "http://127.0.0.1/cb?x=1", false)]
    [InlineData("http://[::1]:8080/cb", "http://127.0.0.1/cb", false)]
    public void Only_the_port_may_differ(string requested, string registered, bool same)
    {
        LoopbackRedirects.IsLoopback(requested, out var r).Should().BeTrue();
        LoopbackRedirects.IsLoopback(registered, out var g).Should().BeTrue();
        LoopbackRedirects.SameExceptPort(r, g).Should().Be(same);
    }

    [Theory]
    [InlineData("http://localhost:5000/cb")]
    [InlineData("https://127.0.0.1:5000/cb")]
    [InlineData("http://127.0.0.2:5000/cb")]
    [InlineData("http://user@127.0.0.1:5000/cb")]
    [InlineData("http://127.0.0.1:5000/cb#frag")]
    [InlineData("com.example.app:/cb")]
    public void Only_http_on_the_loopback_ip_literal_counts(string uri) => LoopbackRedirects.IsLoopback(uri, out _).Should().BeFalse();
}

public sealed class GuestRuleTests
{
    [Fact]
    public void Untrusted_home_mfa_leaves_only_the_first_factor()
    {
        GuestAccess.GuestAmr(["pwd", "otp", "mfa"], trustMfa: false).Should().Equal("pwd");
        GuestAccess.GuestAmr(["hwk", "user", "mfa"], trustMfa: false).Should().Equal("hwk", "user");
        GuestAccess.GuestAmr(["pwd", "otp", "mfa"], trustMfa: true).Should().Equal("pwd", "otp", "mfa");
    }

    [Fact]
    public void Settings_rows_fall_back_to_the_safer_defaults()
    {
        GuestAccess.Parse(new CrossTenantPolicy { Inbound = "{}", Outbound = "{}" }).Should().Be(CrossTenantSettings.Default);
        CrossTenantSettings.Default.InboundTrustMfa.Should().BeFalse();
        GuestAccess.Parse(new CrossTenantPolicy { Inbound = """{"allowed":false,"trustMfa":true}""", Outbound = """{"allowed":false}""" })
            .Should().Be(new CrossTenantSettings(false, true, false));
    }
}
