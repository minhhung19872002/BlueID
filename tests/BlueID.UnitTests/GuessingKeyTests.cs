using BlueID.Application.Auth;

namespace BlueID.UnitTests;

/// <summary>BUG-117: guessing is counted per IPv4 address and per IPv6 /64 (one machine holds a whole /64).</summary>
public sealed class GuessingKeyTests
{
    [Fact]
    public void Addresses_of_one_ipv6_64_share_a_key_and_ipv4_stays_per_address()
    {
        SignInService.GuessingKeyOf("2001:db8:1:2:a::1").Should().Be(SignInService.GuessingKeyOf("2001:db8:1:2:ffff:ffff:ffff:9"));
        SignInService.GuessingKeyOf("2001:db8:1:2::1").Should().Be("2001:db8:1:2::/64");
        SignInService.GuessingKeyOf("2001:db8:1:3::1").Should().NotBe(SignInService.GuessingKeyOf("2001:db8:1:2::1"));
        SignInService.GuessingKeyOf("203.0.113.7").Should().Be("203.0.113.7");
        SignInService.GuessingKeyOf("::ffff:203.0.113.7").Should().Be("203.0.113.7", "IPv4-mapped addresses count as IPv4");
        SignInService.GuessingKeyOf(null).Should().Be("unknown");
    }
}
