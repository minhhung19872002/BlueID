using System.Net;
using BlueID.Infrastructure.Net;

namespace BlueID.UnitTests;

/// <summary>SSRF guard for tenant-supplied URLs (ASVS 5.2.6, docs/00 D27).</summary>
public sealed class OutboundGuardTests
{
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("172.20.0.5")]
    [InlineData("192.168.1.1")]
    [InlineData("169.254.169.254")]
    [InlineData("100.64.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::1")]
    [InlineData("fd00::1")]
    [InlineData("fe80::1")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("224.0.0.251")]
    [InlineData("64:ff9b::a9fe:a9fe")]
    [InlineData("2002:a00:1::1")]
    public void Internal_addresses_are_refused(string address) =>
        OutboundGuard.Allowed(IPAddress.Parse(address), []).Should().BeFalse();

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("203.0.114.10")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("64:ff9b::808:808")]
    public void Public_addresses_are_allowed(string address) =>
        OutboundGuard.Allowed(IPAddress.Parse(address), []).Should().BeTrue();

    [Fact]
    public void Listed_internal_networks_are_allowed_and_nothing_else()
    {
        var allowed = OutboundGuard.ParseAllowed("10.20.0.0/16");
        OutboundGuard.Allowed(IPAddress.Parse("10.20.5.5"), allowed).Should().BeTrue();
        OutboundGuard.Allowed(IPAddress.Parse("10.21.5.5"), allowed).Should().BeFalse();
        ((Action)(() => OutboundGuard.ParseAllowed("not-a-network"))).Should().Throw<FormatException>();
    }
}
