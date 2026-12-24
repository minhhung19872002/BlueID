using System.Net;
using System.Net.Sockets;

namespace BlueID.Infrastructure.Net;

/// <summary>
/// SSRF guard (ASVS 5.2.6, docs/00 D27) for connections to addresses a tenant administrator typed in (their IdP, their
/// application's SCIM endpoint): the name is resolved and checked at connect time — so DNS rebinding cannot slip a private
/// address in after validation — and loopback, private, link-local, shared (CGNAT), multicast and unspecified addresses are
/// refused. On-premises installations whose IdPs live in the company network list those networks in
/// BID_OUTBOUND_ALLOWED_NETWORKS ("10.1.2.0/24,…"). Development names of BID_DEV_HOSTS keep their mapping.
/// </summary>
public static class OutboundGuard
{
    private static readonly IPNetwork[] Blocked =
    [
        IPNetwork.Parse("0.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("100.64.0.0/10"), IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.0.0.0/24"), IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("198.18.0.0/15"), IPNetwork.Parse("224.0.0.0/4"), IPNetwork.Parse("240.0.0.0/4"),
        IPNetwork.Parse("::/128"), IPNetwork.Parse("::1/128"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"), IPNetwork.Parse("ff00::/8"),
    ];

    public static IReadOnlyList<IPNetwork> ParseAllowed(string? value) =>
        (value ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(v => IPNetwork.TryParse(v, out var n) ? n : throw new FormatException($"BID_OUTBOUND_ALLOWED_NETWORKS: '{v}' is not a network"))
            .ToList();

    /// <summary>Whether BlueID may connect to this address for a tenant-supplied URL.</summary>
    public static bool Allowed(IPAddress address, IReadOnlyList<IPNetwork> allowed)
    {
        var a = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return allowed.Any(n => n.Contains(a)) || !(Blocked.Any(n => n.Contains(a)) || (Embedded(a) is { } v4 && !Allowed(v4, allowed)));
    }

    /// <summary>The IPv4 address a gateway would deliver to: NAT64 (RFC 6052, 64:ff9b::/96) and 6to4 (RFC 3056, 2002::/16).</summary>
    private static IPAddress? Embedded(IPAddress a)
    {
        if (a.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return null;
        }

        var b = a.GetAddressBytes();
        return Nat64.Contains(a) ? new IPAddress(b.AsSpan(12, 4)) : SixToFour.Contains(a) ? new IPAddress(b.AsSpan(2, 4)) : null;
    }

    private static readonly IPNetwork Nat64 = IPNetwork.Parse("64:ff9b::/96");
    private static readonly IPNetwork SixToFour = IPNetwork.Parse("2002::/16");

    public static void Apply(SocketsHttpHandler handler, IReadOnlyDictionary<string, IPAddress> devHosts, IReadOnlyList<IPNetwork> allowed)
    {
        handler.ConnectCallback = async (ctx, ct) =>
        {
            var host = ctx.DnsEndPoint.Host.ToLowerInvariant();
            IPAddress[] candidates;
            if (devHosts.TryGetValue(host, out var mapped))
            {
                candidates = [mapped];
            }
            else
            {
                var resolved = IPAddress.TryParse(host, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, ct);
                candidates = resolved.Where(a => Allowed(a, allowed)).ToArray();
                if (candidates.Length == 0)
                {
                    throw new HttpRequestException($"Connections to {host} are not allowed: it resolves to an internal address (BID_OUTBOUND_ALLOWED_NETWORKS).");
                }
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(candidates, ctx.DnsEndPoint.Port, ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        };
    }
}
