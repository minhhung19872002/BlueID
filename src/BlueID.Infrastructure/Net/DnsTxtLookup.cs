using System.Net;
using DnsClient;
using Microsoft.Extensions.Configuration;

namespace BlueID.Infrastructure.Net;

/// <summary>TXT records of a DNS name (domain ownership check, PROMPT 2.1).</summary>
public interface IDnsTxtLookup
{
    Task<IReadOnlyList<string>> TxtAsync(string name, CancellationToken ct);
}

/// <summary>
/// DNS over the system resolvers, or the servers in BID_DNS_SERVERS ("ip[:port],…"). No cache: a record the
/// administrator just published must be seen at once; failures read as "no record".
/// </summary>
public sealed class DnsTxtLookup : IDnsTxtLookup
{
    private readonly LookupClient _client;

    public DnsTxtLookup(IConfiguration config)
    {
        var servers = (config["BID_DNS_SERVERS"] ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => IPEndPoint.TryParse(s, out var ep) ? new NameServer(ep.Port == 0 ? new IPEndPoint(ep.Address, 53) : ep)
                : throw new InvalidOperationException($"BID_DNS_SERVERS: '{s}' is not ip[:port]."))
            .ToArray();
        var options = servers.Length > 0 ? new LookupClientOptions(servers) : new LookupClientOptions();
        options.UseCache = false;
        options.Timeout = TimeSpan.FromSeconds(5);
        options.Retries = 1;
        options.ThrowDnsErrors = false;
        _client = new LookupClient(options);
    }

    public async Task<IReadOnlyList<string>> TxtAsync(string name, CancellationToken ct)
    {
        try
        {
            var answer = await _client.QueryAsync(name, QueryType.TXT, QueryClass.IN, ct);
            return answer.HasError ? [] : answer.Answers.TxtRecords().Select(r => string.Concat(r.Text)).ToList();
        }
        catch (DnsResponseException)
        {
            return [];
        }
    }
}
