using Microsoft.Extensions.Configuration;

namespace BlueID.Infrastructure.Configuration;

/// <summary>Process settings from BID_* environment variables (PROMPT 0.1). Missing required values stop the start.</summary>
public sealed record BidSettings(
    string DbConnection,
    int DbMaxPool,
    string Issuer,
    string[] TrustedProxies,
    string? OutboundAllowedNetworks = null,
    ProcessRole Role = ProcessRole.All,
    string? AdminCenterResource = null,
    string? CertAuthHost = null,
    string? CertAuthProxySecret = null)
{
    public static BidSettings Load(IConfiguration c)
    {
        var db = c["BID_DB_CONNECTION"];
        if (string.IsNullOrWhiteSpace(db))
        {
            var host = c["BID_DB_HOST"] ?? "127.0.0.1";
            var port = c["BID_DB_PORT"] ?? c["BID_DEV_PG_PORT"] ?? "5432";
            var user = Required(c, "BID_DB_USER");
            var pass = Required(c, "BID_DB_PASSWORD");
            var name = c["BID_DB_NAME"] ?? "blueid";
            db = $"Host={host};Port={port};Database={name};Username={user};Password={pass}";
        }

        var issuer = Required(c, "BID_ISSUER").TrimEnd('/');
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp) ||
            !string.IsNullOrEmpty(u.Query) || !string.IsNullOrEmpty(u.Fragment))
        {
            throw new InvalidOperationException("BID_ISSUER must be an absolute http(s) URL without query or fragment.");
        }

        return new BidSettings(
            db,
            int.TryParse(c["BID_DB_MAX_POOL"], out var pool) ? pool : 50,
            issuer,
            (c["BID_TRUSTED_PROXIES"] ?? "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32,::1/128")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            // Internal networks a tenant-supplied URL may reach (on-premises IdPs), docs/00 D27; read by OutboundGuard.
            c["BID_OUTBOUND_ALLOWED_NETWORKS"],
            // BID_ROLE (docs/00 D30): web = HTTP only, worker = background work only, all (default) = both.
            (c["BID_ROLE"] ?? "all").Trim().ToLowerInvariant() switch
            {
                "all" or "" => ProcessRole.All,
                "web" => ProcessRole.Web,
                "worker" => ProcessRole.Worker,
                var other => throw new InvalidOperationException($"BID_ROLE must be all, web or worker, not '{other}'."),
            },
            // Contract 1.23 (docs/00 D56): BlueAdmin's resource; its application serves every active tenant (ProductTenants, AdminCenter).
            c["BID_RESOURCE_ADMIN"] is { Length: > 0 } admin ? admin : null,
            CertAuthHostOf(c),
            CertAuthSecretOf(c));
    }

    /// <summary>
    /// Contract 1.42 (docs/00 D117): the host (with port, no scheme) where the proxy asks browsers for a client certificate, e.g.
    /// certauth.id.example.com. Certificate sign-in is off without it.
    /// </summary>
    private static string? CertAuthHostOf(IConfiguration c)
    {
        var host = c["BID_CERTAUTH_HOST"]?.Trim();
        if (string.IsNullOrEmpty(host))
        {
            return null;
        }

        return Uri.TryCreate("https://" + host, UriKind.Absolute, out var u) && u.Authority.Equals(host, StringComparison.OrdinalIgnoreCase) && u.AbsolutePath == "/"
            ? host.ToLowerInvariant()
            : throw new InvalidOperationException("BID_CERTAUTH_HOST must be a host name with an optional port, such as certauth.id.example.com.");
    }

    /// <summary>D117: the value the proxy adds to every certauth request; without it the certificate header is never believed.</summary>
    private static string? CertAuthSecretOf(IConfiguration c)
    {
        var secret = c["BID_CERTAUTH_PROXY_SECRET"];
        if (string.IsNullOrEmpty(c["BID_CERTAUTH_HOST"]))
        {
            return null;
        }

        return secret is { Length: >= 32 } ? secret : throw new InvalidOperationException("BID_CERTAUTH_PROXY_SECRET (at least 32 characters) is required with BID_CERTAUTH_HOST.");
    }

    /// <summary>Delivery of events, back-channel logout, mail, outbound SCIM and erasure of deleted people run here.</summary>
    public bool RunsBackgroundWork => Role != ProcessRole.Web;

    /// <summary>Sign-in pages, OAuth endpoints and the portal are served here (a worker answers only its health endpoints).</summary>
    public bool ServesHttp => Role != ProcessRole.Worker;

    private static string Required(IConfiguration c, string key) =>
        c[key] is { Length: > 0 } v ? v : throw new InvalidOperationException($"{key} is required.");
}

/// <summary>What a BlueID.Web process does (docs/00 D30).</summary>
public enum ProcessRole { All, Web, Worker }
