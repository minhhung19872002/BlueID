using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.UnitTests;

/// <summary>Proxy-to-node TLS with client certificates (ASVS 1.9.1–1.9.2, docs/00 D34), through a real Kestrel listener.</summary>
public sealed class InternalTlsTests : IDisposable
{
    private const string ServerName = "blueid-node";
    private readonly string _dir = Directory.CreateTempSubdirectory("bid-tls-").FullName;
    private readonly X509Certificate2 _ca;
    private readonly X509Certificate2 _otherCa;

    public InternalTlsTests()
    {
        _ca = NewCa("CN=BlueID internal CA");
        _otherCa = NewCa("CN=BlueID internal CA"); // same name, different key
        var server = Issue(_ca, "CN=" + ServerName, serverAuth: true, clientAuth: false, dnsName: ServerName,
            keyPem: pem => File.WriteAllText(Path.Combine(_dir, "node.key"), pem));
        File.WriteAllText(Path.Combine(_dir, "node.crt"), server.ExportCertificatePem());
        File.WriteAllText(Path.Combine(_dir, "ca.crt"), _ca.ExportCertificatePem());
    }

    [Fact]
    public void Off_when_not_configured_and_loud_when_configured_halfway()
    {
        InternalTls.Load(Config()).Should().BeNull();
        ((Action)(() => InternalTls.Load(Config(("BID_INTERNAL_TLS_CERT", Path.Combine(_dir, "node.crt"))))))
            .Should().Throw<InvalidOperationException>().WithMessage("*BID_INTERNAL_TLS_CLIENT_CA*");
        ((Action)(() => InternalTls.Load(Config(Full(("BID_INTERNAL_TLS_PORT", "8080")))))).Should().Throw<InvalidOperationException>();
        ((Action)(() => InternalTls.Load(Config(Full(("BID_INTERNAL_TLS_PORT", "x")))))).Should().Throw<InvalidOperationException>();

        var tls = InternalTls.Load(Config(Full()))!;
        tls.Port.Should().Be(InternalTls.DefaultPort);
        tls.ServerCertificate.HasPrivateKey.Should().BeTrue();
    }

    [Fact]
    public void Only_client_certificates_of_the_internal_ca_for_client_authentication_are_accepted()
    {
        var tls = InternalTls.Load(Config(Full()))!;
        tls.AcceptsClient(Issue(_ca, "CN=caddy", serverAuth: false, clientAuth: true)).Should().BeTrue();

        tls.AcceptsClient(null).Should().BeFalse();
        // Same issuer name, other key: the chain must end at the configured CA itself.
        tls.AcceptsClient(Issue(_otherCa, "CN=caddy", serverAuth: false, clientAuth: true)).Should().BeFalse();
        // A node certificate (server authentication only) is not a client certificate.
        tls.AcceptsClient(Issue(_ca, "CN=other-node", serverAuth: true, clientAuth: false)).Should().BeFalse();
        tls.AcceptsClient(Issue(_ca, "CN=caddy", serverAuth: false, clientAuth: true, expired: true)).Should().BeFalse();
        // Self-signed with the client EKU is not trusted either.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var self = new CertificateRequest("CN=caddy", key, HashAlgorithmName.SHA256);
        self.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        tls.AcceptsClient(self.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1))).Should().BeFalse();
    }

    [Fact]
    public async Task Kestrel_serves_https_to_the_proxy_certificate_only_and_http_on_loopback()
    {
        var port = FreePort();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        // The image sets ASPNETCORE_HTTP_PORTS=8080 (deploy/docker/blueid.Dockerfile): internal TLS replaces it without a warning.
        builder.WebHost.UseSetting("http_ports", "8080");
        builder.Configuration.AddInMemoryCollection(Full(("BID_INTERNAL_TLS_PORT", port.ToString())));
        var logs = new Collected();
        builder.Logging.AddProvider(logs);
        InternalTls.Configure(builder);
        await using var app = builder.Build();
        app.MapGet("/health", (HttpContext http) => http.Connection.ClientCertificate?.Subject ?? "plain");
        await app.StartAsync();

        // The proxy: trusts only the internal CA for the node certificate, presents its own client certificate.
        using (var proxy = Client(Issue(_ca, "CN=caddy", serverAuth: false, clientAuth: true)))
        {
            (await proxy.GetStringAsync($"https://{ServerName}:{port}/health")).Should().Be("CN=caddy");
        }

        // Without a client certificate, or with one of another CA, the handshake is refused.
        foreach (var refused in new[] { null, Issue(_otherCa, "CN=caddy", serverAuth: false, clientAuth: true) })
        {
            using var client = Client(refused);
            var call = () => client.GetStringAsync($"https://{ServerName}:{port}/health");
            await call.Should().ThrowAsync<HttpRequestException>();
        }

        // Plain HTTP answers on loopback only: the container health check (deploy/docker/blueid-entrypoint.sh).
        using (var plain = new HttpClient())
        {
            (await plain.GetStringAsync($"http://127.0.0.1:{InternalTls.LoopbackHttpPort}/health")).Should().Be("plain");
        }

        await app.StopAsync();
        logs.Messages.Should().NotContain(m => m.Contains("Overriding address", StringComparison.Ordinal));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class Collected : ILoggerProvider, ILogger
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
            {
                Messages.Enqueue(formatter(state, exception));
            }
        }

        public void Dispose()
        {
        }
    }

    private HttpClient Client(X509Certificate2? clientCertificate)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectCallback = async (context, ct) =>
            {
                // ServerName is reached on this machine: the name is checked against the node certificate, not the address.
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, ct);
                return new NetworkStream(socket, ownsSocket: true);
            },
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, _) =>
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(_ca);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            var cert = (X509Certificate2)certificate!;
            return chain.Build(cert) && cert.MatchesHostname(ServerName);
        };
        if (clientCertificate is not null)
        {
            handler.SslOptions.ClientCertificates = [clientCertificate];
        }

        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    private IEnumerable<KeyValuePair<string, string?>> Full(params (string Key, string Value)[] extra) =>
        new Dictionary<string, string?>
        {
            ["BID_INTERNAL_TLS_CERT"] = Path.Combine(_dir, "node.crt"),
            ["BID_INTERNAL_TLS_KEY"] = Path.Combine(_dir, "node.key"),
            ["BID_INTERNAL_TLS_CLIENT_CA"] = Path.Combine(_dir, "ca.crt"),
        }.Concat(extra.Select(e => new KeyValuePair<string, string?>(e.Key, e.Value))).ToList();

    private static IConfiguration Config(params (string Key, string Value)[] values) =>
        Config(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)));

    private static IConfiguration Config(IEnumerable<KeyValuePair<string, string?>> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static X509Certificate2 NewCa(string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static X509Certificate2 Issue(X509Certificate2 ca, string subject, bool serverAuth, bool clientAuth, string? dnsName = null, bool expired = false,
        Action<string>? keyPem = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        keyPem?.Invoke(key.ExportPkcs8PrivateKeyPem());
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var usages = new OidCollection();
        if (serverAuth)
        {
            usages.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        }

        if (clientAuth)
        {
            usages.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        if (dnsName is not null)
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(dnsName);
            request.CertificateExtensions.Add(san.Build());
        }

        var notBefore = expired ? DateTimeOffset.UtcNow.AddDays(-10) : DateTimeOffset.UtcNow.AddDays(-1);
        var notAfter = expired ? DateTimeOffset.UtcNow.AddDays(-2) : DateTimeOffset.UtcNow.AddDays(30);
        var serial = RandomNumberGenerator.GetBytes(12);
        using var issued = request.Create(ca, notBefore, notAfter, serial);
        // Windows SslStream needs a persisted-style key: round-trip through PKCS#12.
        using var withKey = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
    }
}
