using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;

namespace BlueID.Application.Web;

/// <summary>
/// TLS between the front proxy and a web/api copy on another machine (docs/00 D34, ASVS 1.9.1–1.9.2): Kestrel serves HTTPS with
/// the node certificate and accepts only connections whose client certificate chains to the internal CA (the proxy's). Plain HTTP
/// stays on the loopback interface for the container health check. Off when BID_INTERNAL_TLS_CERT is not set.
/// </summary>
public sealed class InternalTls
{
    public const int DefaultPort = 8443;
    public const int LoopbackHttpPort = 8080;

    private readonly X509Certificate2 _clientCa;

    private InternalTls(X509Certificate2 serverCertificate, X509Certificate2 clientCa, int port)
    {
        ServerCertificate = serverCertificate;
        _clientCa = clientCa;
        Port = port;
    }

    public X509Certificate2 ServerCertificate { get; }

    public int Port { get; }

    /// <summary>Null when internal TLS is not configured; throws when it is configured incompletely or wrongly (no silent plain HTTP).</summary>
    public static InternalTls? Load(IConfiguration configuration)
    {
        var certPath = configuration["BID_INTERNAL_TLS_CERT"];
        if (string.IsNullOrWhiteSpace(certPath))
        {
            return null;
        }

        var keyPath = configuration["BID_INTERNAL_TLS_KEY"];
        var caPath = configuration["BID_INTERNAL_TLS_CLIENT_CA"];
        if (string.IsNullOrWhiteSpace(keyPath) || string.IsNullOrWhiteSpace(caPath))
        {
            // Encrypted but not authenticated is not what 1.9.2 asks for: both ends prove who they are, or nothing starts.
            throw new InvalidOperationException("BID_INTERNAL_TLS_CERT needs BID_INTERNAL_TLS_KEY and BID_INTERNAL_TLS_CLIENT_CA.");
        }

        var port = DefaultPort;
        var portText = configuration["BID_INTERNAL_TLS_PORT"];
        if (!string.IsNullOrWhiteSpace(portText) && (!int.TryParse(portText, out port) || port is < 1 or > 65535 || port == LoopbackHttpPort))
        {
            throw new InvalidOperationException("BID_INTERNAL_TLS_PORT must be a port number other than 8080.");
        }

        X509Certificate2 server;
        using (var pem = X509Certificate2.CreateFromPemFile(certPath, keyPath))
        {
            // A PEM key is ephemeral; SslStream on Windows needs it in a PKCS#12 form (Linux takes either).
            server = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
        }

        var cas = new X509Certificate2Collection();
        cas.ImportFromPemFile(caPath);
        if (cas.Count != 1)
        {
            throw new InvalidOperationException("BID_INTERNAL_TLS_CLIENT_CA must hold exactly one CA certificate.");
        }

        return new InternalTls(server, cas[0], port);
    }

    /// <summary>
    /// Whether a client certificate is accepted: it chains to the internal CA only (never to the machine's trust store), is within its
    /// validity period and is meant for client authentication.
    /// </summary>
    public bool AcceptsClient(X509Certificate2? certificate)
    {
        if (certificate is null)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_clientCa);
        // A private CA publishes no revocation lists: revocation is replacing the CA (docs/03).
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.2"));
        chain.ChainPolicy.VerificationTime = DateTime.Now;
        if (!chain.Build(certificate))
        {
            return false;
        }

        // The anchor must be the configured CA itself, not merely some certificate with the same name.
        var root = chain.ChainElements[^1].Certificate;
        return root.RawDataMemory.Span.SequenceEqual(_clientCa.RawDataMemory.Span);
    }

    /// <summary>Kestrel listeners: HTTPS with required client certificates on all interfaces, plain HTTP on loopback only.</summary>
    public static void Configure(WebApplicationBuilder builder)
    {
        var tls = Load(builder.Configuration);
        if (tls is null)
        {
            return;
        }

        // The listeners below replace ASPNETCORE_HTTP_PORTS / URLS of the image (8080 on every interface): clear them so Kestrel
        // neither binds them nor warns at every start that it overrides them.
        builder.WebHost.UseSetting(WebHostDefaults.HttpPortsKey, string.Empty);
        builder.WebHost.UseSetting(WebHostDefaults.HttpsPortsKey, string.Empty);
        builder.WebHost.UseSetting(WebHostDefaults.ServerUrlsKey, string.Empty);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, LoopbackHttpPort);
            k.ListenAnyIP(tls.Port, l => l.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = tls.ServerCertificate,
                ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                ClientCertificateValidation = (certificate, _, _) => tls.AcceptsClient(certificate),
                SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
            }));
        });
    }
}
