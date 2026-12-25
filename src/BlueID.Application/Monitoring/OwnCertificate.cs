using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Features.Admin;
using BlueID.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>
/// Contract 1.75 (docs/00 D157, BUG-190): the HTTPS certificate BlueID's own address (BID_ISSUER) shows to the world. Whoever renews it — Caddy or a
/// person — is outside BlueID, and nobody signs in to any product once it has expired.
/// </summary>
public sealed class OwnCertificate(BidSettings settings, TimeProvider clock, ILogger<OwnCertificate> log) : IDisposable
{
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(10);
    private readonly SemaphoreSlim one = new(1);
    private (Uri Address, DateTimeOffset At, ExpiringSecretDto? Due)? last;

    /// <summary>Where the certificate is looked at. Tests point it at a listener of their own.</summary>
    public Uri Address { get; set; } = new(settings.Issuer);

    /// <summary>The certificate when it should have been renewed by now, else null. Not reachable from here = nothing known, null too.</summary>
    public async Task<ExpiringSecretDto?> DueAsync(CancellationToken ct)
    {
        var address = Address;
        if (address.Scheme != Uri.UriSchemeHttps)
        {
            return null;
        }

        await one.WaitAsync(ct);
        try
        {
            if (last is { } known && known.Address == address && clock.GetUtcNow() - known.At < Fresh)
            {
                return known.Due;
            }

            var due = await LookAsync(address, ct);
            last = (address, clock.GetUtcNow(), due);
            return due;
        }
        finally
        {
            one.Release();
        }
    }

    public void Dispose() => one.Dispose();

    /// <summary>
    /// Automatic renewal happens with a third of the lifetime left, so a fifth left means it does not work; never earlier than 30 days before the end.
    /// </summary>
    public static bool IsDue(DateTimeOffset from, DateTimeOffset to, DateTimeOffset now)
    {
        var fifth = (to - from) / 5;
        return to - now < (fifth < TimeSpan.FromDays(30) ? fifth : TimeSpan.FromDays(30));
    }

    private async Task<ExpiringSecretDto?> LookAsync(Uri address, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(address.DnsSafeHost, address.Port, limit.Token);
#pragma warning disable CA5359 // Nothing is sent or trusted: an expired certificate is exactly what must be read here.
            await using var tls = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
#pragma warning restore CA5359
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = address.IdnHost }, limit.Token);
            using var cert = X509CertificateLoader.LoadCertificate(tls.RemoteCertificate!.GetRawCertData());
            var end = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            var now = clock.GetUtcNow();
            return IsDue(new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero), end, now)
                ? new ExpiringSecretDto(Guid.Empty, cert.Thumbprint, address.IdnHost, end, end <= now, "tls_certificate") : null;
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            log.LogDebug("The certificate of {Address} could not be read from here: {Error}", address, e.GetType().Name);
            return null;
        }
    }
}
