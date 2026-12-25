using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlueID.Application.Directory;
using BlueID.Application.Monitoring;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.75 (docs/05 13.48, docs/00 D157, BUG-190): operators hear when BlueID's own HTTPS certificate is not renewed.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract175Tests(StackFixture stack)
{
    [Theory]
    [InlineData(90, 25, false)] // Caddy renews with 30 days left; a few days of trying are normal
    [InlineData(90, 17, true)]
    [InlineData(365, 40, false)]
    [InlineData(365, 29, true)]
    [InlineData(6, 2, false)]
    [InlineData(6, 1, true)]
    [InlineData(90, -1, true)]
    public void A_certificate_is_due_when_automatic_renewal_should_be_done(int lifetime, int left, bool due)
    {
        var now = DateTimeOffset.UtcNow;
        OwnCertificate.IsDue(now.AddDays(left - lifetime), now.AddDays(left), now).Should().Be(due);
    }

    [Fact]
    public async Task The_certificate_of_the_address_is_in_the_operators_report_and_mail_only()
    {
        const string upn = "tls-ops@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
            var op = await w.CreateUserAsync(platform.Id, new NewUser(upn, "Certificate Operator", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
        }

        var ops = await stack.CookieOfAsync(upn);
        var acme = await stack.CookieOfAsync("admin@acme.test");
        OwnCertificate[] own = [stack.Web.Services.GetRequiredService<OwnCertificate>(), stack.Api.Services.GetRequiredService<OwnCertificate>()];
        var before = own[0].Address;
        await using var good = new TlsServer(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(80));
        await using var ending = new TlsServer(DateTimeOffset.UtcNow.AddDays(-85), DateTimeOffset.UtcNow.AddDays(5));
        await using var ended = new TlsServer(DateTimeOffset.UtcNow.AddDays(-91), DateTimeOffset.UtcNow.AddDays(-1));
        void At(Uri address) => Array.ForEach(own, o => o.Address = address);
        try
        {
            (await RowsAsync(ops)).Should().BeEmpty("the address of this stack is plain HTTP");
            At(good.Address);
            (await RowsAsync(ops)).Should().BeEmpty();

            At(ending.Address);
            var row = (await RowsAsync(ops)).Should().ContainSingle().Subject;
            (row.GetProperty("name").GetString(), row.GetProperty("clientId").GetString(), row.GetProperty("expired").GetBoolean()).Should().Be(("localhost", ending.Thumbprint, false));
            (await RowsAsync(acme)).Should().BeEmpty("it is not the customers' business");
            await stack.Web.Services.GetRequiredService<CredentialExpiryMonitor>().RunOnceAsync(default);
            (await stack.MailToAsync(upn)).Should().Contain(m => m.Body.Contains("BlueID's own HTTPS certificate: localhost", StringComparison.Ordinal));

            At(ended.Address);
            (await RowsAsync(ops)).Should().ContainSingle().Which.GetProperty("expired").GetBoolean().Should().BeTrue("an expired certificate is read too");

            At(new Uri("https://localhost:1/"));
            (await RowsAsync(ops)).Should().BeEmpty("nothing answers there: nothing is known");
        }
        finally
        {
            At(before);
        }
    }

    private async Task<List<System.Text.Json.JsonElement>> RowsAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/reports/expiring-secrets");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return [.. body.GetProperty("data").EnumerateArray().Where(x => x.GetProperty("kind").GetString() == "tls_certificate")];
    }

    private sealed class TlsServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly X509Certificate2 _certificate;
        private readonly Task _loop;

        public TlsServer(DateTimeOffset from, DateTimeOffset to)
        {
            using var key = RSA.Create(2048);
            using var raw = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(from, to);
            _certificate = X509CertificateLoader.LoadPkcs12(raw.Export(X509ContentType.Pkcs12), null);
            Thumbprint = _certificate.Thumbprint;
            _listener.Start();
            Address = new Uri($"https://localhost:{((IPEndPoint)_listener.LocalEndpoint).Port}/");
            _loop = Task.Run(RunAsync);
        }

        public Uri Address { get; }
        public string Thumbprint { get; }

        private async Task RunAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    await using var tls = new SslStream(client.GetStream());
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate }, _stop.Token);
                    _ = await tls.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false, _stop.Token);
                }
                catch (Exception e) when (e is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException)
                {
                    // The client has what it came for.
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _loop;
            _certificate.Dispose();
            _stop.Dispose();
        }
    }
}
