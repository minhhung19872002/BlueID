using System.Net;
using System.Net.Mail;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BlueID.Infrastructure.Mail;

namespace BlueID.UnitTests;

/// <summary>
/// The way production sends (submission port, STARTTLS, a password): the dev mailbox has neither TLS nor sign-in, so only these tests see it.
/// The password must never leave without a TLS connection to a server whose certificate is trusted.
/// </summary>
public sealed class SmtpSubmissionTests
{
    private const string User = "noreply@mail.example";
    private const string Password = "app-password-1234";

    [Fact]
    public async Task Signs_in_and_sends_only_inside_tls()
    {
        var seen = await SendAsync(offerTls: true, trusted: true);
        seen.Error.Should().BeNull();
        seen.Plain.Should().OnlyContain(l => l.StartsWith("EHLO", StringComparison.Ordinal) || l == "STARTTLS");
        seen.Credentials.Should().Equal(User, Password);
        seen.Secret.Should().Contain(l => l.StartsWith($"MAIL FROM:<{User}>", StringComparison.Ordinal)).And.Contain("RCPT TO:<ana@acme.example>");
        seen.Secret.Should().Contain(l => l.StartsWith("Message-ID: <", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_server_without_starttls_gets_neither_password_nor_mail()
    {
        var seen = await SendAsync(offerTls: false, trusted: true);
        seen.Error.Should().BeOfType<SmtpException>();
        seen.Credentials.Should().BeEmpty();
        seen.Plain.Should().NotContain(l => l.StartsWith("AUTH", StringComparison.Ordinal) || l.StartsWith("MAIL", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_server_with_an_untrusted_certificate_gets_neither_password_nor_mail()
    {
        var seen = await SendAsync(offerTls: true, trusted: false);
        seen.Error.Should().NotBeNull();
        seen.Error!.GetBaseException().Should().BeOfType<System.Security.Authentication.AuthenticationException>();
        seen.Credentials.Should().BeEmpty();
        seen.Secret.Should().BeEmpty();
    }

    private sealed record Seen(List<string> Plain, List<string> Secret, List<string> Credentials)
    {
        public Exception? Error { get; set; }
    }

    private static async Task<Seen> SendAsync(bool offerTls, bool trusted)
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        using var certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var seen = new Seen([], [], []);
        var server = ServeAsync(listener, certificate, offerTls, seen, patience.Token);
#pragma warning disable SYSLIB0014 // The only place System.Net.Mail takes a certificate decision from; it knows this one test certificate.
        var before = ServicePointManager.ServerCertificateValidationCallback;
        if (trusted)
        {
            ServicePointManager.ServerCertificateValidationCallback = (_, c, _, _) => c?.GetCertHashString() == certificate.GetCertHashString();
        }

        try
        {
            var transport = new SmtpMailTransport(new SmtpSettings("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, SmtpSecurity.StartTls, User, Password, User, "BlueID"));
            await transport.SendAsync(new OutgoingMail("ana@acme.example", "Đặt lại mật khẩu", "Xin chào", "0123456789abcdef"), patience.Token);
        }
        catch (Exception e)
        {
            seen.Error = e;
        }
        finally
        {
            ServicePointManager.ServerCertificateValidationCallback = before;
            listener.Stop();
        }
#pragma warning restore SYSLIB0014

        await server;
        return seen;
    }

    private static async Task ServeAsync(TcpListener listener, X509Certificate2 certificate, bool offerTls, Seen seen, CancellationToken ct)
    {
        try
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            Stream stream = client.GetStream();
            var secret = false;
            await SayAsync(stream, "220 test", ct);
            while (await LineAsync(stream, ct) is { } line)
            {
                (secret ? seen.Secret : seen.Plain).Add(line);
                if (line.StartsWith("EHLO", StringComparison.Ordinal))
                {
                    await SayAsync(stream, "250-test\r\n" + (offerTls && !secret ? "250-STARTTLS\r\n" : "") + "250-AUTH PLAIN LOGIN\r\n250 SMTPUTF8", ct);
                }
                else if (line == "STARTTLS")
                {
                    await SayAsync(stream, "220 go on", ct);
                    var tls = new SslStream(stream);
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
                    stream = tls;
                    secret = true;
                }
                else if (line.StartsWith("AUTH LOGIN", StringComparison.OrdinalIgnoreCase))
                {
                    var first = line.Length > 11 ? line[11..] : null;
                    if (first is null)
                    {
                        await SayAsync(stream, "334 VXNlcm5hbWU6", ct);
                        first = await LineAsync(stream, ct);
                    }

                    await SayAsync(stream, "334 UGFzc3dvcmQ6", ct);
                    seen.Credentials.AddRange([Decode(first), Decode(await LineAsync(stream, ct))]);
                    await SayAsync(stream, "235 ok", ct);
                }
                else if (line == "DATA")
                {
                    await SayAsync(stream, "354 go on", ct);
                    while (await LineAsync(stream, ct) is { } l && l != ".")
                    {
                        seen.Secret.Add(l);
                    }

                    await SayAsync(stream, "250 taken", ct);
                }
                else
                {
                    await SayAsync(stream, "250 ok", ct);
                }
            }
        }
        catch (Exception e) when (e is IOException or SocketException or System.Security.Authentication.AuthenticationException)
        {
            // The client hung up: what it had said by then is what the test looks at.
        }
    }

    private static string Decode(string? base64) => Encoding.UTF8.GetString(Convert.FromBase64String(base64 ?? ""));

    private static Task SayAsync(Stream stream, string text, CancellationToken ct) => stream.WriteAsync(Encoding.ASCII.GetBytes(text + "\r\n"), ct).AsTask();

    /// <summary>Byte by byte: a buffered reader would swallow the start of the TLS handshake.</summary>
    private static async Task<string?> LineAsync(Stream stream, CancellationToken ct)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (await stream.ReadAsync(one, ct) == 1)
        {
            if (one[0] == '\n')
            {
                return Encoding.UTF8.GetString([.. line]).TrimEnd('\r');
            }

            line.Add(one[0]);
        }

        return null;
    }
}
