using System.Net;
using System.Net.Sockets;
using System.Text;
using BlueID.Infrastructure.Mail;

namespace BlueID.UnitTests;

/// <summary>What leaves on the wire (BUG-211): a small SMTP server takes one message and keeps its headers.</summary>
public sealed class SmtpMailTransportTests
{
    [Theory]
    [InlineData("no-reply@id.example", "id.example")]
    [InlineData("no-reply@thư.example", "xn--th-e0a.example")]
    public async Task Every_mail_carries_its_own_message_id_and_a_date(string from, string host)
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var received = ReceiveAsync(listener, patience.Token);
        var transport = new SmtpMailTransport(new SmtpSettings("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, SmtpSecurity.None, null, null, from, "BlueID"));
        await transport.SendAsync(new OutgoingMail("ana@acme.example", "Đặt lại mật khẩu", "Xin chào", "0123456789abcdef"), patience.Token);
        listener.Stop();

        var headers = (await received).TakeWhile(l => l.Length > 0).ToList();
        headers.Where(h => h.StartsWith("Message-ID:", StringComparison.OrdinalIgnoreCase)).Should().Equal($"Message-ID: <0123456789abcdef@{host}>");
        headers.Should().ContainSingle(h => h.StartsWith("Date:", StringComparison.OrdinalIgnoreCase)).And.Contain("Auto-Submitted: auto-generated");
    }

    [Theory]
    [InlineData("ana@acme.example", false)]
    [InlineData("ana@thư.example", false)]
    [InlineData("thư@acme.example", true)]
    public async Task Only_an_address_that_needs_it_asks_for_smtputf8(string to, bool utf8)
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var commands = new List<string>();
        var received = ReceiveAsync(listener, patience.Token, commands);
        var transport = new SmtpMailTransport(new SmtpSettings("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, SmtpSecurity.None, null, null, "no-reply@id.example", "Tổ chức Ánh Dương"));
        await transport.SendAsync(new OutgoingMail(to, "Có lượt đăng nhập mới vào tài khoản của bạn, xem ngay nếu không phải bạn", "Xin chào", "0123456789abcdef"), patience.Token);
        listener.Stop();

        var message = await received;
        commands.Single(c => c.StartsWith("MAIL", StringComparison.Ordinal)).Contains("SMTPUTF8", StringComparison.Ordinal).Should().Be(utf8);
        if (!utf8)
        {
            commands.Concat(message).Should().OnlyContain(l => Ascii.IsValid(l));
            commands.Should().Contain(c => c.StartsWith("RCPT TO:<ana@" + (to.EndsWith("@acme.example", StringComparison.Ordinal) ? "acme" : "xn--th-e0a") + ".example>", StringComparison.Ordinal));
        }

        // Whatever the form, the person reads the same words.
        var raw = string.Join('\n', message.TakeWhile(l => l.Length > 0)).Replace("\n ", " ", StringComparison.Ordinal);
        var subject = raw.Split('\n').Single(l => l.StartsWith("Subject: ", StringComparison.Ordinal))[9..];
        System.Text.RegularExpressions.Regex.Replace(subject.Replace("?= =?", "?==?", StringComparison.Ordinal), @"=\?utf-8\?B\?([^?]*)\?=",
            m => Encoding.UTF8.GetString(Convert.FromBase64String(m.Groups[1].Value)), System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            .Should().Be("Có lượt đăng nhập mới vào tài khoản của bạn, xem ngay nếu không phải bạn");
    }

    private static async Task<List<string>> ReceiveAsync(TcpListener listener, CancellationToken ct, List<string>? commands = null)
    {
        using var client = await listener.AcceptTcpClientAsync(ct);
        using var reader = new StreamReader(client.GetStream(), new UTF8Encoding(false));
        await using var writer = new StreamWriter(client.GetStream(), new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
        await writer.WriteLineAsync("220 test");
        var message = new List<string>();
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            commands?.Add(line);
            if (line.StartsWith("EHLO", StringComparison.Ordinal))
            {
                await writer.WriteLineAsync("250-test\r\n250-8BITMIME\r\n250 SMTPUTF8");
            }
            else if (line == "DATA")
            {
                await writer.WriteLineAsync("354 go on");
                while (await reader.ReadLineAsync(ct) is { } l && l != ".")
                {
                    message.Add(l);
                }

                await writer.WriteLineAsync("250 taken");
                return message;
            }
            else
            {
                await writer.WriteLineAsync("250 ok");
            }
        }

        return message;
    }
}
