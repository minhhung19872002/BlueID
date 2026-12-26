using System.Net;
using System.Net.Mail;
using System.Text;
using Microsoft.Extensions.Configuration;

namespace BlueID.Infrastructure.Mail;

/// <param name="Id">The left part of the Message-ID: the same for every attempt, so a mail sent again after a lost answer is the same mail.</param>
public sealed record OutgoingMail(string To, string Subject, string Body, string Id);

/// <summary>Sends one message. Implemented over SMTP; tests replace it with a recorder.</summary>
public interface IMailTransport
{
    Task SendAsync(OutgoingMail mail, CancellationToken ct);
}

public enum SmtpSecurity { StartTls, None }

/// <summary>
/// SMTP settings (BID_SMTP_*). STARTTLS is required unless the server is on a loopback/private address of the dev or
/// test network (Mailpit). Implicit TLS (port 465) is not offered by System.Net.Mail: use the submission port 587.
/// </summary>
public sealed record SmtpSettings(string Host, int Port, SmtpSecurity Security, string? User, string? Password, string From, string FromName)
{
    public static SmtpSettings Load(IConfiguration c, bool plainAllowed)
    {
        var host = c["BID_SMTP_HOST"] is { Length: > 0 } h ? h : throw new InvalidOperationException("BID_SMTP_HOST is required (mail for password reset, codes, security notices).");
        var from = c["BID_SMTP_FROM"] is { Length: > 0 } f ? f : throw new InvalidOperationException("BID_SMTP_FROM is required.");
        var security = (c["BID_SMTP_SECURITY"] ?? "starttls").ToLowerInvariant() switch
        {
            "starttls" => SmtpSecurity.StartTls,
            "none" when plainAllowed => SmtpSecurity.None,
            "none" => throw new InvalidOperationException("BID_SMTP_SECURITY=none is allowed only in development and tests."),
            var other => throw new InvalidOperationException($"BID_SMTP_SECURITY '{other}' is not supported (starttls | none)."),
        };
        return new SmtpSettings(host, int.TryParse(c["BID_SMTP_PORT"], out var p) ? p : 587, security,
            c["BID_SMTP_USER"] is { Length: > 0 } u ? u : null, c["BID_SMTP_PASSWORD"] is { Length: > 0 } pw ? pw : null,
            from, c["BID_SMTP_FROM_NAME"] ?? "BlueID");
    }
}

/// <summary>SMTP through System.Net.Mail (no outside library: TLS by SslStream). SMTPUTF8 only for non-ASCII addresses (RFC 6531).</summary>
public sealed class SmtpMailTransport(SmtpSettings settings) : IMailTransport
{
    private static bool NeedsUtf8(string address) => !Ascii.IsValid(new MailAddress(address).User);

    public async Task SendAsync(OutgoingMail mail, CancellationToken ct)
    {
        using var client = new SmtpClient(settings.Host, settings.Port)
        {
            EnableSsl = settings.Security == SmtpSecurity.StartTls,
            DeliveryMethod = SmtpDeliveryMethod.Network,
            // A mail marked SMTPUTF8 is returned by every server on its way that does not know it, so a Vietnamese subject travels encoded
            // (RFC 2047) and only an address that cannot be written otherwise asks for it (BUG-212). Domains have their ASCII form.
            DeliveryFormat = NeedsUtf8(mail.To) || NeedsUtf8(settings.From) ? SmtpDeliveryFormat.International : SmtpDeliveryFormat.SevenBit,
            Timeout = 30_000,
        };
        if (settings.User is not null)
        {
            client.Credentials = new NetworkCredential(settings.User, settings.Password);
        }

        using var message = new MailMessage
        {
            From = new MailAddress(settings.From, settings.FromName, Encoding.UTF8),
            Subject = mail.Subject,
            SubjectEncoding = Encoding.UTF8,
            Body = mail.Body,
            BodyEncoding = Encoding.UTF8,
            IsBodyHtml = false,
            HeadersEncoding = Encoding.UTF8,
        };
        message.To.Add(new MailAddress(mail.To));
        message.Headers.Add("Auto-Submitted", "auto-generated");
        // System.Net.Mail adds none, and large receivers refuse or distrust mail without one (RFC 5322 3.6.4, BUG-211).
        message.Headers.Add("Message-ID", $"<{mail.Id}@{new System.Globalization.IdnMapping().GetAscii(message.From.Host)}>");
        await client.SendMailAsync(message, ct);
    }
}
