using System.Globalization;
using System.Net.Mail;
using System.Text.Json;
using BlueID.Domain;
using BlueID.Infrastructure.Localization;
using BlueID.Infrastructure.Mail;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MailMessage = BlueID.Domain.MailMessage;

namespace BlueID.Application.Mail;

/// <summary>
/// System mail (PROMPT 0.2: in the recipient's language). A message is written to auth.mail_messages in the caller's
/// transaction (so a rolled-back change sends nothing) with its text encrypted; <see cref="MailSender"/> delivers it.
/// Templates are the keys mail.&lt;template&gt;.subject / .body of the server language files.
/// </summary>
public sealed class MailQueue(BlueIdDbContext db, MasterKey master, TimeProvider clock)
{
    public const string Purpose = "mail-outbox";

    public async Task EnqueueAsync(Guid tenantId, Guid? userId, string template, string to, string language, IReadOnlyDictionary<string, object?> args, CancellationToken ct)
    {
        var culture = CultureInfo.GetCultureInfo(language);
        var subject = JsonStringLocalizerFactory.Format(JsonStringLocalizerFactory.Get($"mail.{template}.subject", culture), culture, args);
        var body = JsonStringLocalizerFactory.Format(JsonStringLocalizerFactory.Get($"mail.{template}.body", culture), culture, args) +
                   "\n\n-- \n" + JsonStringLocalizerFactory.Get("mail.footer", culture);
        var now = clock.GetUtcNow();
        db.MailMessages.Add(new MailMessage
        {
            TenantId = tenantId,
            UserId = userId,
            Template = template,
            ToAddress = to,
            Content = master.Encrypt(Purpose, JsonSerializer.SerializeToUtf8Bytes(new Content(subject, body))),
            NextAttemptAt = now,
            CreatedAt = now,
            MessageId = NewMessageId(),
        });
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Random: receivers need not learn how many mails there were, and only who saw the mail can report it returned.</summary>
    internal static string NewMessageId() => Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

    internal sealed record Content(string Subject, string Body);
}

/// <summary>
/// When a mail that did not leave is tried again (BUG-213). A mail the server refuses is given up after <see cref="MaxRefusals"/> attempts; a server that is
/// down, busy or refuses our sign-in says nothing about the mail, so it waits until the server works again, for as long as its content is of use.
/// </summary>
public static class MailRetry
{
    public const int MaxRefusals = 8;
    /// <summary>An outage over a weekend night is survived; later than this, news of a sign-in or a request confuses more than it helps.</summary>
    public static readonly TimeSpan Patience = TimeSpan.FromDays(2);
    private static readonly TimeSpan LongestPause = TimeSpan.FromMinutes(15);

    /// <summary>A code or link is not worth sending after it stopped working.</summary>
    public static TimeSpan UsefulFor(string template) => template switch
    {
        "email_code" => Auth.MfaService.EmailCodeLifetime,
        "guest_code" => Guests.Invitations.CodeLifetime,
        "password_reset" => Auth.PasswordResetService.Lifetime,
        "signup_link" => Auth.SelfServiceSignUp.Lifetime,
        _ => Patience,
    };

    /// <summary>The answer is about this mail and final (5xx to the recipient or the content), or the mail itself cannot be written.</summary>
    public static bool IsRefusal(Exception error) => error switch
    {
        SmtpException smtp => (int)smtp.StatusCode is >= 550 and <= 554,
        TimeoutException or IOException or System.Net.Sockets.SocketException => false,
        _ => true,
    };

    /// <summary>The next attempt, or null when there is no point in one.</summary>
    public static DateTimeOffset? Next(string template, DateTimeOffset createdAt, int attempts, Exception error, DateTimeOffset now)
    {
        if (attempts >= MaxRefusals && IsRefusal(error))
        {
            return null;
        }

        var pause = TimeSpan.FromSeconds(Math.Min(LongestPause.TotalSeconds, 10 * Math.Pow(2, attempts)));
        return now + pause < createdAt + UsefulFor(template) ? now + pause : null;
    }
}

/// <summary>
/// Delivers queued mail over <see cref="IMailTransport"/>. Several nodes can run it: rows are claimed with
/// FOR UPDATE SKIP LOCKED. Failures retry with back-off (<see cref="MailRetry"/>); after the last attempt (or once sent) the text is wiped.
/// </summary>
public sealed class MailSender(IServiceScopeFactory scopes, IMailTransport transport, MasterKey master, TimeProvider clock, ILogger<MailSender> log,
    TimeSpan? sendTimeout = null) : BackgroundService
{
    /// <summary>So many silences in a row: the server is not answering anybody, and every further wait would only hold the rows longer.</summary>
    private const int SilencesInARow = 2;
    /// <summary>SmtpClient.Timeout does not apply to asynchronous sends (BUG-170): without this, a server that accepts and says nothing stops all mail.</summary>
    private readonly TimeSpan limit = sendTimeout ?? TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Every = TimeSpan.FromSeconds(2);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("MAIL");
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("MAIL", ex);
                log.LogWarning(ex, "Mail sender pass failed");
            }

            try
            {
                await Task.Delay(Every, clock, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>Sends what is due now; returns how many messages were sent.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var now = clock.GetUtcNow();
        var due = await db.MailMessages.FromSql($"""
            SELECT * FROM auth.mail_messages WHERE status = 'PENDING' AND next_attempt_at <= {now}
            ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED
            """).ToListAsync(ct);
        var sent = 0;
        var silences = 0;
        foreach (var m in due)
        {
            using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
            patience.CancelAfter(limit);
            try
            {
                // Only a mail queued before contract 1.82 has none.
                m.MessageId ??= MailQueue.NewMessageId();
                var content = JsonSerializer.Deserialize<MailQueue.Content>(master.Decrypt(MailQueue.Purpose, m.Content!))!;
                await transport.SendAsync(new OutgoingMail(m.ToAddress, content.Subject, content.Body, m.MessageId), patience.Token);
                m.Status = MailStatus.Sent;
                m.SentAt = clock.GetUtcNow();
                m.Content = null;
                sent++;
                silences = 0;
            }
            catch (Exception) when (ct.IsCancellationRequested)
            {
                // Shutting down: this one and the rest wait for the next start; what was sent is recorded below (BUG-170).
                break;
            }
            catch (Exception error)
            {
                var ex = error is OperationCanceledException ? new TimeoutException($"The mail server did not answer within {limit.TotalSeconds:0} seconds.") : error;
                m.Attempts++;
                // SmtpClient says only "Failure sending mail."; the cause ("Connection refused") is the innermost exception.
                var cause = ex.GetBaseException();
                var text = ReferenceEquals(cause, ex) ? ex.Message : ex.Message + " " + cause.Message;
                m.LastError = ex.GetType().Name + ": " + (text.Length > 400 ? text[..400] : text);
                if (MailRetry.Next(m.Template, m.CreatedAt, m.Attempts, ex, clock.GetUtcNow()) is { } next)
                {
                    m.NextAttemptAt = next;
                }
                else
                {
                    m.Status = MailStatus.Failed;
                    m.Content = null;
                }

                log.LogWarning("Mail {MailId} ({Template}) attempt {Attempt} failed: {Error}", m.Id, m.Template, m.Attempts, ex.GetType().Name);
                silences = ex is TimeoutException ? silences + 1 : 0;
                if (silences == SilencesInARow)
                {
                    break;
                }
            }
        }

        // Never cancelled: a message that left and is not recorded would be sent again after every restart.
        await db.SaveChangesAsync(CancellationToken.None);
        await tx.CommitAsync(CancellationToken.None);
        return sent;
    }
}
