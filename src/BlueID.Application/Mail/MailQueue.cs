using System.Globalization;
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
        });
        await db.SaveChangesAsync(ct);
    }

    internal sealed record Content(string Subject, string Body);
}

/// <summary>
/// Delivers queued mail over <see cref="IMailTransport"/>. Several nodes can run it: rows are claimed with
/// FOR UPDATE SKIP LOCKED. Failures retry with back-off; after the last attempt (or once sent) the text is wiped.
/// </summary>
public sealed class MailSender(IServiceScopeFactory scopes, IMailTransport transport, MasterKey master, TimeProvider clock, ILogger<MailSender> log,
    TimeSpan? sendTimeout = null) : BackgroundService
{
    public const int MaxAttempts = 8;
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

    /// <summary>Not the row number itself: receivers need not learn how many mails there were.</summary>
    private static string MessageId(MailMessage m) => Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(
        System.Text.Encoding.UTF8.GetBytes(FormattableString.Invariant($"{m.Id}|{m.CreatedAt.UtcTicks}|{m.ToAddress}"))))[..32];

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
        foreach (var m in due)
        {
            using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
            patience.CancelAfter(limit);
            try
            {
                var content = JsonSerializer.Deserialize<MailQueue.Content>(master.Decrypt(MailQueue.Purpose, m.Content!))!;
                await transport.SendAsync(new OutgoingMail(m.ToAddress, content.Subject, content.Body, MessageId(m)), patience.Token);
                m.Status = MailStatus.Sent;
                m.SentAt = clock.GetUtcNow();
                m.Content = null;
                sent++;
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
                if (m.Attempts >= MaxAttempts)
                {
                    m.Status = MailStatus.Failed;
                    m.Content = null;
                }
                else
                {
                    m.NextAttemptAt = clock.GetUtcNow() + TimeSpan.FromSeconds(10 * Math.Pow(2, m.Attempts));
                }

                log.LogWarning("Mail {MailId} ({Template}) attempt {Attempt} failed: {Error}", m.Id, m.Template, m.Attempts, ex.GetType().Name);
            }
        }

        // Never cancelled: a message that left and is not recorded would be sent again after every restart.
        await db.SaveChangesAsync(CancellationToken.None);
        await tx.CommitAsync(CancellationToken.None);
        return sent;
    }
}
