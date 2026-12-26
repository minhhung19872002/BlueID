using System.Text.RegularExpressions;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Text;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Mail;

/// <summary>
/// Contract 1.82 (docs/00 D165): the mail server BlueID hands its mail to reports what the receiver returned, maybe hours later and more than once.
/// </summary>
public sealed partial class MailReturns(BlueIdDbContext db, TimeProvider clock, ILogger<MailReturns> log)
{
    public const int MaxReason = 500;

    /// <returns>False when no mail to that address has that Message-ID (never sent by BlueID, or forgotten since).</returns>
    public async Task<bool> RecordAsync(string messageId, string recipient, string? status, string? reason, DateTimeOffset? occurredAt, CancellationToken ct)
    {
        var id = messageId.Trim().TrimStart('<').Split('@')[0];
        if (id.Length is 0 or > 64 || id.Contains('\0') || !Identifiers.TryNormalizeAddress(recipient, out var to))
        {
            return false;
        }

        var mail = await db.MailMessages.AsNoTracking().Where(m => m.MessageId == id).Select(m => new { m.Id, m.ToAddress }).FirstOrDefaultAsync(ct);
        if (mail is null || !Identifiers.TryNormalizeAddress(mail.ToAddress, out var sentTo) || !string.Equals(to, sentTo, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var now = clock.GetUtcNow();
        var at = occurredAt is { } o && o < now ? o.ToUniversalTime() : now;
        // The receiver's own words: one line of plain text, never more.
        var words = Unprintable().Replace(reason ?? "", " ").Trim();
        words = Cut(words, MaxReason);
        var code = status is not null && EnhancedStatus().IsMatch(status) ? status : null;
        var text = code is null || words.Contains(code, StringComparison.Ordinal) ? words : $"{code} {words}".TrimEnd();
        text = Cut(text, 512);
        // The sender holds the row until it has recorded the mail as sent; this waits for it. A mail still to be tried again after its answer got lost
        // is not tried any more. The first report counts.
        var n = await db.MailMessages.Where(m => m.Id == mail.Id && (m.Status == MailStatus.Sent || (m.Status == MailStatus.Pending && m.Attempts > 0)))
            .ExecuteUpdateAsync(s => s.SetProperty(m => m.Status, MailStatus.Returned).SetProperty(m => m.ReturnedAt, at)
                .SetProperty(m => m.LastError, text.Length == 0 ? null : text).SetProperty(m => m.Content, (byte[]?)null), ct);
        if (n > 0)
        {
            log.LogWarning("Mail {MailId} was returned by its receiver ({Status})", mail.Id, code ?? "no status");
        }

        return true;
    }

    [GeneratedRegex(@"[\s\p{Cc}\p{Cf}]+")]
    private static partial Regex Unprintable();

    /// <summary>Half a character at the end could not be stored.</summary>
    private static string Cut(string s, int max) => s.Length <= max ? s : s[..(char.IsHighSurrogate(s[max - 1]) ? max - 1 : max)];

    [GeneratedRegex(@"^[245]\.[0-9]{1,3}\.[0-9]{1,3}\z")]
    private static partial Regex EnhancedStatus();
}

/// <param name="State">FAILED: BlueID could not hand it over; RETURNED: its receiver sent it back.</param>
/// <param name="Reason">Words of a foreign mail server: plain text.</param>
public sealed record MailProblemDto(string Address, MailStatus State, DateTimeOffset At, string? Reason);

/// <summary>The addresses whose latest mail did not arrive; one that arrived since clears the address.</summary>
public sealed record ListMailProblems(Guid UserId) : IRequest<IReadOnlyList<MailProblemDto>>;

public sealed class MailProblemHandler(BlueIdDbContext db, AdminReach reach) : IRequestHandler<ListMailProblems, IReadOnlyList<MailProblemDto>>
{
    public async Task<IReadOnlyList<MailProblemDto>> Handle(ListMailProblems r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersSecurity, r.UserId, ct);
        // Rows are forgotten after 30 days (KeyRingRefresher.MailKept).
        var rows = await db.MailMessages.AsNoTracking().Where(m => m.UserId == r.UserId && m.Status != MailStatus.Pending).OrderByDescending(m => m.Id).Take(500)
            .Select(m => new { m.ToAddress, m.Status, m.CreatedAt, m.ReturnedAt, m.LastError }).ToListAsync(ct);
        return [.. rows.GroupBy(m => m.ToAddress, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).Where(m => m.Status != MailStatus.Sent)
            .Select(m => new MailProblemDto(m.ToAddress, m.Status, m.ReturnedAt ?? m.CreatedAt, m.LastError))];
    }
}
