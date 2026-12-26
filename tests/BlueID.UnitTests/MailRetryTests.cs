using System.Net.Mail;
using BlueID.Application.Mail;

namespace BlueID.UnitTests;

/// <summary>BUG-213: how long a mail waits depends on who is at fault and on how long its content is of use.</summary>
public sealed class MailRetryTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 26, 20, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("security_password_changed", 2880)]
    [InlineData("guest_invitation", 2880)]
    [InlineData("signup_link", 60)]
    [InlineData("password_reset", 30)]
    [InlineData("email_code", 10)]
    [InlineData("guest_code", 10)]
    public void An_outage_is_waited_out_while_the_mail_is_of_use(string template, int minutes)
    {
        var (now, attempts, longest) = (Start, 0, TimeSpan.Zero);
        while (MailRetry.Next(template, Start, ++attempts, new SmtpException("Failure sending mail."), now) is { } next)
        {
            longest = next - now > longest ? next - now : longest;
            now = next;
        }

        (now - Start).Should().BeLessThan(TimeSpan.FromMinutes(minutes)).And.BeGreaterThan(TimeSpan.FromMinutes(minutes / 2.0 - 1));
        longest.Should().BeLessThanOrEqualTo(TimeSpan.FromMinutes(15), "mail leaves soon after the server works again");
    }

    [Fact]
    public void A_refused_mail_is_given_up_after_eight_attempts()
    {
        var refused = new SmtpFailedRecipientException(SmtpStatusCode.MailboxUnavailable, "nobody@customer.test");
        MailRetry.Next("guest_invitation", Start, 7, refused, Start).Should().NotBeNull();
        MailRetry.Next("guest_invitation", Start, 8, refused, Start).Should().BeNull();
    }

    [Fact]
    public void Only_a_final_answer_about_the_mail_is_a_refusal()
    {
        MailRetry.IsRefusal(new SmtpException(SmtpStatusCode.TransactionFailed)).Should().BeTrue();
        MailRetry.IsRefusal(new FormatException("not an address")).Should().BeTrue();
        // Our sign-in is refused, greylisting, a full disk over there, no answer: another time it works.
        MailRetry.IsRefusal(new SmtpException(SmtpStatusCode.MustIssueStartTlsFirst)).Should().BeFalse();
        MailRetry.IsRefusal(new SmtpException((SmtpStatusCode)535)).Should().BeFalse();
        MailRetry.IsRefusal(new SmtpFailedRecipientException(SmtpStatusCode.MailboxBusy, "ana@customer.test")).Should().BeFalse();
        MailRetry.IsRefusal(new SmtpException(SmtpStatusCode.InsufficientStorage)).Should().BeFalse();
        MailRetry.IsRefusal(new TimeoutException()).Should().BeFalse();
    }
}
