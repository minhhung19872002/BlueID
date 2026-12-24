using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Mail;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.65 (docs/05 13.39, docs/00 D144): operators see when BlueID's own mail does not leave the server.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract165Tests(StackFixture stack)
{
    [Fact]
    public async Task Operators_see_that_mail_fails_and_that_it_works_again()
    {
        var ops = await OperatorAsync();
        // Mail other tests left in the queue is let out first: one more delivery in between would (rightly) end the row of failures.
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            for (var i = 0; i < 100 && await db.MailMessages.AnyAsync(m => m.Status == MailStatus.Pending && m.NextAttemptAt <= DateTimeOffset.UtcNow); i++)
            {
                await Task.Delay(200);
            }
        }

        var written = new List<long>();
        try
        {
            written.Add(await AddAsync(MailStatus.Sent));
            var ok = await HealthAsync(ops);
            ok.GetProperty("state").GetString().Should().Be("OK");
            ok.GetProperty("lastSentAt").ValueKind.Should().Be(JsonValueKind.String);
            var failedBefore = ok.GetProperty("failed").GetInt32();

            // One or two refused recipients are no outage.
            written.Add(await AddAsync(MailStatus.Failed, "SmtpFailedRecipientException: Mailbox unavailable <ann.secret@customer.test>"));
            written.Add(await AddAsync(MailStatus.Failed, "SmtpFailedRecipientException: Mailbox unavailable <ann.secret@customer.test>"));
            var two = await HealthAsync(ops);
            two.GetProperty("state").GetString().Should().Be("OK");
            two.GetProperty("failed").GetInt32().Should().Be(failedBefore + 2);
            two.GetProperty("lastError").GetString().Should().Contain("Mailbox unavailable").And.NotContain("@").And.NotContain("ann.secret");

            // A third in a row, still being retried, is.
            written.Add(await AddAsync(MailStatus.Pending, "SmtpException: Failure sending mail. Connection refused", attempts: 2));
            var failing = await HealthAsync(ops);
            failing.GetProperty("state").GetString().Should().Be("FAILING");
            failing.GetProperty("lastError").GetString().Should().Contain("Connection refused");

            written.Add(await AddAsync(MailStatus.Sent));
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("OK");

            // Nobody picks the queue up: no process with the mail role runs.
            written.Add(await AddAsync(MailStatus.Pending, due: DateTimeOffset.UtcNow.AddMinutes(-11)));
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("FAILING");
        }
        finally
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.Where(m => written.Contains(m.Id)).ExecuteDeleteAsync();
        }
    }

    [Fact]
    public async Task Administrators_of_an_organisation_do_not_see_it()
    {
        var admin = await stack.CookieOfAsync("admin@acme.test");
        (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/platform/mail-health")).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task The_stored_error_names_the_cause()
    {
        var id = await AddAsync(MailStatus.Pending, due: DateTimeOffset.UtcNow.AddSeconds(-1));
        try
        {
            var services = stack.Web.Services;
            var sender = new MailSender(services.GetRequiredService<IServiceScopeFactory>(), new Refusing(), services.GetRequiredService<MasterKey>(), TimeProvider.System,
                NullLogger<MailSender>.Instance);
            await sender.RunOnceAsync(default);
            await using var scope = stack.WebScope();
            var m = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.AsNoTracking().SingleAsync(x => x.Id == id);
            m.Attempts.Should().Be(1);
            m.LastError.Should().Be("SmtpException: Failure sending mail. Connection refused");
        }
        finally
        {
            await using var scope = stack.WebScope();
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.Where(m => m.Id == id).ExecuteDeleteAsync();
        }
    }

    private sealed class Refusing : IMailTransport
    {
        public Task SendAsync(OutgoingMail mail, CancellationToken ct) =>
            throw new System.Net.Mail.SmtpException("Failure sending mail.", new InvalidOperationException("Connection refused"));
    }

    private async Task<JsonElement> HealthAsync(string ops)
    {
        var r = await stack.ApiAsync(ops, HttpMethod.Get, "/admin/v1/platform/mail-health");
        r.Status.Should().Be(HttpStatusCode.OK);
        return r.Body.GetProperty("data");
    }

    /// <summary>A row as the sender leaves it; not yet due unless said so, so that the running sender does not touch it.</summary>
    private async Task<long> AddAsync(MailStatus status, string? error = null, int attempts = 0, DateTimeOffset? due = null)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = DateTimeOffset.UtcNow;
        var m = new MailMessage
        {
            TenantId = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).FirstAsync(), Template = "password_reset",
            ToAddress = "nobody@contact.test", Status = status, LastError = error, Attempts = attempts, CreatedAt = now, NextAttemptAt = due ?? now.AddHours(1),
            SentAt = status == MailStatus.Sent ? now : null,
            Content = status == MailStatus.Pending
                ? scope.ServiceProvider.GetRequiredService<MasterKey>().Encrypt(MailQueue.Purpose, """{"Subject":"s","Body":"b"}"""u8.ToArray())
                : null,
        };
        db.MailMessages.Add(m);
        await db.SaveChangesAsync();
        return m.Id;
    }

    private async Task<string> OperatorAsync()
    {
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == "mail-ops@platform.test"))
            {
                var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
                var op = await w.CreateUserAsync(platform.Id, new NewUser("mail-ops@platform.test", "Mail Operator", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
            }
        }

        return await stack.CookieOfAsync("mail-ops@platform.test");
    }
}
