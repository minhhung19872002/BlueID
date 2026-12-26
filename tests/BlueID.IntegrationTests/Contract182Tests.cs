using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Domain;
using BlueID.Infrastructure.Mail;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.82 (docs/05 13.55, docs/00 D165): a mail that left and came back is not shown as delivered.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract182Tests(StackFixture stack)
{
    [Fact]
    public async Task A_returned_mail_is_recorded_once_and_shown_to_the_administrator_until_one_arrives()
    {
        var token = await TokenAsync("internal.mail.returns");
        var admin = await stack.CookieOfAsync("admin@acme.test");
        var (tenant, user) = await PersonAsync("admin@acme.test");
        var address = $"r{Guid.NewGuid():N}@contact.test";
        var written = new List<long>();
        try
        {
            var mail = await AddAsync(tenant, user, address, written);
            var other = await AddAsync(tenant, user, $"r{Guid.NewGuid():N}@contact.test", written);
            (await ProblemsAsync(admin, user, address)).Should().BeEmpty();

            // Neither somebody else's address nor an unknown mail is anything BlueID knows.
            await ExpectNotFoundAsync(await ReportAsync(token, new { messageId = $"<{mail.MessageId}@id.test>", recipient = "somebody.else@contact.test", reason = "550" }));
            await ExpectNotFoundAsync(await ReportAsync(token, new { messageId = $"<{Guid.NewGuid():N}@id.test>", recipient = address, reason = "550" }));
            await ExpectNotFoundAsync(await ReportAsync(token, new { recipient = address }));
            await ExpectNotFoundAsync(await ReportAsync(token, new { messageId = "a\0b", recipient = address }));

            var at = DateTimeOffset.UtcNow.AddMinutes(-3);
            (await ReportAsync(token, new
            {
                messageId = $"<{mail.MessageId}@id.test>", recipient = address.ToUpperInvariant(), status = "5.4.1", occurredAt = at,
                reason = "550 Recipient address rejected:\r\n\0 <b>Access denied</b> " + new string('x', 900),
            })).StatusCode.Should().Be(HttpStatusCode.NoContent);
            var problem = (await ProblemsAsync(admin, user, address)).Should().ContainSingle().Subject;
            problem.GetProperty("state").GetString().Should().Be("RETURNED");
            problem.GetProperty("at").GetDateTimeOffset().Should().BeCloseTo(at, TimeSpan.FromSeconds(1));
            problem.GetProperty("reason").GetString().Should().StartWith("5.4.1 550 Recipient address rejected: <b>Access denied</b> x").And.HaveLength(506);

            // Reported again (without the brackets, by the other way a mail comes back): the first report stays.
            (await ReportAsync(token, new { messageId = $"{mail.MessageId}@id.test", recipient = address, reason = "later" })).StatusCode.Should().Be(HttpStatusCode.NoContent);
            (await ProblemsAsync(admin, user, address)).Single().GetProperty("reason").GetString().Should().StartWith("5.4.1 550");
            await using (var scope = stack.WebScope())
            {
                (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.AsNoTracking().SingleAsync(m => m.Id == other.Id)).Status.Should().Be(MailStatus.Sent);
            }

            await AddAsync(tenant, user, address, written);
            (await ProblemsAsync(admin, user, address)).Should().BeEmpty("a later mail arrived");
        }
        finally
        {
            await ForgetAsync(written);
        }
    }

    [Fact]
    public async Task Only_a_product_with_the_permission_reports_and_a_mail_waiting_for_its_first_attempt_is_not_touched()
    {
        var (tenant, user) = await PersonAsync("admin@acme.test");
        var written = new List<long>();
        try
        {
            var mail = await AddAsync(tenant, user, $"r{Guid.NewGuid():N}@contact.test", written, MailStatus.Pending);
            var body = new { messageId = mail.MessageId, recipient = mail.ToAddress, reason = "550 no" };
            (await ReportAsync(await TokenAsync("internal.users.lookup"), body)).StatusCode.Should().Be(HttpStatusCode.Forbidden);
            (await ReportAsync(await TokenAsync("internal.mail.returns"), body)).StatusCode.Should().Be(HttpStatusCode.NoContent);
            await using var scope = stack.WebScope();
            var row = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.AsNoTracking().SingleAsync(m => m.Id == mail.Id);
            row.Status.Should().Be(MailStatus.Pending);
            row.Content.Should().NotBeNull();
        }
        finally
        {
            await ForgetAsync(written);
        }
    }

    [Fact]
    public async Task Every_attempt_carries_the_message_id_the_mail_was_queued_with()
    {
        var (tenant, user) = await PersonAsync("admin@acme.test");
        var written = new List<long>();
        try
        {
            var mail = await AddAsync(tenant, user, $"r{Guid.NewGuid():N}@contact.test", written, MailStatus.Pending, due: true);
            var services = stack.Web.Services;
            var transport = new FailsOnce(mail.ToAddress);
            var sender = new MailSender(services.GetRequiredService<IServiceScopeFactory>(), transport, services.GetRequiredService<MasterKey>(), TimeProvider.System,
                NullLogger<MailSender>.Instance);
            await sender.RunOnceAsync(default);
            await using var scope = stack.WebScope();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.MailMessages.Where(m => m.Id == mail.Id).ExecuteUpdateAsync(s => s.SetProperty(m => m.NextAttemptAt, DateTimeOffset.UtcNow.AddSeconds(-1)));
            await sender.RunOnceAsync(default);
            transport.Ids.Should().Equal(mail.MessageId, mail.MessageId);
        }
        finally
        {
            await ForgetAsync(written);
        }
    }

    [Fact]
    public async Task Operators_see_returned_mail_and_an_alarm_only_when_several_people_get_none()
    {
        var ops = await OperatorAsync();
        var token = await TokenAsync("internal.mail.returns");
        var (tenant, user) = await PersonAsync("admin@acme.test");
        await using (var scope = stack.WebScope())
        {
            // Mail other tests left in the queue goes out first: it would end the row of returned ones.
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            for (var i = 0; i < 100 && await db.MailMessages.AnyAsync(m => m.Status == MailStatus.Pending && m.NextAttemptAt <= DateTimeOffset.UtcNow); i++)
            {
                await Task.Delay(200);
            }
        }

        var written = new List<long>();
        try
        {
            var before = (await HealthAsync(ops)).GetProperty("returned").GetInt32();
            var same = $"r{Guid.NewGuid():N}@contact.test";
            foreach (var address in new[] { same, same, same })
            {
                await ReturnAsync(address);
            }

            var one = await HealthAsync(ops);
            one.GetProperty("returned").GetInt32().Should().Be(before + 3);
            one.GetProperty("state").GetString().Should().Be("OK", "one wrong address says nothing about the server");
            one.GetProperty("lastError").GetString().Should().Contain("Relay denied").And.NotContain("@");

            await ReturnAsync($"r{Guid.NewGuid():N}@contact.test");
            await ReturnAsync($"r{Guid.NewGuid():N}@contact.test");
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("FAILING");
            await AddAsync(tenant, user, same, written);
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("OK");
        }
        finally
        {
            await ForgetAsync(written);
        }

        async Task ReturnAsync(string address)
        {
            var mail = await AddAsync(tenant, user, address, written);
            (await ReportAsync(token, new { messageId = mail.MessageId, recipient = address, reason = $"550 <{address}> Relay denied" })).StatusCode.Should().Be(HttpStatusCode.NoContent);
        }
    }

    private sealed class FailsOnce(string address) : IMailTransport
    {
        public List<string> Ids { get; } = [];

        public Task SendAsync(OutgoingMail mail, CancellationToken ct)
        {
            if (mail.To == address)
            {
                Ids.Add(mail.Id);
            }

            return mail.To == address && Ids.Count == 1 ? throw new IOException("The answer got lost.") : Task.CompletedTask;
        }
    }

    private static async Task ExpectNotFoundAsync(HttpResponseMessage r)
    {
        r.StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("mail_not_found");
    }

    private async Task<HttpResponseMessage> ReportAsync(string token, object body)
    {
        using var api = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Post, "/internal/v1/mail/returns") { Content = JsonContent.Create(body) };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await api.SendAsync(req);
    }

    private async Task<string> TokenAsync(string scope)
    {
        var t = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = Contract120Tests.Assertion(stack.DriveKey), ["scope"] = scope,
            ["resource"] = StackFixture.Issuer.TrimEnd('/') + "/directory", ["client_id"] = "bluedrive",
        });
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        return t.AccessToken!;
    }

    private async Task<List<JsonElement>> ProblemsAsync(string admin, Guid user, string address)
    {
        var r = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{user}/mail-problems");
        r.Status.Should().Be(HttpStatusCode.OK);
        return [.. r.Body.GetProperty("data").EnumerateArray().Where(p => p.GetProperty("address").GetString() == address)];
    }

    private async Task<JsonElement> HealthAsync(string ops)
    {
        var r = await stack.ApiAsync(ops, HttpMethod.Get, "/admin/v1/platform/mail-health");
        r.Status.Should().Be(HttpStatusCode.OK);
        return r.Body.GetProperty("data");
    }

    private async Task<(Guid Tenant, Guid User)> PersonAsync(string upn)
    {
        await using var scope = stack.WebScope();
        var u = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(x => x.UserPrincipalName == upn && x.DeletedAt == null);
        return (u.TenantId, u.Id);
    }

    private async Task<MailMessage> AddAsync(Guid tenant, Guid user, string address, List<long> written, MailStatus status = MailStatus.Sent, bool due = false)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var now = DateTimeOffset.UtcNow;
        var m = new MailMessage
        {
            TenantId = tenant, UserId = user, Template = "new_sign_in", ToAddress = address, Status = status, CreatedAt = now, MessageId = Guid.NewGuid().ToString("N"),
            NextAttemptAt = due ? now.AddSeconds(-1) : now.AddHours(1), SentAt = status == MailStatus.Sent ? now : null,
            Content = status == MailStatus.Pending
                ? scope.ServiceProvider.GetRequiredService<MasterKey>().Encrypt(MailQueue.Purpose, """{"Subject":"s","Body":"b"}"""u8.ToArray())
                : null,
        };
        db.MailMessages.Add(m);
        await db.SaveChangesAsync();
        written.Add(m.Id);
        return m;
    }

    private async Task ForgetAsync(List<long> written)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.Where(m => written.Contains(m.Id)).ExecuteDeleteAsync();
    }

    private async Task<string> OperatorAsync()
    {
        const string upn = "mail-returns-ops@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == upn))
            {
                var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
                var op = await w.CreateUserAsync(platform.Id, new NewUser(upn, "Returns Operator", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
            }
        }

        return await stack.CookieOfAsync(upn);
    }
}
