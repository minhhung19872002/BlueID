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

namespace BlueID.IntegrationTests;

/// <summary>BUG-170 and BUG-171: background work survives restarts, silent servers and one item that cannot be done.</summary>
[Collection(StackCollection.Name)]
public sealed class BackgroundWorkTests(StackFixture stack)
{
    [Fact]
    public async Task Mail_that_left_before_a_shutdown_is_not_sent_again()
    {
        var (ids, address) = await QueueAsync(3);
        try
        {
            using var stopping = new CancellationTokenSource();
            var transport = new Server(address, onSecond: async ct =>
            {
                await stopping.CancelAsync();
                ct.ThrowIfCancellationRequested();
            });
            await Sender(transport).RunOnceAsync(stopping.Token);
            var rows = await RowsAsync(ids);
            rows.Select(r => r.Status).Should().Equal(MailStatus.Sent, MailStatus.Pending, MailStatus.Pending);
            rows.Should().OnlyContain(r => r.Attempts == 0, "being interrupted is no failure");

            var next = new Server(address);
            await Sender(next).RunOnceAsync(default);
            next.Received.Should().Be(2, "the first message went out before the restart");
        }
        finally
        {
            await RemoveAsync(ids);
        }
    }

    [Fact]
    public async Task A_mail_server_that_never_answers_counts_as_a_failure()
    {
        var (ids, address) = await QueueAsync(1);
        try
        {
            await Sender(new Server(address, onFirst: ct => Task.Delay(Timeout.Infinite, ct)), TimeSpan.FromMilliseconds(200)).RunOnceAsync(default);
            var row = (await RowsAsync(ids)).Single();
            (row.Attempts, row.Status).Should().Be((1, MailStatus.Pending));
            row.LastError.Should().StartWith("TimeoutException");
        }
        finally
        {
            await RemoveAsync(ids);
        }
    }

    /// <summary>BUG-213.</summary>
    [Fact]
    public async Task Mail_waits_for_a_server_that_is_down_but_not_for_one_that_refuses_it()
    {
        var (ids, address) = await QueueAsync(2);
        try
        {
            await using (var scope = stack.WebScope())
            {
                await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.Where(m => ids.Contains(m.Id))
                    .ExecuteUpdateAsync(x => x.SetProperty(m => m.Attempts, 30));
            }

            await Sender(new Server(address,
                onFirst: _ => throw new System.Net.Mail.SmtpException("Failure sending mail.", new IOException("Connection refused")),
                onSecond: _ => throw new System.Net.Mail.SmtpFailedRecipientException(System.Net.Mail.SmtpStatusCode.MailboxUnavailable, address))).RunOnceAsync(default);
            var rows = await RowsAsync(ids);
            rows.Select(r => r.Status).Should().Equal(MailStatus.Pending, MailStatus.Failed);
            rows.Select(r => r.Content is null).Should().Equal(false, true);
        }
        finally
        {
            await RemoveAsync(ids);
        }
    }

    [Fact]
    public async Task A_silent_mail_server_is_not_asked_for_every_mail_of_a_pass()
    {
        var (ids, address) = await QueueAsync(4);
        try
        {
            await Sender(new Server(address, onFirst: ct => Task.Delay(Timeout.Infinite, ct), onSecond: ct => Task.Delay(Timeout.Infinite, ct)),
                TimeSpan.FromMilliseconds(200)).RunOnceAsync(default);
            (await RowsAsync(ids)).Select(r => r.Attempts).Should().Equal(1, 1, 0, 0);
        }
        finally
        {
            await RemoveAsync(ids);
        }
    }

    [Fact]
    public async Task An_interrupted_leaver_run_goes_on_where_it_stopped()
    {
        await using var scope = stack.WebScope();
        var sp = scope.ServiceProvider;
        var (db, w) = (sp.GetRequiredService<BlueIdDbContext>(), sp.GetRequiredService<IDirectoryWriter>());
        var tag = Guid.NewGuid().ToString("N")[..6];
        var tenant = await w.CreateTenantAsync("Leavers " + tag, "leavers-" + tag, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, $"leavers-{tag}.test", true, true, Actor.System, default);
        var today = sp.GetRequiredService<LifecycleWorkflows>().TodayIn(tenant);
        async Task<Guid> LeaverAsync(string name)
        {
            var u = await w.CreateUserAsync(tenant.Id, new NewUser($"{name}@leavers-{tag}.test", name + " Tester", Password: StackFixture.UserPassword), Actor.System, default);
            await w.UpdateUserAsync(tenant.Id, u.Id, new UserPatch(EmployeeLeaveDate: today.ToString("yyyy-MM-dd")), Actor.System, default);
            return u.Id;
        }

        var (cut, half, running, old) = (await LeaverAsync("cut"), await LeaverAsync("half"), await LeaverAsync("running"), await LeaverAsync("old"));
        var workflow = await w.SaveLifecycleWorkflowAsync(tenant.Id, null, new LifecycleWorkflowInput("Leavers", null, "LEAVER", true, 0, null,
            [new LifecycleTask(LifecycleTasks.DisableAccount), new LifecycleTask(LifecycleTasks.RemoveFromGroups)]), Actor.System, default);
        async Task OpenRunAsync(Guid user, TimeSpan silent, TimeSpan age, string results)
        {
            var run = (await w.StartLifecycleRunAsync(tenant.Id, workflow.Id, user, today, false, default))!;
            var now = DateTimeOffset.UtcNow;
            await db.LifecycleRuns.IgnoreQueryFilters().Where(r => r.Id == run.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.UpdatedAt, now - silent).SetProperty(r => r.CreatedAt, now - age).SetProperty(r => r.Results, results));
        }

        await OpenRunAsync(cut, TimeSpan.FromHours(2), TimeSpan.FromHours(2), "[]");
        await OpenRunAsync(half, TimeSpan.FromHours(2), TimeSpan.FromHours(2), """[{"type":"DISABLE_ACCOUNT","status":"DONE"}]""");
        await OpenRunAsync(running, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5), "[]");
        await OpenRunAsync(old, TimeSpan.FromDays(30), TimeSpan.FromDays(30), "[]");
        db.ChangeTracker.Clear();
        await sp.GetRequiredService<LifecycleWorkflows>().RunDueAsync(default);

        db.ChangeTracker.Clear();
        var runs = await db.LifecycleRuns.IgnoreQueryFilters().AsNoTracking().Where(r => r.WorkflowId == workflow.Id).ToDictionaryAsync(r => r.UserId);
        var status = await db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenant.Id).ToDictionaryAsync(u => u.Id, u => u.Status);
        runs[cut].Status.Should().Be("COMPLETED");
        status[cut].Should().Be(UserStatus.Disabled, "a leaver is switched off although the first attempt was cut short");
        runs[half].Status.Should().Be("COMPLETED");
        JsonDocument.Parse(runs[half].Results).RootElement.GetArrayLength().Should().Be(2);
        status[half].Should().Be(UserStatus.Active, "a finished step is not repeated: somebody turned the account on again since");
        runs[running].Status.Should().Be("RUNNING", "another node may still be at it");
        runs[old].Status.Should().Be("RUNNING");
        status[old].Should().Be(UserStatus.Active, "nothing from weeks ago happens suddenly");
    }

    [Fact]
    public async Task One_review_that_cannot_be_carried_out_does_not_stop_the_others()
    {
        await using var scope = stack.WebScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<BlueIdDbContext>();
        var user = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(u => u.UserPrincipalName == "admin@acme.test");
        AccessReview Ended(int days) => new()
        {
            TenantId = user.TenantId, Name = "Isolation " + Guid.NewGuid().ToString("N"), Kind = AccessReviewRules.GroupMembers, Reviewers = "SELECTED", EndsAt = DateTimeOffset.UtcNow.AddDays(-days),
        };
        // A group review without its group: something no code expects. It is the oldest, so it comes first.
        var (broken, fine) = (Ended(900), Ended(899));
        db.AccessReviews.AddRange(broken, fine);
        db.AccessReviewItems.Add(new AccessReviewItem { TenantId = user.TenantId, ReviewId = broken.Id, UserId = user.Id, Decision = "DENY" });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        try
        {
            await sp.GetRequiredService<IDirectoryWriter>().RunDueAccessReviewsAsync(default);
            var applied = await db.AccessReviews.IgnoreQueryFilters().AsNoTracking().Where(r => r.Id == broken.Id || r.Id == fine.Id).ToDictionaryAsync(r => r.Id, r => r.AppliedAt);
            applied[fine.Id].Should().NotBeNull();
            applied[broken.Id].Should().BeNull("it is tried again");
        }
        finally
        {
            await db.AccessReviewItems.IgnoreQueryFilters().Where(i => i.ReviewId == broken.Id).ExecuteDeleteAsync();
            await db.AccessReviews.IgnoreQueryFilters().Where(r => r.Id == broken.Id || r.Id == fine.Id).ExecuteDeleteAsync();
        }
    }

    [Fact]
    public void A_timeout_never_ends_a_background_loop()
    {
        // BUG-174: "is not OperationCanceledException" alone lets a timeout out of ExecuteAsync, and .NET then stops the whole host.
        var src = Path.Combine(StackFixture.RepoRoot(), "src");
        var sources = System.IO.Directory.GetDirectories(src).SelectMany(p => System.IO.Directory.GetFiles(p, "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)).ToList();
        sources.Should().NotBeEmpty();
        sources.Where(f => File.ReadAllText(f).Contains("is not OperationCanceledException)", StringComparison.Ordinal)).Should().BeEmpty();
    }

    [Fact]
    public void Every_background_loop_says_how_it_goes()
    {
        // BUG-189: a loop that is not in the list could fail for ever without anybody seeing it.
        var loops = System.IO.Directory.GetFiles(Path.Combine(StackFixture.RepoRoot(), "src", "BlueID.Application"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) && !f.EndsWith("JobHealth.cs", StringComparison.Ordinal))
            .Select(File.ReadAllText).Where(s => s.Contains(": BackgroundService", StringComparison.Ordinal)).ToList();
        string[] Said(string call) => [.. loops.SelectMany(s => System.Text.RegularExpressions.Regex.Matches(s, "JobHealth\\." + call + "\\(\"([A-Z_]+)\"").Select(m => m.Groups[1].Value))];
        loops.Should().HaveCount(BlueID.Application.Monitoring.JobHealth.Names.Count);
        Said("Ran").Should().BeEquivalentTo(BlueID.Application.Monitoring.JobHealth.Names);
        Said("Failed").Should().BeEquivalentTo(BlueID.Application.Monitoring.JobHealth.Names);
    }

    /// <summary>A mail server for one address; other tests' messages, should any be due, are left alone by failing them.</summary>
    private sealed class Server(string address, Func<CancellationToken, Task>? onFirst = null, Func<CancellationToken, Task>? onSecond = null) : IMailTransport
    {
        private int _seen;
        public int Received { get; private set; }

        public async Task SendAsync(OutgoingMail mail, CancellationToken ct)
        {
            if (mail.To != address)
            {
                throw new InvalidOperationException("not for this test");
            }

            _seen++;
            await ((_seen == 1 ? onFirst : _seen == 2 ? onSecond : null)?.Invoke(ct) ?? Task.CompletedTask);
            Received++;
        }
    }

    /// <summary>Lives a day ahead: its messages are not due yet for the stack's own sender.</summary>
    private sealed class Tomorrow : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow.AddDays(1);
    }

    private MailSender Sender(IMailTransport transport, TimeSpan? timeout = null) =>
        new(stack.Web.Services.GetRequiredService<IServiceScopeFactory>(), transport, stack.Web.Services.GetRequiredService<MasterKey>(), new Tomorrow(),
            NullLogger<MailSender>.Instance, timeout);

    private async Task<(List<long> Ids, string Address)> QueueAsync(int count)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var address = Guid.NewGuid().ToString("N") + "@background.test";
        var tenant = await db.Tenants.IgnoreQueryFilters().Where(t => t.Type == TenantType.Platform).Select(t => t.Id).FirstAsync();
        var content = scope.ServiceProvider.GetRequiredService<MasterKey>().Encrypt(MailQueue.Purpose, JsonSerializer.SerializeToUtf8Bytes(new { Subject = "s", Body = "b" }));
        var rows = Enumerable.Range(0, count).Select(_ => new MailMessage
        {
            TenantId = tenant, Template = "security_password_changed", ToAddress = address, Content = content, Status = MailStatus.Pending,
            NextAttemptAt = DateTimeOffset.UtcNow.AddHours(12), CreatedAt = DateTimeOffset.UtcNow,
        }).ToList();
        foreach (var r in rows)
        {
            db.MailMessages.Add(r);
            await db.SaveChangesAsync();
        }

        return (rows.Select(r => r.Id).ToList(), address);
    }

    private async Task<List<MailMessage>> RowsAsync(List<long> ids)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.AsNoTracking().Where(m => ids.Contains(m.Id)).OrderBy(m => m.Id).ToListAsync();
    }

    private async Task RemoveAsync(List<long> ids)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.Where(m => ids.Contains(m.Id)).ExecuteDeleteAsync();
    }
}
