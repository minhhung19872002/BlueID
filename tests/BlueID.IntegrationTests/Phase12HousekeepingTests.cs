using BlueID.Application.Directory;
using BlueID.Application.Features.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Regression review (2026-11-30, BUG-119 c, d): the purge job and the lockout housekeeping.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12HousekeepingTests(StackFixture stack)
{
    [Fact]
    public async Task A_person_waiting_for_an_application_does_not_hold_up_the_purge_of_others()
    {
        var slug = "purge" + Guid.NewGuid().ToString("N")[..6];
        Guid waiting, ready;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var t = await w.CreateTenantAsync("Purge order", slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, slug + ".test", true, true, Actor.System, default);
            var app = await w.SaveSamlApplicationAsync(t.Id, null, "Down app", "https://down." + slug + ".example", "https://down." + slug + ".example/acs",
                SamlNameIdFormat.Email, "[]", true, true, Actor.System, default);
            var provisioning = new OutboundProvisioning { TenantId = t.Id, AppId = app.Id, TargetUrl = "https://down." + slug + ".example/scim", TokenCiphertext = [1], Enabled = true };
            db.OutboundProvisionings.Add(provisioning);
            waiting = (await w.CreateUserAsync(t.Id, new NewUser("waiting@" + slug + ".test", "Waiting"), Actor.System, default)).Id;
            ready = (await w.CreateUserAsync(t.Id, new NewUser("ready@" + slug + ".test", "Ready"), Actor.System, default)).Id;
            await db.SaveChangesAsync();
            db.ProvisionedObjects.Add(new ProvisionedObject { TenantId = t.Id, ProvisioningId = provisioning.Id, UserId = waiting, RemoteId = "r-1", Hash = "h" });
            await db.SaveChangesAsync();
            await w.DeleteUserAsync(t.Id, waiting, Actor.System, default);
            await w.DeleteUserAsync(t.Id, ready, Actor.System, default);
            // Past the restore window.
            await db.Users.IgnoreQueryFilters().Where(u => u.Id == waiting || u.Id == ready)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.DeletedRestoreUntil, DateTimeOffset.UtcNow.AddDays(-1)));
        }

        await stack.Web.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<DeletedUserPurger>().Single().RunOnceAsync(default);
        await using var check = stack.WebScope();
        var db2 = check.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        (await db2.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == ready)).Should().BeFalse("purged");
        (await db2.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == waiting)).Should().BeTrue("still active at the application: waits for its run");
    }

    [Fact]
    public async Task Idle_guessing_counters_are_cleared_by_the_housekeeping()
    {
        var key = "ap:n:housekeeping-" + Guid.NewGuid().ToString("N");
        var busy = "ap:n:busy-" + Guid.NewGuid().ToString("N");
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO auth.lockouts (key, tenant_id, failures, until, updated_at) VALUES
                    ({key}, {Guid.Empty}, 3, NULL, {DateTimeOffset.UtcNow.AddDays(-2)}),
                    ({busy}, {Guid.Empty}, 9, {DateTimeOffset.UtcNow.AddMinutes(10)}, {DateTimeOffset.UtcNow.AddDays(-2)})
                """);
            await KeyRingRefresher.HousekeepingAsync(scope.ServiceProvider, default);
            // BUG-119 d: idle counters go; one still locking something stays.
            (await db.Lockouts.IgnoreQueryFilters().AnyAsync(l => l.Key == key)).Should().BeFalse();
            (await db.Lockouts.IgnoreQueryFilters().AnyAsync(l => l.Key == busy)).Should().BeTrue();
        }
    }

    /// <summary>BUG-180 (docs/00 D149): what nobody can use any more goes — it holds addresses and names — and what is still needed stays.</summary>
    [Fact]
    public async Task Old_events_changes_mail_and_mailed_links_are_forgotten_and_delta_still_works()
    {
        var slug = "old" + Guid.NewGuid().ToString("N")[..8];
        var long_ago = DateTimeOffset.UtcNow.AddDays(-61);
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var q = scope.ServiceProvider.GetRequiredService<DirectoryQueries>();
        var t = (await w.CreateTenantAsync("Old rows", slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
        await w.AddDomainAsync(t, slug + ".test", true, true, Actor.System, default);
        var person = (await w.CreateUserAsync(t, new NewUser("old@" + slug + ".test", "Old"), Actor.System, default)).Id;
        await w.SetTenantSuspendedAsync(t, true, "deletion_scheduled", Actor.System, default);

        await db.ChangeLog.IgnoreQueryFilters().Where(c => c.TenantId == t).ExecuteUpdateAsync(c => c.SetProperty(x => x.OccurredAt, long_ago));
        await db.Outbox.IgnoreQueryFilters().Where(o => o.TenantId == t).ExecuteUpdateAsync(o => o.SetProperty(x => x.CreatedAt, long_ago));
        await db.EventDeliveries.Where(d => d.TenantId == t).ExecuteUpdateAsync(d => d.SetProperty(x => x.CreatedAt, long_ago));

        MailMessage Mail(MailStatus status, int days) => new()
        {
            TenantId = t, Template = "t", ToAddress = "outsider@" + slug + ".example", Status = status, CreatedAt = DateTimeOffset.UtcNow.AddDays(-days),
            // Not due while the test runs: the sender leaves the waiting one alone.
            NextAttemptAt = DateTimeOffset.UtcNow.AddDays(1),
        };
        MailMessage oldFailed = Mail(MailStatus.Failed, 31), oldSent = Mail(MailStatus.Sent, 31), oldWaiting = Mail(MailStatus.Pending, 31), fresh = Mail(MailStatus.Failed, 29),
            lastSent = Mail(MailStatus.Sent, 31);
        db.MailMessages.AddRange(oldFailed, oldSent, oldWaiting, fresh);
        await db.SaveChangesAsync();
        db.MailMessages.Add(lastSent);
        SignUpRequest SignUp(int days) => new() { TenantId = t, Email = "outsider" + days + "@" + slug + ".example", TokenHash = Guid.NewGuid().ToByteArray(), ExpiresAt = DateTimeOffset.UtcNow.AddDays(-days) };
        db.SignUpRequests.AddRange(SignUp(31), SignUp(29));
        await db.SaveChangesAsync();

        var before = await q.DeltaAsync(t, "users", null, null, 100, default);
        await KeyRingRefresher.HousekeepingAsync(scope.ServiceProvider, default);

        (await db.ChangeLog.IgnoreQueryFilters().CountAsync(c => c.TenantId == t)).Should().Be(0);
        (await db.EventDeliveries.CountAsync(d => d.TenantId == t)).Should().Be(0);
        (await db.Outbox.IgnoreQueryFilters().Where(o => o.TenantId == t).Select(o => o.SubjectType).Distinct().ToListAsync()).Should().Equal("tenant");
        var mail = await db.MailMessages.Where(m => m.TenantId == t).Select(m => m.Id).ToListAsync();
        mail.Should().Contain([oldWaiting.Id, fresh.Id]).And.NotContain([oldFailed.Id, oldSent.Id]);
        (await db.SignUpRequests.IgnoreQueryFilters().Where(r => r.TenantId == t).Select(r => r.Email).ToListAsync()).Should().Equal("outsider29@" + slug + ".example");
        db.ChangeTracker.Clear();

        // A token from before the clean-up, and one from a round over an empty change log, see exactly what changed since.
        var quiet = await q.DeltaAsync(t, "users", before.DeltaToken, null, 100, default);
        quiet.Items.Should().BeEmpty();
        await w.UpdateUserAsync(t, person, new UserPatch { DisplayName = "Renamed" }, Actor.System, default);
        (await q.DeltaAsync(t, "users", quiet.DeltaToken, null, 100, default)).Items.Should().ContainSingle();
        var other = (await w.CreateUserAsync(t, new NewUser("new@" + slug + ".test", "New"), Actor.System, default)).Id;
        (await q.DeltaAsync(t, "users", before.DeltaToken, null, 100, default)).Items.Select(i => i.GetProperty("id").GetGuid()).Should().BeEquivalentTo([person, other]);
        await db.MailMessages.Where(m => m.TenantId == t).ExecuteDeleteAsync();
    }

    /// <summary>BUG-181 (docs/00 D150): after a restore new events are above every number products saw, and a delta token from the lost time starts again.</summary>
    [Fact]
    public async Task After_a_restore_no_event_is_skipped_and_a_delta_token_from_the_lost_time_is_refused()
    {
        var slug = "rst" + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var q = scope.ServiceProvider.GetRequiredService<DirectoryQueries>();
        var t = (await w.CreateTenantAsync("Restored", slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
        await w.AddDomainAsync(t, slug + ".test", true, true, Actor.System, default);
        var person = (await w.CreateUserAsync(t, new NewUser("p@" + slug + ".test", "Person"), Actor.System, default)).Id;
        var kept = (await q.DeltaAsync(t, "users", null, null, 100, default)).DeltaToken;
        var backedUp = await db.TenantSequences.Where(s => s.TenantId == t).Select(s => s.LastSeq).SingleAsync();

        // Seen by a product after the backup, then lost.
        await w.UpdateUserAsync(t, person, new UserPatch { DisplayName = "Lost" }, Actor.System, default);
        var lost = (await q.DeltaAsync(t, "users", null, null, 100, default)).DeltaToken;
        var seen = await db.Outbox.IgnoreQueryFilters().Where(o => o.SubjectId == person).MaxAsync(o => o.SubjectSeq);

        // The backup's numbers, then what restore.sh runs; the transaction keeps the shared database as it was.
        await using var tx = await db.Database.BeginTransactionAsync();
        await db.ChangeLog.IgnoreQueryFilters().Where(c => c.TenantId == t && c.ChangeSeq > backedUp).ExecuteDeleteAsync();
        await db.TenantSequences.Where(s => s.TenantId == t).ExecuteUpdateAsync(s => s.SetProperty(x => x.LastSeq, backedUp));
        await db.Outbox.IgnoreQueryFilters().Where(o => o.SubjectId == person).ExecuteDeleteAsync();
        await db.Database.ExecuteSqlAsync($"DELETE FROM events.subject_sequences WHERE subject_id = {person}");
        await db.Database.ExecuteSqlRawAsync(await File.ReadAllTextAsync(Path.Combine(StackFixture.RepoRoot(), "scripts", "ops", "after-restore.sql")));
        db.ChangeTracker.Clear();

        var gone = await ((Func<Task>)(() => q.DeltaAsync(t, "users", lost, null, 100, default))).Should().ThrowAsync<BlueID.Application.Common.AppException>();
        gone.Which.Code.Should().Be("delta_token_expired");
        var quiet = await q.DeltaAsync(t, "users", kept, null, 100, default);
        quiet.Items.Should().BeEmpty("nothing changed in the backup after this token");
        await w.UpdateUserAsync(t, person, new UserPatch { DisplayName = "After" }, Actor.System, default);
        (await db.Outbox.IgnoreQueryFilters().Where(o => o.SubjectId == person).Select(o => o.SubjectSeq).ToListAsync()).Should().NotBeEmpty().And.OnlyContain(n => n > seen);
        (await q.DeltaAsync(t, "users", kept, null, 100, default)).Items.Should().ContainSingle();
        (await q.DeltaAsync(t, "users", quiet.DeltaToken, null, 100, default)).Items.Should().ContainSingle();
        await tx.RollbackAsync();
    }
}
