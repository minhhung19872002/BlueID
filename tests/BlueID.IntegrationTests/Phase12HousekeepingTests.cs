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
}
