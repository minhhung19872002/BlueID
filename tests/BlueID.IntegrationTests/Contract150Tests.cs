using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.50 (docs/05 8.7, 13.24; docs/00 D128), B-41 of BlueAdmin: subscription changes scheduled for later.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract150Tests(StackFixture stack)
{
    private const string Standard = "mail.standard";
    private const string Premium = "mail.premium";

    [Fact]
    public async Task An_operator_schedules_changes_the_organisation_sees_them_and_only_operators_make_or_withdraw_them()
    {
        var w = await WorldAsync(seats: 5, validTo: DateTimeOffset.UtcNow.AddDays(100));
        var seats = await ScheduleAsync(w, new { effectiveAt = Days(10), seats = 9 });
        seats.Status.Should().Be(HttpStatusCode.Created, seats.Body.ToString());
        var sku = await ScheduleAsync(w, new { effectiveAt = Days(20), toSku = Premium });
        sku.Status.Should().Be(HttpStatusCode.Created, sku.Body.ToString());

        var changes = await ChangesAsync(w, Standard);
        changes.Select(c => c.GetProperty("kind").GetString()).Should().Equal("SEATS", "SKU", "END");
        changes[0].GetProperty("seats").GetInt32().Should().Be(9);
        changes[1].GetProperty("toSku").GetString().Should().Be(Premium);
        changes[1].GetProperty("seats").ValueKind.Should().Be(JsonValueKind.Null);
        changes[2].GetProperty("id").ValueKind.Should().Be(JsonValueKind.Null, "the end is the subscription's validTo");
        changes.Should().OnlyContain(c => c.GetProperty("status").GetString() == "PENDING");

        Code(await ScheduleAsync(w, new { effectiveAt = Days(10), seats = 7 }, at: changes[0].GetProperty("effectiveAt").GetDateTimeOffset())).Should().Be("subscription_change_exists");
        Code(await ScheduleAsync(w, new { effectiveAt = Days(-1), seats = 7 })).Should().Be("subscription_change_date_invalid");
        Code(await ScheduleAsync(w, new { effectiveAt = Days(101), seats = 7 })).Should().Be("subscription_change_after_end");
        Code(await ScheduleAsync(w, new { effectiveAt = Days(3) })).Should().Be("subscription_change_empty");
        Code(await ScheduleAsync(w, new { effectiveAt = Days(3), toSku = "chat.standard" })).Should().Be("subscription_change_sku_invalid", "another product is another subscription");
        Code(await ScheduleAsync(w, new { effectiveAt = Days(3), toSku = Standard })).Should().Be("subscription_change_sku_invalid");
        Code(await stack.ApiAsync(w.Operator, HttpMethod.Post, $"/admin/v1/platform/tenants/{w.Tenant}/subscriptions/{Premium}/changes", new { effectiveAt = Days(3), seats = 1 }))
            .Should().Be("subscription_not_found");

        // The organisation's own administrator sees them but neither schedules nor withdraws.
        (await stack.ApiAsync(w.Admin, HttpMethod.Post, $"/admin/v1/platform/tenants/{w.Tenant}/subscriptions/{Standard}/changes", new { effectiveAt = Days(3), seats = 900 }))
            .Status.Should().Be(HttpStatusCode.Forbidden);
        var id = changes[0].GetProperty("id").GetGuid();
        (await stack.ApiAsync(w.Admin, HttpMethod.Delete, $"/admin/v1/platform/tenants/{w.Tenant}/subscription-changes/{id}")).Status.Should().Be(HttpStatusCode.Forbidden);

        (await CancelAsync(w, id)).Status.Should().Be(HttpStatusCode.OK);
        Code(await CancelAsync(w, id)).Should().Be("subscription_change_settled");
        (await ChangesAsync(w, Standard)).Select(c => c.GetProperty("kind").GetString()).Should().Equal("SKU", "END");
    }

    [Fact]
    public async Task Due_changes_are_made_once_and_the_other_licence_takes_everything_along()
    {
        var w = await WorldAsync(seats: 3, validTo: null);
        var (direct, viaGroup, waiting) = (w.People[0], w.People[1], w.People[2]);
        await WriterAsync(async x =>
        {
            await x.AssignLicenseAsync(w.Tenant, direct, null, Standard, Actor.System, default);
            var g = await x.CreateGroupAsync(w.Tenant, new NewGroup("Mail people"), Actor.System, default);
            await x.AddMemberAsync(w.Tenant, g.Id, viaGroup, null, Actor.System, default);
            await x.AssignLicenseAsync(w.Tenant, null, g.Id, Standard, Actor.System, default);
            await x.RequestLicenseAsync(w.Tenant, waiting, Standard, "Please", Actor.System, default);
            await x.SetLicenseAutoClaimPolicyAsync(w.Tenant, true, [Standard], Actor.System, default);
            await x.SaveLifecycleWorkflowAsync(w.Tenant, null, new LifecycleWorkflowInput("Joiners", null, "JOINER", false, 0, null,
                [new LifecycleTask("ASSIGN_LICENSES", Skus: [Standard])]), Actor.System, default);
            return true;
        });
        await ScheduleAsync(w, new { effectiveAt = Days(1), seats = 6 });
        await ScheduleAsync(w, new { effectiveAt = Days(2), toSku = Premium });
        await ScheduleAsync(w, new { effectiveAt = Days(300), seats = 8 });
        await BecomeDueAsync(w.Tenant, Days(3));

        // Several nodes at the same moment.
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => stack.Web.Services.GetRequiredService<SubscriptionMonitor>().RunOnceAsync(default)));

        var subscriptions = await SubscriptionsAsync(w);
        subscriptions.Select(s => s.GetProperty("sku").GetString()).Should().Equal(Premium);
        subscriptions[0].GetProperty("seats").GetInt32().Should().Be(6, "the earlier change came first");
        subscriptions[0].GetProperty("used").GetInt32().Should().Be(2);
        var left = subscriptions[0].GetProperty("scheduledChanges").EnumerateArray().Single();
        left.GetProperty("seats").GetInt32().Should().Be(8, "a later change goes along with the subscription");

        await using var scope = stack.WebScope();
        var effective = await scope.ServiceProvider.GetRequiredService<Licensing>().EffectiveAsync([direct, viaGroup], default);
        effective[direct].Should().Equal(Premium);
        effective[viaGroup].Should().Equal(Premium);
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        (await db.LicenseRequests.IgnoreQueryFilters().SingleAsync(r => r.UserId == waiting)).ProductSku.Should().Be(Premium);
        (await db.LicenseAutoClaimPolicies.IgnoreQueryFilters().SingleAsync(p => p.TenantId == w.Tenant)).Skus.Should().Equal(Premium);
        LifecycleTasks.Read((await db.LifecycleWorkflows.IgnoreQueryFilters().SingleAsync(x => x.TenantId == w.Tenant)).Tasks).Single().Skus.Should().Equal(Premium);
        var applied = await db.AuditLogs.IgnoreQueryFilters().CountAsync(a => a.TenantId == w.Tenant && a.Action == "license.subscription_change_applied");
        applied.Should().Be(2, "each change is made once");
        // The products hear it: the old licence ends, the new one lives, and each holder swaps one for the other.
        var events = await db.Outbox.IgnoreQueryFilters().Where(e => e.TenantId == w.Tenant && (e.EventType == "tenant.subscription_changed" || e.EventType == "user.license_changed"))
            .Select(e => new { e.EventType, e.Payload }).ToListAsync();
        events.Count(e => e.EventType == "user.license_changed" && Json(e.Payload, "added") == Premium && Json(e.Payload, "removed") == Standard).Should().Be(2);
        events.Should().Contain(e => e.EventType == "tenant.subscription_changed" && Text(e.Payload, "sku") == Standard && Text(e.Payload, "live") == "False");
        events.Should().Contain(e => e.EventType == "tenant.subscription_changed" && Text(e.Payload, "sku") == Premium && Text(e.Payload, "live") == "True");
    }

    [Fact]
    public async Task A_change_that_would_take_a_licence_from_someone_is_not_made_and_the_administrators_hear_why()
    {
        var w = await WorldAsync(seats: 3, validTo: null);
        await WriterAsync(async x =>
        {
            foreach (var p in w.People)
            {
                await x.AssignLicenseAsync(w.Tenant, p, null, Standard, Actor.System, default);
            }

            return true;
        });
        await ScheduleAsync(w, new { effectiveAt = Days(1), toSku = Premium, seats = 2 });
        await BecomeDueAsync(w.Tenant, Days(2));
        var monitor = stack.Web.Services.GetRequiredService<SubscriptionMonitor>();
        await monitor.RunOnceAsync(default);
        await monitor.RunOnceAsync(default);

        var subscription = (await SubscriptionsAsync(w)).Single();
        subscription.GetProperty("sku").GetString().Should().Be(Standard);
        subscription.GetProperty("seats").GetInt32().Should().Be(3);
        subscription.GetProperty("used").GetInt32().Should().Be(3, "every assignment is as it was");
        var failed = subscription.GetProperty("scheduledChanges").EnumerateArray().Single();
        failed.GetProperty("status").GetString().Should().Be("FAILED");
        failed.GetProperty("failureCode").GetString().Should().Be("license_seats_in_use");
        // The host's own monitor may have made the change a moment ago and still be writing the mail.
        for (var i = 0; i < 50 && !(await stack.MailToAsync(w.AdminUpn)).Any(m => m.Subject.Contains("did not take effect", StringComparison.Ordinal)); i++)
        {
            await Task.Delay(200);
        }

        (await stack.MailToAsync(w.AdminUpn)).Where(m => m.Subject.Contains("did not take effect", StringComparison.Ordinal)).Should().ContainSingle()
            .Which.Body.Should().Contain("More people use this licence");

        (await CancelAsync(w, failed.GetProperty("id").GetGuid())).Status.Should().Be(HttpStatusCode.OK);
        (await ChangesAsync(w, Standard)).Should().BeEmpty();
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------------------------

    private sealed record World(Guid Tenant, string Operator, string Admin, string AdminUpn, List<Guid> People);

    private async Task<World> WorldAsync(int seats, DateTimeOffset? validTo)
    {
        var slug = "c150-" + Guid.NewGuid().ToString("N")[..8];
        var upn = "chief@" + slug + ".test";
        var (tenant, people) = await WriterAsync(async w =>
        {
            var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(t, slug + ".test", true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t, new NewUser(upn, "Chief " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
            await w.SetSubscriptionAsync(t, Standard, seats, validTo, Actor.System, default);
            var ids = new List<Guid>();
            foreach (var name in new[] { "one", "two", "three" })
            {
                ids.Add((await w.CreateUserAsync(t, new NewUser(name + "@" + slug + ".test", "Person " + name), Actor.System, default)).Id);
            }

            return (t, ids);
        });
        var (op, _) = await Phase12TenantAdminTests.OperatorAsync(stack);
        return new World(tenant, op, await stack.CookieOfAsync(upn), upn, people);
    }

    private static DateTimeOffset Days(int days) => DateTimeOffset.UtcNow.AddDays(days);

    private Task<(HttpStatusCode Status, JsonElement Body)> ScheduleAsync(World w, object change, DateTimeOffset? at = null) =>
        stack.ApiAsync(w.Operator, HttpMethod.Post, $"/admin/v1/platform/tenants/{w.Tenant}/subscriptions/{Standard}/changes", at is { } same ? new { effectiveAt = same, seats = 1 } : change);

    private Task<(HttpStatusCode Status, JsonElement Body)> CancelAsync(World w, Guid id) =>
        stack.ApiAsync(w.Operator, HttpMethod.Delete, $"/admin/v1/platform/tenants/{w.Tenant}/subscription-changes/{id}");

    private async Task<List<JsonElement>> SubscriptionsAsync(World w)
    {
        var (status, body) = await stack.ApiAsync(w.Admin, HttpMethod.Get, "/admin/v1/subscriptions");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return [.. body.GetProperty("data").EnumerateArray()];
    }

    private async Task<List<JsonElement>> ChangesAsync(World w, string sku) =>
        [.. (await SubscriptionsAsync(w)).Single(s => s.GetProperty("sku").GetString() == sku).GetProperty("scheduledChanges").EnumerateArray()];

    /// <summary>Time passes: what is scheduled before <paramref name="until"/> is due now, in the same order.</summary>
    private async Task BecomeDueAsync(Guid tenant, DateTimeOffset until)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().SubscriptionChanges.IgnoreQueryFilters()
            .Where(c => c.TenantId == tenant && c.EffectiveAt < until).ExecuteUpdateAsync(c => c.SetProperty(x => x.EffectiveAt, x => x.EffectiveAt.AddDays(-5)));
    }

    private static string? Text(string payload, string name) =>
        JsonDocument.Parse(payload).RootElement.TryGetProperty(name, out var v) ? v.ToString() : null;

    private static string? Json(string payload, string list) =>
        JsonDocument.Parse(payload).RootElement.TryGetProperty(list, out var v) ? string.Join(",", v.EnumerateArray().Select(x => x.GetString())) : null;

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
