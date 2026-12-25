using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Monitoring;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.74 (docs/05 13.47, docs/00 D156, BUG-189): operators see when background work stops or keeps failing.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract174Tests(StackFixture stack)
{
    [Fact]
    public async Task Operators_see_a_worker_that_stopped_and_a_loop_that_never_succeeds()
    {
        var ops = await OperatorAsync();
        var heartbeat = stack.Web.Services.GetRequiredService<JobHeartbeat>();
        try
        {
            await heartbeat.RunOnceAsync(default);
            var well = await HealthAsync(ops);
            well.GetProperty("state").GetString().Should().Be("OK");
            well.GetProperty("lastSeenAt").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(30));
            well.GetProperty("jobs").EnumerateArray().Select(j => j.GetProperty("name").GetString()).Should().BeEquivalentTo(JobHealth.Names);
            Job(well, "MAIL").GetProperty("lastOkAt").ValueKind.Should().Be(JsonValueKind.String, "the host's own mail loop runs");

            // The worker died ten minutes ago with nothing waiting anywhere.
            await SetAsync(JobHealth.Process, started: 60, ok: 10);
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("STOPPED");
            await heartbeat.RunOnceAsync(default);
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("OK", "it runs again");

            // One loop has not succeeded for four hours, in a process that runs longer than that.
            JobHealth.Failed("GROUP_EXPIRY", new InvalidOperationException("mentions somebody@acme.test"));
            await heartbeat.RunOnceAsync(default);
            await SetAsync("GROUP_EXPIRY", started: 300, ok: 240);
            var failing = await HealthAsync(ops);
            failing.GetProperty("state").GetString().Should().Be("FAILING");
            var job = Job(failing, "GROUP_EXPIRY");
            job.GetProperty("late").GetBoolean().Should().BeTrue();
            job.GetProperty("lastError").GetString().Should().Be("InvalidOperationException", "the message may name people");
            failing.GetProperty("jobs").EnumerateArray().Count(j => j.GetProperty("late").GetBoolean()).Should().Be(1);

            // The worker was away for a day and has just started: its loops get their time.
            await SetAsync("GROUP_EXPIRY", started: 5, ok: 1440);
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("OK");
        }
        finally
        {
            JobHealth.Ran("GROUP_EXPIRY");
            await heartbeat.RunOnceAsync(default);
        }
    }

    [Fact]
    public async Task Only_platform_operators_read_it() =>
        (await stack.ApiAsync(await stack.CookieOfAsync("admin@acme.test"), HttpMethod.Get, "/admin/v1/platform/background-health")).Status.Should().Be(HttpStatusCode.Forbidden);

    private static JsonElement Job(JsonElement health, string name) => health.GetProperty("jobs").EnumerateArray().Single(j => j.GetProperty("name").GetString() == name);

    private async Task<JsonElement> HealthAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/background-health");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data");
    }

    private async Task SetAsync(string name, int started, int ok)
    {
        await using var scope = stack.WebScope();
        var now = DateTimeOffset.UtcNow;
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().BackgroundJobs.Where(j => j.Name == name)
            .ExecuteUpdateAsync(s => s.SetProperty(j => j.StartedAt, now.AddMinutes(-started)).SetProperty(j => j.LastOkAt, now.AddMinutes(-ok)))).Should().Be(1);
    }

    private async Task<string> OperatorAsync()
    {
        const string upn = "work-ops@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
            var op = await w.CreateUserAsync(platform.Id, new NewUser(upn, "Background Operator", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
        }

        return await stack.CookieOfAsync(upn);
    }
}
