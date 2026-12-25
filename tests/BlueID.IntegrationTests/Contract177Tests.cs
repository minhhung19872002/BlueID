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

/// <summary>Contract 1.77 (docs/05 13.50, docs/00 D159, BUG-196): changes made to the audit log behind BlueID's back are found and told.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract177Tests(StackFixture stack)
{
    [Fact]
    public async Task A_changed_row_and_a_cut_tail_are_reported_until_an_operator_acknowledges_them()
    {
        const string upn = "audit-ops@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = Db(scope);
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
            var op = await w.CreateUserAsync(platform.Id, new NewUser(upn, "Chain Operator", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
        }

        var ops = await stack.CookieOfAsync(upn);
        await WalkAsync();
        var well = await HealthAsync(ops);
        well.GetProperty("state").GetString().Should().Be("OK", well.ToString());
        well.GetProperty("rows").GetInt64().Should().BeGreaterThan(0);
        (await stack.Web.Services.GetRequiredService<AuditChainMonitor>().RunOnceAsync(default)).Should().BeFalse("once a day is enough");

        // Somebody edits a row in the database.
        long edited;
        string action;
        await using (var scope = stack.WebScope())
        {
            var row = await Db(scope).AuditLogs.OrderBy(a => a.Id).Skip(1).Select(a => new { a.Id, a.Action }).FirstAsync();
            (edited, action) = (row.Id, row.Action);
            await SetActionAsync(edited, "forged");
        }

        try
        {
            await WalkAsync();
            Broken(await HealthAsync(ops)).Should().Equal(edited);
            await WalkAsync();
        }
        finally
        {
            await SetActionAsync(edited, action);
        }

        (await stack.MailToAsync(upn)).Count(m => m.Body.Contains($"hash chain: {edited}.", StringComparison.Ordinal)).Should().Be(1, "told once, not at every walk");
        await WalkAsync();
        Broken(await HealthAsync(ops)).Should().Equal([edited], "that it was changed matters, also after it was put back");

        // Rows cut off at the end leave a chain that fits together.
        AuditLog tail;
        await using (var scope = stack.WebScope())
        {
            var db = Db(scope);
            tail = await db.AuditLogs.AsNoTracking().OrderByDescending(a => a.Id).FirstAsync();
            await db.AuditChainChecks.ExecuteUpdateAsync(s => s.SetProperty(c => c.LastId, tail.Id + 1_000_000).SetProperty(c => c.LastHash, new byte[] { 1 }));
        }

        await WalkAsync();
        Broken(await HealthAsync(ops)).Should().Equal(edited, tail.Id + 1_000_000);

        // Only what is reported can be acknowledged; the audit log keeps who did it.
        (await AcknowledgeAsync(ops, tail.Id + 5)).Status.Should().Be(HttpStatusCode.BadRequest);
        (await AcknowledgeAsync(ops)).Status.Should().Be(HttpStatusCode.BadRequest);
        var (status, body) = await AcknowledgeAsync(ops, edited, tail.Id + 1_000_000);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("state").GetString().Should().Be("OK");
        await WalkAsync();
        (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("OK");
        await using (var scope = stack.WebScope())
        {
            (await Db(scope).AuditLogs.AnyAsync(a => a.Action == "platform.audit_breaks_acknowledged" && a.ActorId != null)).Should().BeTrue();
        }
    }

    [Fact]
    public async Task Only_platform_operators_read_and_acknowledge()
    {
        var acme = await stack.CookieOfAsync("admin@acme.test");
        (await stack.ApiAsync(acme, HttpMethod.Get, "/admin/v1/platform/audit-health")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await AcknowledgeAsync(acme, 1)).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    private static BlueIdDbContext Db(AsyncServiceScope scope) => scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();

    private static long[] Broken(JsonElement health)
    {
        health.GetProperty("state").GetString().Should().Be("BROKEN", health.ToString());
        return [.. health.GetProperty("broken").EnumerateArray().Select(x => x.GetInt64())];
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> AcknowledgeAsync(string cookie, params long[] rows) =>
        stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/platform/audit-health/acknowledge", new { rows });

    private async Task SetActionAsync(long id, string action)
    {
        await using var scope = stack.WebScope();
        (await Db(scope).AuditLogs.Where(a => a.Id == id).ExecuteUpdateAsync(s => s.SetProperty(a => a.Action, action))).Should().Be(1);
    }

    /// <summary>Two days pass, then a worker looks.</summary>
    private async Task WalkAsync()
    {
        await using var scope = stack.WebScope();
        var past = DateTimeOffset.UtcNow.AddDays(-2);
        await Db(scope).AuditChainChecks.ExecuteUpdateAsync(s => s.SetProperty(c => c.ClaimedAt, past).SetProperty(c => c.CheckedAt, past));
        (await stack.Web.Services.GetRequiredService<AuditChainMonitor>().RunOnceAsync(default)).Should().BeTrue();
    }

    private async Task<JsonElement> HealthAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/audit-health");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data");
    }
}
