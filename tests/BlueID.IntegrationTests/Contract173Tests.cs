using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Monitoring;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Mail;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.73 (docs/00 D155, BUG-187): administrators hear when a connection of their organisation stops working, once per outage.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract173Tests(StackFixture stack)
{
    [Fact]
    public async Task An_agent_that_stops_calling_is_shown_and_mailed_once_until_it_calls_again()
    {
        var (tenant, admin, appAdmin) = await TenantAsync();
        var agent = await AgentAsync(tenant, passThrough: true, lastUsed: TimeSpan.FromMinutes(5), report: null);
        var cookie = await stack.CookieOfAsync(admin);

        await RunAsync();
        await PassTimeAsync(tenant);
        await RunAsync();
        (await ProblemsAsync(cookie)).Should().BeEmpty("it called five minutes ago");

        await SetAgentAsync(agent, TimeSpan.FromHours(1), null);
        await RunAsync();
        (await ProblemsAsync(cookie)).Should().BeEmpty("BlueID itself may just have started");
        await PassTimeAsync(tenant);
        // Two nodes at the same moment: one mail.
        await Task.WhenAll(RunAsync(), RunAsync());
        await RunAsync();
        var shown = (await ProblemsAsync(cookie)).Should().ContainSingle().Subject;
        (shown.GetProperty("kind").GetString(), shown.GetProperty("problem").GetString(), shown.GetProperty("name").GetString(), shown.GetProperty("id").GetGuid())
            .Should().Be(("AGENT", "SILENT", "Head office", agent));
        shown.GetProperty("since").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddHours(-1), TimeSpan.FromMinutes(2), "that is when it last called");
        var mail = (await MailsAsync(admin)).Should().ContainSingle().Subject;
        mail.Subject.Should().StartWith("1 connections of");
        mail.Body.Should().Contain("Head office: this BlueID Connect agent has not called since");
        (await MailsAsync(appAdmin)).Should().BeEmpty("application administrators cannot repair an agent");

        await SetAgentAsync(agent, TimeSpan.Zero, null);
        (await ProblemsAsync(cookie)).Should().BeEmpty("it works again, at once");
        await RunAsync();
        await SetAgentAsync(agent, TimeSpan.FromHours(1), null);
        await RunAsync();
        await PassTimeAsync(tenant);
        await RunAsync();
        (await MailsAsync(admin)).Should().HaveCount(2, "a new outage is told again");
    }

    [Theory]
    [InlineData(false, null, 26)]
    [InlineData(false, 300, 3)]
    [InlineData(false, 7200, 6)]
    [InlineData(true, 7200, 0.5)]
    public void How_long_an_agent_may_be_silent_follows_how_often_it_runs(bool passThrough, int? interval, double hours) =>
        ConnectionHealth.SilentAfter(passThrough, interval is { } s ? TimeSpan.FromSeconds(s) : null).Should().Be(TimeSpan.FromHours(hours));

    [Fact]
    public async Task Errors_that_stay_are_told_and_errors_that_heal_are_not()
    {
        var (tenant, admin, appAdmin) = await TenantAsync();
        var agent = await AgentAsync(tenant, passThrough: false, lastUsed: TimeSpan.Zero, report: """{"mode":"delta","intervalSeconds":300,"errors":["the run stopped: LdapException"]}""");
        Guid app;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var row = new SamlApplication { TenantId = tenant, Name = "Travel desk", EntityId = "urn:travel:" + tenant, AcsUrl = "https://travel.example/acs" };
            db.SamlApplications.Add(row);
            app = row.Id;
            db.OutboundProvisionings.Add(new OutboundProvisioning
            {
                TenantId = tenant, AppId = app, TargetUrl = "https://travel.example/scim/v2", TokenCiphertext = [1], LastRunAt = DateTimeOffset.UtcNow,
                LastReport = """{"assigned":3,"failed":1,"errors":["switch off: 500"]}""",
            });
            // Its header cannot be decrypted: the run stops before anything is sent.
            db.LogStreams.Add(new LogStream { TenantId = tenant, Name = "SIEM", TargetUrl = "https://siem.example/in", AuditLogs = true, HeaderName = "Authorization", HeaderValueCiphertext = [1, 2, 3] });
            await db.SaveChangesAsync();
        }

        await stack.Web.Services.GetRequiredService<LogStreamPusher>().RunOnceAsync(default);
        var cookie = await stack.CookieOfAsync(admin);
        await RunAsync();
        (await ProblemsAsync(cookie)).Should().BeEmpty("the next run may heal it");

        // The agent's error heals; the others stay.
        await SetAgentAsync(agent, TimeSpan.Zero, """{"mode":"delta","intervalSeconds":300,"errors":[]}""");
        await RunAsync();
        await PassTimeAsync(tenant);
        await RunAsync();
        (await ProblemsAsync(cookie)).Select(p => (p.GetProperty("kind").GetString(), p.GetProperty("name").GetString(), p.GetProperty("problem").GetString()))
            .Should().BeEquivalentTo([("APP_PROVISIONING", "Travel desk", "FAILING"), ("LOG_STREAM", "SIEM", "FAILING")]);
        (await MailsAsync(admin)).Should().ContainSingle("one mail names both").Which.Body.Should().Contain("Travel desk").And.Contain("SIEM").And.NotContain("Head office");
        (await MailsAsync(appAdmin)).Should().ContainSingle().Which.Body.Should().Contain("Travel desk").And.NotContain("SIEM");

        // Switched off on purpose: no longer a problem.
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            await db.OutboundProvisionings.IgnoreQueryFilters().Where(p => p.AppId == app).ExecuteUpdateAsync(s => s.SetProperty(p => p.Enabled, false));
            await db.LogStreams.IgnoreQueryFilters().Where(s => s.TenantId == tenant).ExecuteUpdateAsync(s => s.SetProperty(x => x.Enabled, false));
        }

        (await ProblemsAsync(cookie)).Should().BeEmpty();
        await RunAsync();
        await using (var scope = stack.WebScope())
        {
            (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ConnectionProblems.AnyAsync(p => p.TenantId == tenant)).Should().BeFalse();
        }
    }

    private Task RunAsync() => stack.Web.Services.GetRequiredService<ConnectionMonitor>().RunOnceAsync(default);

    private async Task PassTimeAsync(Guid tenant)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ConnectionProblems.Where(p => p.TenantId == tenant)
            .ExecuteUpdateAsync(s => s.SetProperty(p => p.AlertAt, DateTimeOffset.UtcNow.AddSeconds(-1)));
    }

    private async Task<List<JsonElement>> ProblemsAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/connection-health");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return [.. body.GetProperty("data").EnumerateArray()];
    }

    private async Task<List<OutgoingMail>> MailsAsync(string address) =>
        [.. (await stack.MailToAsync(address)).Where(m => m.Subject.Contains("do not work", StringComparison.Ordinal))];

    private async Task<Guid> AgentAsync(Guid tenant, bool passThrough, TimeSpan lastUsed, string? report)
    {
        Guid id;
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var row = new ProvisioningClient { TenantId = tenant, Name = "Head office", Kind = ProvisioningKind.Agent, PublicKeyJwk = "{}", PassThrough = passThrough };
            db.ProvisioningClients.Add(row);
            await db.SaveChangesAsync();
            id = row.Id;
        }

        await SetAgentAsync(id, lastUsed, report);
        return id;
    }

    private async Task SetAgentAsync(Guid id, TimeSpan lastUsed, string? report)
    {
        await using var scope = stack.WebScope();
        var at = DateTimeOffset.UtcNow - lastUsed;
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ProvisioningClients.IgnoreQueryFilters().Where(c => c.Id == id)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.LastUsedAt, at).SetProperty(c => c.LastSyncReport, report));
    }

    private async Task<(Guid Tenant, string Admin, string AppAdmin)> TenantAsync()
    {
        var domain = "conn" + Guid.NewGuid().ToString("N")[..8] + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("Connections Org", domain[..12], TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, verified: true, isDefault: true, Actor.System, default);
        var admin = await w.CreateUserAsync(tenant.Id, new NewUser("admin@" + domain, "Org Admin", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        var apps = await w.CreateUserAsync(tenant.Id, new NewUser("apps@" + domain, "App Admin"), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, apps.Id, AdminRoles.AppAdmin, Actor.System, default);
        return (tenant.Id, admin.UserPrincipalName, apps.UserPrincipalName);
    }
}
