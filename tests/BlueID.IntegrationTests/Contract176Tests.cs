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

/// <summary>Contract 1.76 (docs/05 13.49, docs/00 D158, BUG-195): operators hear that the disk fills up before the database stops.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract176Tests(StackFixture stack)
{
    private const long Gigabyte = 1L << 30;

    [Theory]
    [InlineData(30, 96, false)]
    [InlineData(9, 96, true)]
    [InlineData(25, 2000, false)] // a tenth of a large disk is still plenty
    [InlineData(19, 2000, true)]
    [InlineData(3, 10, false)]
    [InlineData(1, 10, true)]
    public void Low_depends_on_the_size_of_the_disk(long free, long total, bool low) =>
        DiskSpace.IsLow(new DiskSpace.Space(free * Gigabyte, total * Gigabyte)).Should().Be(low);

    [Fact]
    public async Task Operators_see_a_disk_that_fills_up_and_get_one_mail_a_day()
    {
        const string upn = "disk-ops@platform.test";
        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var platform = await db.Tenants.IgnoreQueryFilters().FirstAsync(t => t.Type == TenantType.Platform);
            var op = await w.CreateUserAsync(platform.Id, new NewUser(upn, "Storage Operator", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(platform.Id, op.Id, AdminRoles.PlatformAdmin, Actor.System, default);
        }

        var ops = await stack.CookieOfAsync(upn);
        DiskSpace[] disks = [stack.Web.Services.GetRequiredService<DiskSpace>(), stack.Api.Services.GetRequiredService<DiskSpace>()];
        var real = disks.Select(d => d.Read).ToArray();
        var heartbeat = stack.Web.Services.GetRequiredService<JobHeartbeat>();
        void Set(Func<DiskSpace.Space> read) => Array.ForEach(disks, d => d.Read = read);
        try
        {
            var actual = await HealthAsync(ops);
            actual.GetProperty("totalBytes").GetInt64().Should().BeGreaterThan(actual.GetProperty("freeBytes").GetInt64(), "this machine's own disk is read");

            Set(() => new DiskSpace.Space(50 * Gigabyte, 100 * Gigabyte));
            (await HealthAsync(ops)).GetProperty("state").GetString().Should().Be("OK");
            await using (var scope = stack.WebScope())
            {
                // The machine that runs the tests may really be short of space.
                await Notices(scope).ExecuteDeleteAsync();
            }

            await heartbeat.WarnOfDiskAsync(default);
            (await MailsAsync()).Should().Be(0);

            Set(() => new DiskSpace.Space(4 * Gigabyte + Gigabyte / 2, 100 * Gigabyte));
            var low = await HealthAsync(ops);
            (low.GetProperty("state").GetString(), low.GetProperty("freeBytes").GetInt64()).Should().Be(("LOW", 4 * Gigabyte + Gigabyte / 2));
            // Several workers look at the same moment.
            await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => heartbeat.WarnOfDiskAsync(default)));
            (await MailsAsync()).Should().Be(1, "one a day");
            (await stack.MailToAsync(upn)).Should().ContainSingle(m => m.Body.Contains("Only 4.5 GB of 100.0 GB", StringComparison.Ordinal));

            await using (var scope = stack.WebScope())
            {
                var yesterday = DateTimeOffset.UtcNow.AddHours(-25);
                await Notices(scope).ExecuteUpdateAsync(s => s.SetProperty(m => m.CreatedAt, yesterday));
            }

            await heartbeat.WarnOfDiskAsync(default);
            (await MailsAsync()).Should().Be(2, "still low the day after");

            Set(() => throw new IOException("no such device"));
            var unknown = await HealthAsync(ops);
            unknown.GetProperty("state").GetString().Should().Be("UNKNOWN");
            await heartbeat.WarnOfDiskAsync(default);
        }
        finally
        {
            for (var i = 0; i < disks.Length; i++)
            {
                disks[i].Read = real[i];
            }
        }

        async Task<int> MailsAsync()
        {
            await using var scope = stack.WebScope();
            var id = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == upn).Select(u => u.Id).SingleAsync();
            return await Notices(scope).CountAsync(m => m.UserId == id);
        }
    }

    [Fact]
    public async Task Only_platform_operators_read_it() =>
        (await stack.ApiAsync(await stack.CookieOfAsync("admin@acme.test"), HttpMethod.Get, "/admin/v1/platform/disk-health")).Status.Should().Be(HttpStatusCode.Forbidden);

    private static IQueryable<MailMessage> Notices(AsyncServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.IgnoreQueryFilters().Where(m => m.Template == "disk_space_low");

    private async Task<JsonElement> HealthAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/disk-health");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data");
    }
}
