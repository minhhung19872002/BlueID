using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.81 (docs/05 13.54, docs/00 D163): operators see that copies on another machine stopped arriving.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract181Tests(StackFixture stack)
{
    [Fact]
    public async Task Copies_on_another_machine_that_stop_are_noticed_apart_from_the_backups_here()
    {
        var ops = await OperatorAsync();
        try
        {
            (await OffsiteAsync(ops)).Should().Be(("NONE", null));
            var taken = DateTimeOffset.UtcNow.AddHours(-25);
            await NoteAsync(taken);
            var (state, at) = await OffsiteAsync(ops);
            state.Should().Be("OK");
            at.Should().BeCloseTo(taken, TimeSpan.FromSeconds(2));
            await NoteAsync(DateTimeOffset.UtcNow.AddHours(-27));
            (await OffsiteAsync(ops)).State.Should().Be("LATE");
        }
        finally
        {
            await NoteAsync(null);
        }

        (await OffsiteAsync(ops)).Should().Be(("NONE", null));
    }

    /// <summary>The statement of scripts/ops/backup-offsite.sh.</summary>
    private async Task NoteAsync(DateTimeOffset? taken)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var name = db.Database.GetDbConnection().Database;
        var change = taken is { } t ? $"SET blueid.offsite_backup = '{t.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}'" : "RESET blueid.offsite_backup";
#pragma warning disable EF1002 // Test data; ALTER DATABASE takes no parameters.
        await db.Database.ExecuteSqlRawAsync($"ALTER DATABASE \"{name}\" {change}");
#pragma warning restore EF1002
    }

    private async Task<(string State, DateTimeOffset? At)> OffsiteAsync(string cookie)
    {
        var res = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/backup-health");
        res.Status.Should().Be(HttpStatusCode.OK, res.Body.ToString());
        var data = res.Body.GetProperty("data");
        data.GetProperty("state").GetString().Should().Be("NONE", "the note of the other script says nothing about backups here");
        var at = data.GetProperty("lastOffsiteAt");
        return (data.GetProperty("offsiteState").GetString()!, at.ValueKind == JsonValueKind.Null ? null : at.GetDateTimeOffset());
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
