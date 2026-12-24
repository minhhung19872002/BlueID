using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.71 (docs/05 13.44, docs/00 D153, BUG-185): operators see that the database is not backed up.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract171Tests(StackFixture stack)
{
    [Fact]
    public async Task The_note_of_the_backup_script_tells_when_backups_stopped()
    {
        var ops = await OperatorAsync();
        try
        {
            (await StateAsync(ops)).Should().Be(("NONE", false));
            await NoteAsync("blueid-backup " + DateTimeOffset.UtcNow.AddHours(-25).ToString("yyyy-MM-ddTHH:mm:ssZ"));
            (await StateAsync(ops)).Should().Be(("OK", true));
            await NoteAsync("blueid-backup " + DateTimeOffset.UtcNow.AddHours(-27).ToString("yyyy-MM-ddTHH:mm:ssZ"));
            (await StateAsync(ops)).Should().Be(("LATE", true));
            await NoteAsync("somebody else's comment");
            (await StateAsync(ops)).Should().Be(("NONE", false));
        }
        finally
        {
            await NoteAsync(null);
        }
    }

    [Fact]
    public async Task Only_platform_operators_read_it()
    {
        var res = await stack.ApiAsync(await stack.CookieOfAsync("admin@acme.test"), HttpMethod.Get, "/admin/v1/platform/backup-health");
        res.Status.Should().Be(HttpStatusCode.Forbidden);
    }

    /// <summary>The statement of scripts/ops/backup.sh.</summary>
    private async Task NoteAsync(string? text)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var literal = text is null ? "NULL" : "'" + text.Replace("'", "''", StringComparison.Ordinal) + "'";
        var name = db.Database.GetDbConnection().Database;
#pragma warning disable EF1002 // Test data; COMMENT takes no parameters.
        await db.Database.ExecuteSqlRawAsync($"COMMENT ON DATABASE \"{name}\" IS {literal}");
#pragma warning restore EF1002
    }

    private async Task<(string State, bool Known)> StateAsync(string cookie)
    {
        var res = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/platform/backup-health");
        res.Status.Should().Be(HttpStatusCode.OK);
        var data = res.Body.GetProperty("data");
        data.GetProperty("lateAfterHours").GetInt32().Should().Be(26);
        return (data.GetProperty("state").GetString()!, data.GetProperty("lastBackupAt").ValueKind == JsonValueKind.String);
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
