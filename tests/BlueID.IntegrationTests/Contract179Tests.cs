using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.79 (docs/05 13.52, BUG-206): an emergency account is one that works, and the last one that works stays.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract179Tests(StackFixture stack)
{
    private static string Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    private static async Task RefusedAsync(Func<Task> act, string code, string because) =>
        (await act.Should().ThrowAsync<AppException>(because)).Which.Code.Should().Be(code, because);

    [Fact]
    public async Task The_last_emergency_account_that_works_is_kept_and_only_lasting_full_rights_count()
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var t = await w.CreateTenantAsync("Emergency 179", "emergency179", TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(t.Id, "emergency179.test", true, true, Actor.System, default);
        async Task<User> PersonAsync(string local, string? role)
        {
            var u = await w.CreateUserAsync(t.Id, new NewUser(local + "@emergency179.test", "Emergency " + local, Password: StackFixture.UserPassword), Actor.System, default);
            if (role is not null)
            {
                await w.AssignAdminRoleAsync(t.Id, u.Id, role, Actor.System, default);
            }

            return u;
        }

        var owner = await PersonAsync("owner", AdminRoles.GlobalAdmin);
        var rescue = await PersonAsync("rescue", AdminRoles.GlobalAdmin);
        var spare = await PersonAsync("spare", AdminRoles.PlatformAdmin);
        var hours = await PersonAsync("hours", null);
        db.AdminRoleAssignments.Add(new AdminRoleAssignment { TenantId = t.Id, UserId = hours.Id, RoleCode = AdminRoles.GlobalAdmin, ExpiresAt = DateTimeOffset.UtcNow.AddHours(2) });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var cookie = await stack.CookieOfAsync("owner@emergency179.test");
        Task<(HttpStatusCode Status, JsonElement Body)> NameAsync(params Guid[] ids) =>
            stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/access/emergency-accounts", new { userIds = ids });

        Code(await NameAsync(hours.Id)).Should().Be("emergency_account_not_admin", "a role for a few hours is no way back in");
        (await NameAsync(rescue.Id)).Status.Should().Be(HttpStatusCode.OK);

        var rescueRole = await db.AdminRoleAssignments.IgnoreQueryFilters().Where(a => a.UserId == rescue.Id && a.DeletedAt == null).Select(a => a.Id).SingleAsync();
        await RefusedAsync(() => w.DeleteUserAsync(t.Id, rescue.Id, Actor.System, default), "user_is_emergency_account", "deleting it closes the last way in");
        await RefusedAsync(() => w.SetUserEnabledAsync(t.Id, rescue.Id, false, "sync", Actor.System, default), "user_is_emergency_account", "so does disabling it");
        await RefusedAsync(() => w.RemoveAdminRoleAsync(t.Id, rescueRole, Actor.System, default), "user_is_emergency_account", "and taking its role");

        // Another one is named (the platform operator's role counts as full rights): the first may go.
        (await NameAsync(rescue.Id, spare.Id)).Status.Should().Be(HttpStatusCode.OK);
        await w.RemoveAdminRoleAsync(t.Id, rescueRole, Actor.System, default);
        await w.DeleteUserAsync(t.Id, rescue.Id, Actor.System, default);

        // A list whose people all stopped counting does not open the door for a blocking policy.
        await db.Users.IgnoreQueryFilters().Where(u => u.Id == spare.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Status, UserStatus.Disabled));
        var policy = new { name = "MFA for all", state = "ON", conditions = new { users = new { all = true }, applications = new { all = true } }, grant = new { requireMfa = true } };
        Code(await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", policy)).Should().Be("emergency_account_required");
        (await NameAsync(owner.Id)).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/access/policies", policy)).Status.Should().Be(HttpStatusCode.OK);
    }
}
