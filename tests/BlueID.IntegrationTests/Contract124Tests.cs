using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.AspNetCore;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.24 (docs/05 8.6, 7.2; docs/00 D57; BlueMail R10): a person who left becomes a shared mailbox — same <c>sub</c> and addresses,
/// every way to sign in gone, products told by <c>user.converted</c>.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract124Tests(StackFixture stack)
{
    [Fact]
    public async Task A_person_becomes_a_shared_mailbox_with_the_same_id_and_addresses_and_nothing_left_to_sign_in_with()
    {
        var t = await TenantAsync();
        var leaver = await PersonAsync(t, "leaver");
        var owner = await PersonAsync(t, "owner");
        var alias = $"sales-{Guid.NewGuid():N}"[..14] + "@" + t.Domain;
        var sample = await DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        await WriterAsync(async w =>
        {
            await w.AddAliasAsync(t.Id, leaver.Id, alias, Actor.System, default);
            await w.AssignLicenseAsync(t.Id, leaver.Id, null, "sample.standard", Actor.System, default);
            await w.AssignAppRoleAsync(t.Id, sample, "Sample.Admin", new RoleHolder(UserId: leaver.Id), Actor.System, default);
            await w.AssignAdminRoleAsync(t.Id, leaver.Id, AdminRoles.UserAdmin, Actor.System, default);
        });

        // The person still works: a session and an app password for the product.
        var leaverCookie = await stack.CookieOfAsync(leaver.UserPrincipalName);
        var (apwStatus, apw) = await stack.ApiAsync(leaverCookie, HttpMethod.Post, "/me/v1/app-passwords", new { resourceId = sample, name = "Thunderbird" });
        apwStatus.Should().Be(HttpStatusCode.OK, apw.ToString());
        var appPassword = apw.GetProperty("data").GetProperty("password").GetString()!;
        (await stack.ApiAsync(leaverCookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.OK);

        var admin = await stack.CookieOfAsync(t.Admin);
        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{leaver.Id}/convert-to-shared-mailbox", new { managerId = owner.Id });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var box = body.GetProperty("data");
        box.GetProperty("id").GetString().Should().Be(leaver.Id.ToString("D"), "the sub stays");
        box.GetProperty("userPrincipalName").GetString().Should().Be(leaver.UserPrincipalName, "the address stays");
        box.GetProperty("accountType").GetString().Should().Be("RESOURCE");
        box.GetProperty("resource").GetProperty("kind").GetString().Should().Be("SHARED_MAILBOX");
        box.GetProperty("managerId").GetString().Should().Be(owner.Id.ToString("D"), "the owner");
        box.GetProperty("licenses").GetArrayLength().Should().Be(0);

        // Nothing to sign in with any more: the session, the password, the app password.
        (await stack.ApiAsync(leaverCookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized);
        (await stack.SignInAsync(leaver.UserPrincipalName, StackFixture.UserPassword)).Cookie.Should().BeNull();
        var check = stack.Sample.Services.GetRequiredService<IBlueIdAppPasswords>();
        (await check.VerifyAsync(leaver.UserPrincipalName, appPassword.Replace(" ", ""), "203.0.113.9", "imap", default)).Valid.Should().BeFalse();
        await DbAsync(async db =>
        {
            (await db.Passwords.IgnoreQueryFilters().CountAsync(p => p.UserId == leaver.Id)).Should().Be(0);
            (await db.AdminRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == leaver.Id && a.DeletedAt == null)).Should().Be(0);
            (await db.AppRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == leaver.Id && a.DeletedAt == null)).Should().Be(0);
            (await db.LicenseAssignments.IgnoreQueryFilters().CountAsync(a => a.UserId == leaver.Id && a.DeletedAt == null)).Should().Be(0);
            // The alias is still its address.
            (await db.UserAddresses.IgnoreQueryFilters().CountAsync(a => a.UserId == leaver.Id && a.Address == alias && a.DeletedAt == null)).Should().Be(1);
            return true;
        });

        // Products hear it: user.converted, then the revocations they already know (docs/05 7.2, 7.5).
        var events = await DbAsync(db => db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.SubjectId == leaver.Id).OrderBy(e => e.Id)
            .Select(e => new { e.EventType, e.Payload }).ToListAsync());
        var types = events.Select(e => e.EventType).ToList();
        types.Should().ContainInOrder("user.converted", "user.sessions_revoked");
        types.Should().Contain(["user.credentials_changed", "role.assignment_changed", "user.license_changed"]);
        var converted = JsonDocument.Parse(events.Single(e => e.EventType == "user.converted").Payload).RootElement;
        converted.GetProperty("accountType").GetString().Should().Be("resource");
        converted.GetProperty("resourceKind").GetString().Should().Be("shared_mailbox");
        converted.GetProperty("previousAccountType").GetString().Should().Be("member");
        JsonDocument.Parse(events.Single(e => e.EventType == "user.sessions_revoked").Payload).RootElement.GetProperty("reason").GetString().Should().Be("user_converted");
        var licence = JsonDocument.Parse(events.Last(e => e.EventType == "user.license_changed").Payload).RootElement;
        licence.GetProperty("removed").EnumerateArray().Select(x => x.GetString()).Should().Equal("sample.standard");

        // Once only: a resource account is not converted again.
        (await CodeAsync(admin, leaver.Id)).Should().Be("user_not_convertible");
    }

    [Fact]
    public async Task Conversion_is_refused_for_oneself_a_manager_a_synced_person_and_an_org_unit_administrator()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        (await CodeAsync(admin, t.AdminId)).Should().Be("cannot_convert_self");

        var boss = await PersonAsync(t, "boss");
        var report = await PersonAsync(t, "report");
        await WriterAsync(w => w.SetManagerAsync(t.Id, report.Id, boss.Id, Actor.System, default));
        (await CodeAsync(admin, boss.Id)).Should().Be("user_has_direct_reports");

        var synced = await WriterAsync(w => w.CreateUserAsync(t.Id, new NewUser($"synced-{Guid.NewGuid():N}"[..14] + "@" + t.Domain, "Synced Person",
            Source: UserSource.Scim, ExternalId: Guid.NewGuid().ToString()), Actor.System, default));
        (await CodeAsync(admin, synced.Id)).Should().Be("user_source_managed");

        // An administrator of one org unit cannot (a shared mailbox belongs to no org unit, as on creation).
        var unitAdmin = await PersonAsync(t, "unitadmin");
        var unit = await WriterAsync(w => w.CreateOrgUnitAsync(t.Id, "Unit " + Guid.NewGuid().ToString("N")[..6], null, Actor.System, default));
        await WriterAsync(w => w.AssignAdminRoleAsync(t.Id, unitAdmin.Id, AdminRoles.UserAdmin, AdminScope.OrgUnit, unit.Id, Actor.System, default));
        var member = await PersonAsync(t, "unitmember");
        await WriterAsync(w => w.SetOrgUnitAsync(t.Id, member.Id, unit.Id, Actor.System, default));
        var unitCookie = await stack.CookieOfAsync(unitAdmin.UserPrincipalName);
        var (status, _) = await stack.ApiAsync(unitCookie, HttpMethod.Post, $"/admin/v1/users/{member.Id}/convert-to-shared-mailbox", new { });
        status.Should().Be(HttpStatusCode.Forbidden);

        // Nothing changed for the refused ones.
        (await DbAsync(db => db.Users.IgnoreQueryFilters().CountAsync(u => (u.Id == boss.Id || u.Id == synced.Id || u.Id == member.Id) &&
                                                                          u.AccountType == AccountType.Member))).Should().Be(3);
    }

    // ---- helpers --------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin, Guid AdminId);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c124-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var (id, adminId) = await WriterAsync(async w =>
        {
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            await w.SetSubscriptionAsync(tenant.Id, "sample.standard", 5, null, Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            return (tenant.Id, owner.Id);
        });
        return new TestTenant(id, domain, admin, adminId);
    }

    private Task<User> PersonAsync(TestTenant t, string local) =>
        WriterAsync(w => w.CreateUserAsync(t.Id, new NewUser($"{local}-{Guid.NewGuid():N}"[..(local.Length + 7)] + "@" + t.Domain, "Person " + local,
            Password: StackFixture.UserPassword), Actor.System, default));

    private async Task<string?> CodeAsync(string cookie, Guid id) =>
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{id}/convert-to-shared-mailbox", new { })).Body
        .GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private async Task WriterAsync(Func<IDirectoryWriter, Task> work)
    {
        await using var scope = stack.WebScope();
        await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }
}
