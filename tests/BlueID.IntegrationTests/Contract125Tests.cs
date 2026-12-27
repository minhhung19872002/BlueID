using System.Net;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Features.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.25 (docs/05 8.7, 7.2; docs/00 D59, D60): deleted groups come back within 30 days (BlueAdmin B-19), and the tenant's
/// self-service password reset policy (B-20).
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract125Tests(StackFixture stack)
{
    // ---- B-19: deleted groups ---------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task A_deleted_group_is_listed_and_restored_with_what_it_had_at_deletion_only()
    {
        var t = await TenantAsync();
        var kept = await PersonAsync(t, "kept");
        var left = await PersonAsync(t, "left");
        var mail = "team-" + Guid.NewGuid().ToString("N")[..6] + "@" + t.Domain;
        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Team", GroupType.MailSecurity, Mail: mail), Actor.System, default));
        var parent = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Parent"), Actor.System, default));
        var child = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Child"), Actor.System, default));
        await WriterAsync(async w =>
        {
            await w.AddMemberAsync(t.Id, group.Id, kept.Id, null, Actor.System, default);
            await w.AddMemberAsync(t.Id, group.Id, left.Id, null, Actor.System, default);
            await w.AddMemberAsync(t.Id, parent.Id, null, group.Id, Actor.System, default);
            await w.AddMemberAsync(t.Id, group.Id, null, child.Id, Actor.System, default);
            await w.AddOwnerAsync(t.Id, group.Id, kept.Id, Actor.System, default);
            await w.AssignLicenseAsync(t.Id, null, group.Id, "sample.standard", Actor.System, default);
            // Removed before the deletion: stays removed.
            await w.RemoveMemberAsync(t.Id, group.Id, left.Id, Actor.System, default);
        });

        var admin = await stack.CookieOfAsync(t.Admin);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/groups/{group.Id}")).Status.Should().Be(HttpStatusCode.OK);
        (await LicencesAsync(admin, kept.Id)).Should().NotContain("sample.standard");
        var deletedEvent = JsonDocument.Parse(await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == group.Id && e.EventType == "group.deleted")
            .Select(e => e.Payload).SingleAsync())).RootElement;
        deletedEvent.GetProperty("permanent").GetBoolean().Should().BeFalse();
        deletedEvent.GetProperty("restoreUntil").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(30), TimeSpan.FromMinutes(5));

        var (listStatus, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/groups/deleted");
        listStatus.Should().Be(HttpStatusCode.OK, list.ToString());
        var row = list.GetProperty("data").EnumerateArray().Single(g => g.GetProperty("id").GetString() == group.Id.ToString("D"));
        row.GetProperty("mail").GetString().Should().Be(mail);
        row.GetProperty("restoreUntil").GetDateTimeOffset().Should().BeAfter(DateTimeOffset.UtcNow.AddDays(29));

        var (status, body) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group.Id}/restore");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("group").GetProperty("id").GetString().Should().Be(group.Id.ToString("D"));
        body.GetProperty("data").GetProperty("skippedNestings").GetArrayLength().Should().Be(0);

        Guid[] Ids(JsonElement e) => e.GetProperty("data").EnumerateArray().Select(m => Guid.Parse(m.GetProperty("id").GetString()!)).ToArray();
        Ids((await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/groups/{group.Id}/members")).Body).Should().BeEquivalentTo([kept.Id, child.Id]);
        Ids((await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/groups/{parent.Id}/members")).Body).Should().Equal(group.Id);
        Ids((await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/groups/{group.Id}/owners")).Body).Should().Equal(kept.Id);
        (await LicencesAsync(admin, kept.Id)).Should().Contain("sample.standard", "the group licence came back");
        (await DbAsync(db => db.UserAddresses.IgnoreQueryFilters().CountAsync(a => a.GroupId == group.Id && a.Address == mail && a.DeletedAt == null))).Should().Be(1);
        var types = await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == group.Id).OrderBy(e => e.Id).Select(e => e.EventType).ToListAsync());
        types.Should().ContainInOrder("group.deleted", "group.restored", "group.membership_changed");
        (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/groups/deleted")).Body.GetProperty("data").EnumerateArray()
            .Should().NotContain(g => g.GetProperty("id").GetString() == group.Id.ToString("D"));
    }

    [Fact]
    public async Task A_taken_address_a_purge_and_the_end_of_the_window_stop_a_restore()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var mail = "desk-" + Guid.NewGuid().ToString("N")[..6] + "@" + t.Domain;
        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Desk", GroupType.MailSecurity, Mail: mail), Actor.System, default));
        await WriterAsync(w => w.DeleteGroupAsync(t.Id, group.Id, Actor.System, default));
        // The address went to a new group meanwhile: nothing comes back.
        var newcomer = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Desk 2", GroupType.MailSecurity, Mail: mail), Actor.System, default));
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group.Id}/restore")).Should().Be("group_mail_taken");
        (await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.Id == group.Id).Select(g => g.DeletedAt).SingleAsync())).Should().NotBeNull();
        await WriterAsync(w => w.DeleteGroupAsync(t.Id, newcomer.Id, Actor.System, default));

        // Deleted for good by the administrator: no longer listed or restorable, products told.
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/groups/{group.Id}/permanent")).Status.Should().Be(HttpStatusCode.OK);
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group.Id}/restore")).Should().Be("group_restore_window_passed");
        var payloads = await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == group.Id && e.EventType == "group.deleted").OrderBy(e => e.Id)
            .Select(e => e.Payload).ToListAsync());
        JsonDocument.Parse(payloads[^1]).RootElement.GetProperty("permanent").GetBoolean().Should().BeTrue();

        // Past the window: the housekeeping run deletes it for good.
        await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.Id == newcomer.Id)
            .ExecuteUpdateAsync(g => g.SetProperty(x => x.RestoreUntil, DateTimeOffset.UtcNow.AddMinutes(-1))));
        await stack.Web.Services.GetRequiredService<DeletedUserPurger>().RunOnceAsync(default);
        (await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.Id == newcomer.Id).Select(g => g.RestoreUntil).SingleAsync())).Should().BeNull();
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{newcomer.Id}/restore")).Should().Be("group_restore_window_passed");
    }

    [Fact]
    public async Task Restoring_a_group_with_product_roles_needs_a_global_administrator()
    {
        var t = await TenantAsync();
        var sample = await DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Admins of sample"), Actor.System, default));
        await WriterAsync(w => w.AssignAppRoleAsync(t.Id, sample, "Sample.Admin", new RoleHolder(GroupId: group.Id), Actor.System, default));
        await WriterAsync(w => w.DeleteGroupAsync(t.Id, group.Id, Actor.System, default));
        var groupsAdmin = await PersonAsync(t, "grpadmin");
        await WriterAsync(w => w.AssignAdminRoleAsync(t.Id, groupsAdmin.Id, AdminRoles.GroupsAdmin, Actor.System, default));
        (await CodeAsync(await stack.CookieOfAsync(groupsAdmin.UserPrincipalName), HttpMethod.Post, $"/admin/v1/groups/{group.Id}/restore"))
            .Should().Be("group_is_privileged");
        var (status, body) = await stack.ApiAsync(await stack.CookieOfAsync(t.Admin), HttpMethod.Post, $"/admin/v1/groups/{group.Id}/restore");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        (await DbAsync(db => db.AppRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.GroupId == group.Id && a.DeletedAt == null))).Should().Be(1);
    }

    // ---- B-20: self-service password reset policy --------------------------------------------------------------------------------

    [Fact]
    public async Task The_reset_policy_defaults_to_on_for_everyone_and_decides_who_gets_a_link_and_where()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (getStatus, current) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/policies/self-service-reset");
        getStatus.Should().Be(HttpStatusCode.OK, current.ToString());
        var d = current.GetProperty("data");
        d.GetProperty("enabled").GetBoolean().Should().BeTrue();
        d.GetProperty("appliesTo").GetString().Should().Be("ALL");
        d.GetProperty("emailMethods").EnumerateArray().Select(x => x.GetString()).Should().Equal("ALTERNATE_EMAIL", "PRIMARY_EMAIL");
        d.GetProperty("secondFactor").GetString().Should().Be("IF_REGISTERED");

        var before = await PersonAsync(t, "before");
        (await LinkAsync(before)).Should().BeTrue("on by default, as before 1.25");

        // Off: no link, and the one already mailed stops working.
        var token = await LiveTokenRowAsync(before);
        (await PutAsync(admin, new { enabled = false })).Should().Be(HttpStatusCode.OK);
        (await DbAsync(db => db.EmailTokens.IgnoreQueryFilters().Where(x => x.Id == token).Select(x => x.ExpiresAt).SingleAsync())).Should().BeOnOrBefore(DateTimeOffset.UtcNow);
        (await LinkAsync(await PersonAsync(t, "off"))).Should().BeFalse();

        // Only for members (at any depth) of chosen groups.
        var outer = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("May reset"), Actor.System, default));
        var inner = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Inner"), Actor.System, default));
        await WriterAsync(w => w.AddMemberAsync(t.Id, outer.Id, null, inner.Id, Actor.System, default));
        var member = await PersonAsync(t, "member");
        await WriterAsync(w => w.AddMemberAsync(t.Id, inner.Id, member.Id, null, Actor.System, default));
        (await PutAsync(admin, new { enabled = true, appliesTo = "GROUPS", groupIds = new[] { outer.Id } })).Should().Be(HttpStatusCode.OK);
        (await LinkAsync(await PersonAsync(t, "outsider"))).Should().BeFalse();
        (await LinkAsync(member)).Should().BeTrue();

        // The link only to an alternate e-mail: someone without one gets nothing.
        (await PutAsync(admin, new { enabled = true, emailMethods = new[] { "ALTERNATE_EMAIL" } })).Should().Be(HttpStatusCode.OK);
        (await LinkAsync(await PersonAsync(t, "noalt"))).Should().BeFalse();

        // Second factor required: someone with neither an authenticator app nor a passkey gets nothing.
        (await PutAsync(admin, new { enabled = true, secondFactor = "REQUIRED" })).Should().Be(HttpStatusCode.OK);
        (await LinkAsync(await PersonAsync(t, "nofactor"))).Should().BeFalse();

        var (_, after) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/policies/self-service-reset");
        after.GetProperty("data").GetProperty("secondFactor").GetString().Should().Be("REQUIRED");
        after.GetProperty("data").GetProperty("appliesTo").GetString().Should().Be("ALL");
    }

    [Fact]
    public async Task A_wrong_reset_policy_is_refused()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        async Task<string?> CodeOf(object body) =>
            (await stack.ApiAsync(admin, HttpMethod.Put, "/admin/v1/policies/self-service-reset", body)).Body.GetProperty("errors")[0].GetProperty("code").GetString();
        (await CodeOf(new { enabled = true, appliesTo = "GROUPS" })).Should().Be("policy_value_invalid");
        (await CodeOf(new { enabled = true, appliesTo = "GROUPS", groupIds = new[] { Guid.NewGuid() } })).Should().Be("group_not_found");
        (await CodeOf(new { enabled = true, emailMethods = Array.Empty<string>() })).Should().Be("policy_value_invalid");
        (await CodeOf(new { enabled = true, emailMethods = new[] { "SMS" } })).Should().Be("policy_value_invalid");
        (await CodeOf(new { enabled = true, secondFactor = "SOMETIMES" })).Should().Be("policy_value_invalid");
    }

    // ---- helpers --------------------------------------------------------------------------------------------------------------------

    /// <summary>BUG-219: a product that missed the event learns from the delta whether the group can still come back.</summary>
    [Fact]
    public async Task The_delta_tells_a_group_deleted_for_good_from_one_that_can_come_back()
    {
        var t = await TenantAsync();
        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Short lived", GroupType.Security), Actor.System, default));
        var token = (await DeltaAsync(t.Id, null)).DeltaToken;

        await WriterAsync(w => w.DeleteGroupAsync(t.Id, group.Id, Actor.System, default));
        var soft = await DeltaAsync(t.Id, token);
        ReasonOf(soft, group.Id).Should().Be("deleted");

        await WriterAsync(w => w.PurgeGroupAsync(t.Id, group.Id, Actor.System, default));
        ReasonOf(await DeltaAsync(t.Id, soft.DeltaToken), group.Id).Should().Be("hardDeleted", "the purge is a change of its own");
        ReasonOf(await DeltaAsync(t.Id, token), group.Id).Should().Be("hardDeleted", "a product that was away for both sees the latest state");
    }

    private async Task<DeltaPage> DeltaAsync(Guid tenantId, string? token)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<DirectoryQueries>().DeltaAsync(tenantId, "groups", token, null, 100, default);
    }

    private static string? ReasonOf(DeltaPage page, Guid id) =>
        page.Items.Single(i => i.GetProperty("id").GetGuid() == id).GetProperty("@removed").GetProperty("reason").GetString();

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c125-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var id = await WriterAsync(async w =>
        {
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            await w.SetSubscriptionAsync(tenant.Id, "sample.standard", 5, null, Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            return tenant.Id;
        });
        return new TestTenant(id, domain, admin);
    }

    private Task<User> PersonAsync(TestTenant t, string local) =>
        WriterAsync(w => w.CreateUserAsync(t.Id, new NewUser($"{local}-{Guid.NewGuid():N}"[..(local.Length + 7)] + "@" + t.Domain, "Person " + local,
            Password: StackFixture.UserPassword), Actor.System, default));

    private async Task<HttpStatusCode> PutAsync(string cookie, object body)
    {
        var (status, response) = await stack.ApiAsync(cookie, HttpMethod.Put, "/admin/v1/policies/self-service-reset", body);
        status.Should().Be(HttpStatusCode.OK, response.ToString());
        return status;
    }

    /// <summary>Asks for a reset link as the forgot-password page does; true when one was made for the person.</summary>
    private async Task<bool> LinkAsync(User user)
    {
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<PasswordResetService>().RequestAsync(user.UserPrincipalName, default);
        }

        return await LiveTokenRowAsync(user) is not null;
    }

    private Task<Guid?> LiveTokenRowAsync(User user) =>
        DbAsync(db => db.EmailTokens.IgnoreQueryFilters().Where(x => x.UserId == user.Id && x.Purpose == EmailTokenPurpose.Reset && x.ExpiresAt > DateTimeOffset.UtcNow)
            .Select(x => (Guid?)x.Id).FirstOrDefaultAsync());

    private async Task<IReadOnlyList<string>> LicencesAsync(string cookie, Guid userId) =>
        (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{userId}/licenses")).Body.GetProperty("data").EnumerateArray()
        .Select(l => l.GetProperty("sku").GetString()!).ToList();

    private async Task<string?> CodeAsync(string cookie, HttpMethod method, string path) =>
        (await stack.ApiAsync(cookie, method, path)).Body.GetProperty("errors")[0].GetProperty("code").GetString();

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
