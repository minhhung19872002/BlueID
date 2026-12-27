using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.86 (docs/05 8.7, 13.59; docs/00 D169), B-57 of BlueAdmin: groups that hold admin roles.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract186Tests(StackFixture stack)
{
    private const string Groups = "/admin/v1/groups";
    private const string Assignments = "/admin/v1/admin-role-assignments";

    [Fact]
    public async Task Members_have_the_groups_role_as_long_as_they_are_in_it()
    {
        var w = await WorldAsync();
        var g = await RoleGroupAsync(w, "Desk");
        await OkAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Ann });
        (await RolesAsync(w.Ann)).Should().BeEmpty("the group holds nothing yet");

        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "USER_ADMIN", scope = "TENANT" });
        (await RolesAsync(w.Ann)).Should().Equal("USER_ADMIN");
        var ann = await stack.CookieOfAsync(w.Upn("ann"));
        await OkAsync(ann, HttpMethod.Get, "/admin/v1/users");
        var mine = (await OkAsync(ann, HttpMethod.Get, "/admin/v1/me/admin-access")).GetProperty("roles")[0];
        mine.GetProperty("groupId").GetGuid().Should().Be(g);
        mine.GetProperty("groupName").GetString().Should().Be("Desk");

        await OkAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Bob });
        (await RolesAsync(w.Bob)).Should().Equal("USER_ADMIN");
        await OkAsync(w.Chief, HttpMethod.Delete, $"{Groups}/{g}/members/{w.Ann}");
        (await RolesAsync(w.Ann)).Should().BeEmpty();
        (await stack.ApiAsync(ann, HttpMethod.Get, "/admin/v1/users")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await EventsAsync(w.Ann)).Should().Equal("USER_ADMIN", "");
        (await EventsAsync(w.Bob)).Should().Equal("USER_ADMIN");
    }

    [Fact]
    public async Task Taking_the_role_or_deleting_the_group_ends_it_and_restoring_brings_it_back()
    {
        var w = await WorldAsync();
        var g = await RoleGroupAsync(w, "Desk");
        await OkAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Ann });
        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "USER_ADMIN", scope = "TENANT" });
        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "AUDIT_READER", scope = "TENANT" });
        // The same role given to the person too: theirs stays whatever happens to the group.
        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { userId = w.Ann, role = "AUDIT_READER", scope = "TENANT" });

        var rows = (await OkAsync(w.Chief, HttpMethod.Get, Assignments)).EnumerateArray().ToList();
        var ofGroup = rows.Single(r => r.GetProperty("userId").ValueKind == JsonValueKind.Null && r.GetProperty("role").GetString() == "USER_ADMIN");
        ofGroup.GetProperty("groupName").GetString().Should().Be("Desk");
        var through = rows.Single(r => r.GetProperty("userId").ValueKind != JsonValueKind.Null && r.GetProperty("role").GetString() == "USER_ADMIN" && r.GetProperty("groupId").ValueKind != JsonValueKind.Null);
        through.GetProperty("groupId").GetGuid().Should().Be(g);
        (await CodeAsync(w.Chief, HttpMethod.Delete, $"{Assignments}/{through.GetProperty("id").GetGuid()}")).Should().Be((HttpStatusCode.Conflict, "role_from_group"));

        await OkAsync(w.Chief, HttpMethod.Delete, $"{Assignments}/{ofGroup.GetProperty("id").GetGuid()}");
        (await RolesAsync(w.Ann)).Should().Equal("AUDIT_READER");
        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "USER_ADMIN", scope = "TENANT" });
        await OkAsync(w.Chief, HttpMethod.Delete, $"{Groups}/{g}");
        (await RolesAsync(w.Ann)).Should().Equal("AUDIT_READER");
        (await CodeAsync(w.UserAdmin, HttpMethod.Post, $"{Groups}/{g}/restore", new { })).Should().Be((HttpStatusCode.Forbidden, "group_is_privileged"));
        await OkAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/restore", new { });
        (await RolesAsync(w.Ann)).Should().Equal("AUDIT_READER", "USER_ADMIN");
        (await DbAsync(db => db.AdminRoleAssignments.IgnoreQueryFilters().CountAsync(a => a.GroupId == g && a.UserId == w.Ann && a.DeletedAt == null))).Should().Be(2);
    }

    [Fact]
    public async Task Only_a_global_administrator_makes_or_changes_such_a_group()
    {
        var w = await WorldAsync();
        var body = new { displayName = "Mine", type = "SECURITY", isAssignableToRole = true };
        (await CodeAsync(w.UserAdmin, HttpMethod.Post, Groups, body)).Should().Be((HttpStatusCode.Forbidden, "group_is_privileged"));
        var g = await RoleGroupAsync(w, "Desk");
        // It holds no role yet, and is closed already: otherwise somebody could wait inside.
        (await CodeAsync(w.UserAdmin, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Ann })).Code.Should().Be("group_is_privileged");
        (await CodeAsync(w.UserAdmin, HttpMethod.Post, $"{Groups}/{g}/owners", new { userId = w.Ann })).Code.Should().Be("group_is_privileged");
        (await CodeAsync(w.UserAdmin, HttpMethod.Patch, $"{Groups}/{g}", new { displayName = "x" })).Code.Should().Be("group_is_privileged");
        (await CodeAsync(w.UserAdmin, HttpMethod.Delete, $"{Groups}/{g}")).Code.Should().Be("group_is_privileged");
        await OkAsync(w.UserAdmin, HttpMethod.Post, Groups, new { displayName = "Plain", type = "SECURITY" });

        var found = await OkAsync(w.Chief, HttpMethod.Get, $"{Groups}?filter=" + Uri.EscapeDataString("isAssignableToRole eq true"));
        found.GetProperty("items").EnumerateArray().Select(x => x.GetProperty("id").GetGuid()).Should().Equal(g);
    }

    [Fact]
    public async Task An_owner_who_is_no_administrator_changes_nothing_and_nobody_joins_alone()
    {
        var w = await WorldAsync();
        var g = Id(await SendAsync(w.Chief, HttpMethod.Post, Groups, new { displayName = "Open", type = "SECURITY", isAssignableToRole = true, visibility = "PUBLIC" }));
        await OkAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/owners", new { userId = w.Ann });
        var ann = await stack.CookieOfAsync(w.Upn("ann"));
        (await stack.ApiAsync(ann, HttpMethod.Post, $"/me/v1/owned-groups/{g}/members", new { userId = w.Bob })).Status.Should().NotBe(HttpStatusCode.OK);
        (await stack.ApiAsync(ann, HttpMethod.Post, $"/me/v1/groups/{g}/join", new { })).Status.Should().NotBe(HttpStatusCode.OK);
        (await DbAsync(db => db.GroupMembers.IgnoreQueryFilters().CountAsync(m => m.GroupId == g))).Should().Be(0);
    }

    [Fact]
    public async Task Only_hand_picked_people_of_the_organisation_and_only_groups_made_for_it()
    {
        var w = await WorldAsync();
        foreach (var body in new object[]
        {
            new { displayName = "D", type = "SECURITY", membership = "DYNAMIC", dynamicRule = "jobTitle eq \"x\"", isAssignableToRole = true },
            new { displayName = "L", type = "DISTRIBUTION", mail = w.Upn("l"), isAssignableToRole = true },
            new { displayName = "C", type = "COLLABORATION", mail = w.Upn("c"), isAssignableToRole = true },
        })
        {
            (await CodeAsync(w.Chief, HttpMethod.Post, Groups, body)).Should().Be((HttpStatusCode.BadRequest, "group_role_assignable_invalid"));
        }

        var plain = Id(await SendAsync(w.Chief, HttpMethod.Post, Groups, new { displayName = "Plain", type = "SECURITY" }));
        (await CodeAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = plain, role = "USER_ADMIN", scope = "TENANT" })).Should().Be((HttpStatusCode.UnprocessableEntity, "group_not_role_assignable"));
        (await CodeAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = plain, userId = w.Ann, role = "USER_ADMIN", scope = "TENANT" })).Code.Should().Be("member_invalid");
        (await CodeAsync(w.Chief, HttpMethod.Post, Assignments, new { role = "USER_ADMIN", scope = "TENANT" })).Code.Should().Be("member_invalid");

        var g = await RoleGroupAsync(w, "Desk");
        (await CodeAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "PLATFORM_ADMIN", scope = "TENANT" })).Code.Should().Be("admin_role_unknown");
        (await CodeAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/members", new { groupId = plain })).Code.Should().Be("group_nesting_not_allowed");
        await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == w.Bob)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.AccountType, AccountType.Guest).SetProperty(x => x.InvitationState, BlueID.Application.Guests.GuestStates.Accepted)));
        (await CodeAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Bob })).Code.Should().Be("group_role_members_only");
        await using var scope = stack.WebScope();
        var writer = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        (await FluentActions.Awaiting(() => writer.ChangeMembersAsync(w.Tenant, g, [w.Bob], [], [], Actor.System, default)).Should().ThrowAsync<AppException>()).Which.Code.Should().Be("group_role_members_only");
    }

    [Fact]
    public async Task The_last_direct_global_administrator_stays_even_when_a_group_holds_the_role()
    {
        var w = await WorldAsync();
        var g = await RoleGroupAsync(w, "Chiefs");
        await OkAsync(w.Chief, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Ann });
        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "GLOBAL_ADMIN", scope = "TENANT" });
        (await RolesAsync(w.Ann)).Should().Equal("GLOBAL_ADMIN");
        var own = (await OkAsync(w.Chief, HttpMethod.Get, Assignments)).EnumerateArray()
            .Single(r => r.GetProperty("role").GetString() == "GLOBAL_ADMIN" && r.GetProperty("groupId").ValueKind == JsonValueKind.Null).GetProperty("id").GetGuid();
        (await CodeAsync(w.Chief, HttpMethod.Delete, $"{Assignments}/{own}")).Should().Be((HttpStatusCode.Conflict, "last_global_admin"));
        // Taking the role from the group is always possible: nobody is locked out by it.
        var ofGroup = (await OkAsync(w.Chief, HttpMethod.Get, Assignments)).EnumerateArray()
            .Single(r => r.GetProperty("role").GetString() == "GLOBAL_ADMIN" && r.GetProperty("userId").ValueKind == JsonValueKind.Null).GetProperty("id").GetGuid();
        await OkAsync(w.Chief, HttpMethod.Delete, $"{Assignments}/{ofGroup}");
        (await RolesAsync(w.Ann)).Should().BeEmpty();
        // Helpdesk rules see an administrator through a group too: a user administrator may not touch them.
        await OkAsync(w.Chief, HttpMethod.Post, Assignments, new { groupId = g, role = "AUDIT_READER", scope = "TENANT" });
        (await stack.ApiAsync(w.UserAdmin, HttpMethod.Post, $"/admin/v1/users/{w.Ann}/disable", new { })).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private sealed record World(Guid Tenant, string Domain, string Chief, string UserAdmin, Guid Ann, Guid Bob)
    {
        public string Upn(string local) => $"{local}@{Domain}";
    }

    private async Task<World> WorldAsync()
    {
        var slug = "rg" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
        await w.AddDomainAsync(t, domain, true, true, Actor.System, default);
        async Task<Guid> Person(string local) =>
            (await w.CreateUserAsync(t, new NewUser($"{local}@{domain}", local + " " + slug, Password: StackFixture.UserPassword), Actor.System, default)).Id;
        await w.AssignAdminRoleAsync(t, await Person("chief"), AdminRoles.GlobalAdmin, Actor.System, default);
        await w.AssignAdminRoleAsync(t, await Person("helper"), AdminRoles.UserAdmin, Actor.System, default);
        return new World(t, domain, await stack.CookieOfAsync("chief@" + domain), await stack.CookieOfAsync("helper@" + domain), await Person("ann"), await Person("bob"));
    }

    private async Task<Guid> RoleGroupAsync(World w, string name)
    {
        var created = await SendAsync(w.Chief, HttpMethod.Post, Groups, new { displayName = name, type = "SECURITY", isAssignableToRole = true });
        created.GetProperty("isAssignableToRole").GetBoolean().Should().BeTrue();
        return Id(created);
    }

    private static Guid Id(JsonElement e) => e.GetProperty("id").GetGuid();

    /// <summary>What a token would say now.</summary>
    private async Task<IReadOnlyList<string>> RolesAsync(Guid user)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == user);
        return (await scope.ServiceProvider.GetRequiredService<DirectoryClaims>().ForUserAsync(person, null, default)).AdminRoles ?? [];
    }

    private Task<List<string>> EventsAsync(Guid user) => DbAsync(async db =>
        (await db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.SubjectId == user && e.EventType == "user.admin_roles_changed").OrderBy(e => e.SubjectSeq)
            .Select(e => e.Payload).ToListAsync())
        .Select(p => string.Join(',', JsonDocument.Parse(p).RootElement.GetProperty("adminRoles").EnumerateArray().Select(r => r.GetString()))).ToList());

    private async Task<JsonElement> SendAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        ((int)status).Should().BeInRange(200, 299, answer.ToString());
        return answer.GetProperty("data");
    }

    private Task<JsonElement> OkAsync(string cookie, HttpMethod method, string path, object? body = null) => SendAsync(cookie, method, path, body);

    private async Task<(HttpStatusCode Status, string? Code)> CodeAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        return (status, answer.GetProperty("errors")[0].GetProperty("code").GetString());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }
}
