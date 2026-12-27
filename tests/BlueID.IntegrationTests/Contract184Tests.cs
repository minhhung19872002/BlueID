using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.84 (docs/05 7.2, 8.7, 13.57; docs/00 D167), B-59 of BlueAdmin: collaboration groups.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract184Tests(StackFixture stack)
{
    private const string Groups = "/admin/v1/groups";

    [Fact]
    public async Task A_collaboration_group_has_mail_says_whether_guests_may_join_and_tells_the_products()
    {
        var w = await WorldAsync();
        (await CodeAsync(w.Admin, HttpMethod.Post, Groups, new { displayName = "Team", type = "COLLABORATION" })).Should().Be((HttpStatusCode.BadRequest, "group_mail_required"));
        var group = await CreateAsync(w, "team", new { displayName = "Team", type = "COLLABORATION", mail = w.Address("team"), visibility = "PUBLIC" });
        group.GetProperty("type").GetString().Should().Be("COLLABORATION");
        group.GetProperty("allowGuests").GetBoolean().Should().BeFalse("nobody asked for guests");
        var id = group.GetProperty("id").GetGuid();

        var created = JsonDocument.Parse(await DbAsync(db => db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(e => e.SubjectId == id && e.EventType == "group.created")
            .Select(e => e.Payload).FirstAsync())).RootElement;
        created.GetProperty("type").GetString().Should().Be("COLLABORATION");
        created.GetProperty("visibility").GetString().Should().Be("PUBLIC");
        created.GetProperty("allowGuests").GetBoolean().Should().BeFalse();

        var changed = await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = true });
        changed.GetProperty("allowGuests").GetBoolean().Should().BeTrue();
        (await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == id && e.EventType == "group.updated").Select(e => e.Payload).SingleAsync()))
            .Should().Contain("allowGuests");
        // Saying it again, or saying something else, changes nothing about guests.
        await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = true });
        (await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { description = "x" })).GetProperty("allowGuests").GetBoolean().Should().BeTrue();

        var found = await OkAsync(w.Admin, HttpMethod.Get, $"{Groups}?filter=" + Uri.EscapeDataString("type eq \"COLLABORATION\""));
        found.GetProperty("items").EnumerateArray().Select(g => g.GetProperty("id").GetGuid()).Should().Equal(id);
    }

    [Fact]
    public async Task Other_types_have_no_guest_setting_and_take_guests_as_before()
    {
        var w = await WorldAsync();
        (await CodeAsync(w.Admin, HttpMethod.Post, Groups, new { displayName = "S", type = "SECURITY", allowGuests = true })).Should().Be((HttpStatusCode.BadRequest, "group_guest_setting_not_allowed"));
        var security = await CreateAsync(w, "s", new { displayName = "S", type = "SECURITY" });
        security.GetProperty("allowGuests").ValueKind.Should().Be(JsonValueKind.Null);
        var id = security.GetProperty("id").GetGuid();
        (await CodeAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = false })).Code.Should().Be("group_guest_setting_not_allowed");
        await OkAsync(w.Admin, HttpMethod.Post, $"{Groups}/{id}/members", new { userId = w.Guest });
    }

    [Fact]
    public async Task Members_are_people_and_guests_only_when_allowed_on_every_way_in()
    {
        var w = await WorldAsync();
        var id = (await CreateAsync(w, "team", new { displayName = "Team", type = "COLLABORATION", mail = w.Address("team") })).GetProperty("id").GetGuid();
        var other = (await CreateAsync(w, "s", new { displayName = "S", type = "SECURITY" })).GetProperty("id").GetGuid();
        var members = $"{Groups}/{id}/members";
        await OkAsync(w.Admin, HttpMethod.Post, members, new { userId = w.Person });
        (await CodeAsync(w.Admin, HttpMethod.Post, members, new { groupId = other })).Should().Be((HttpStatusCode.UnprocessableEntity, "group_nesting_not_allowed"));
        (await CodeAsync(w.Admin, HttpMethod.Post, members, new { userId = w.Guest })).Should().Be((HttpStatusCode.UnprocessableEntity, "group_guests_not_allowed"));
        // The way synchronisation takes, many at once: all or nothing.
        (await RefusedAsync(x => x.ChangeMembersAsync(w.Tenant, id, [w.Second, w.Guest], [], [], Actor.System, default))).Should().Be("group_guests_not_allowed");
        (await RefusedAsync(x => x.ChangeMembersAsync(w.Tenant, id, [], [other], [], Actor.System, default))).Should().Be("group_nesting_not_allowed");
        (await MembersAsync(id)).Should().Equal(w.Person);
        // It may itself be in another group.
        await OkAsync(w.Admin, HttpMethod.Post, $"{Groups}/{other}/members", new { groupId = id });

        await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = true });
        await OkAsync(w.Admin, HttpMethod.Post, members, new { userId = w.Guest });
        await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = false });
        (await MembersAsync(id)).Should().BeEquivalentTo([w.Person, w.Guest], "turning guests off removes nobody");
    }

    [Fact]
    public async Task A_dynamic_collaboration_group_follows_the_guest_setting()
    {
        var w = await WorldAsync();
        var id = (await CreateAsync(w, "all", new { displayName = "All", type = "COLLABORATION", mail = w.Address("all"), membership = "DYNAMIC", dynamicRule = "jobTitle eq \"Partner\"" })).GetProperty("id").GetGuid();
        (await MembersAsync(id)).Should().BeEmpty();
        foreach (var u in new[] { w.Person, w.Guest })
        {
            await WriterAsync(async x => { await x.UpdateUserAsync(w.Tenant, u, new UserPatch(JobTitle: "Partner"), Actor.System, default); return true; });
        }

        (await MembersAsync(id)).Should().Equal([w.Person], "the guest matches the rule but the group takes none");
        await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = true });
        (await MembersAsync(id)).Should().BeEquivalentTo([w.Person, w.Guest]);
        await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{id}", new { allowGuests = false });
        (await MembersAsync(id)).Should().Equal(w.Person);
    }

    [Fact]
    public async Task It_is_not_a_security_group_in_tokens()
    {
        var w = await WorldAsync();
        var team = (await CreateAsync(w, "team", new { displayName = "Team", type = "COLLABORATION", mail = w.Address("team") })).GetProperty("id").GetGuid();
        var security = (await CreateAsync(w, "s", new { displayName = "S", type = "SECURITY" })).GetProperty("id").GetGuid();
        foreach (var g in new[] { team, security })
        {
            await OkAsync(w.Admin, HttpMethod.Post, $"{Groups}/{g}/members", new { userId = w.Person });
        }

        (await ClaimAsync(w.Person, GroupClaims.Security)).Should().Equal(security.ToString("D"));
        (await ClaimAsync(w.Person, GroupClaims.All)).Should().BeEquivalentTo(security.ToString("D"), team.ToString("D"));
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    private sealed record World(Guid Tenant, string Domain, string Admin, Guid Person, Guid Second, Guid Guest)
    {
        public string Address(string local) => $"{local}@{Domain}";
    }

    private async Task<World> WorldAsync()
    {
        var slug = "cg" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var (tenant, person, second, guest) = await WriterAsync(async w =>
        {
            var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(t, domain, true, true, Actor.System, default);
            async Task<Guid> Person(string local) => (await w.CreateUserAsync(t, new NewUser($"{local}@{domain}", local + " " + slug, Password: StackFixture.UserPassword), Actor.System, default)).Id;
            await w.AssignAdminRoleAsync(t, await Person("chief"), BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
            return (t, await Person("ann"), await Person("bob"), await Person("visitor"));
        });
        await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == guest)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.AccountType, AccountType.Guest).SetProperty(x => x.InvitationState, BlueID.Application.Guests.GuestStates.Accepted)));
        return new World(tenant, domain, await stack.CookieOfAsync("chief@" + domain), person, second, guest);
    }

    private async Task<JsonElement> CreateAsync(World w, string name, object body)
    {
        var (status, answer) = await stack.ApiAsync(w.Admin, HttpMethod.Post, Groups, body);
        ((int)status).Should().BeInRange(200, 201, name + ": " + answer);
        return answer.GetProperty("data");
    }

    private Task<List<Guid>> MembersAsync(Guid group) => DbAsync(db => db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == group && m.DeletedAt == null)
        .Select(m => m.MemberUserId ?? m.MemberGroupId!.Value).ToListAsync());

    private async Task<IReadOnlyList<string>?> ClaimAsync(Guid user, GroupClaims kind)
    {
        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var person = await db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == user);
        // A resource of this test only: gone with the transaction.
        await using var temporary = await db.Database.BeginTransactionAsync();
        var resource = new ApiResource { Identifier = $"https://{Guid.NewGuid():N}.test", Name = "Groups", GroupClaims = kind };
        db.ApiResources.Add(resource);
        await db.SaveChangesAsync();
        return (await scope.ServiceProvider.GetRequiredService<DirectoryClaims>().ForUserAsync(person, resource.Identifier, default)).Groups;
    }

    private async Task<string?> RefusedAsync(Func<IDirectoryWriter, Task> work)
    {
        await using var scope = stack.WebScope();
        var refused = await FluentActions.Awaiting(() => work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>())).Should().ThrowAsync<AppException>();
        return refused.Which.Code;
    }

    private async Task<JsonElement> OkAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, answer.ToString());
        return answer.GetProperty("data");
    }

    private async Task<(HttpStatusCode Status, string? Code)> CodeAsync(string cookie, HttpMethod method, string path, object body)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        return (status, answer.GetProperty("errors")[0].GetProperty("code").GetString());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }
}
