using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.89 (docs/05 7.2, 8.7, 13.62; docs/00 D171), B-61 of BlueAdmin: one switch over guests in every collaboration group.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract189Tests(StackFixture stack)
{
    private const string Groups = "/admin/v1/groups";
    private const string Policy = "/admin/v1/policies/collaboration-groups";

    [Fact]
    public async Task The_switch_keeps_new_guests_out_of_every_collaboration_group_and_says_so_to_the_products()
    {
        var w = await WorldAsync();
        async Task<Guid> New(string name, object body) => (await CreateAsync(w, name, body)).GetProperty("id").GetGuid();
        var open = await New("open", new { displayName = "Open", type = "COLLABORATION", mail = w.Address("open"), allowGuests = true });
        var second = await New("second", new { displayName = "Second", type = "COLLABORATION", mail = w.Address("second"), allowGuests = true });
        var closed = await New("closed", new { displayName = "Closed", type = "COLLABORATION", mail = w.Address("closed") });
        var security = await New("security", new { displayName = "Security", type = "SECURITY" });
        (await OkAsync(w.Admin, HttpMethod.Get, Policy)).GetProperty("guestsMayAccess").GetBoolean().Should().BeTrue("nothing was set");
        (await AccessAsync(w, open, closed, security)).Should().Equal([true, true, null], "whether new guests may join is another question");
        await OkAsync(w.Admin, HttpMethod.Post, $"{Groups}/{open}/members", new { userId = w.Guest });

        (await CodeAsync(w.Admin, HttpMethod.Put, Policy, new { })).Should().Be((HttpStatusCode.BadRequest, "policy_value_invalid"));
        (await OkAsync(w.Admin, HttpMethod.Put, Policy, new { guestsMayAccess = false })).GetProperty("guestsMayAccess").GetBoolean().Should().BeFalse();
        await OkAsync(w.Admin, HttpMethod.Put, Policy, new { guestsMayAccess = false });
        (await AccessAsync(w, open, closed, security)).Should().Equal(false, false, null);
        (await OkAsync(w.Admin, HttpMethod.Get, $"{Groups}/{open}")).GetProperty("allowGuests").GetBoolean().Should().BeTrue("the group's own setting stays");
        (await MembersAsync(open)).Should().Equal([w.Guest], "who is in stays in");
        (await CodeAsync(w.Admin, HttpMethod.Post, $"{Groups}/{second}/members", new { userId = w.Guest })).Should().Be((HttpStatusCode.UnprocessableEntity, "group_guests_not_allowed"));
        (await RefusedAsync(x => x.ChangeMembersAsync(w.Tenant, second, [w.Second, w.Guest], [], [], Actor.System, default))).Should().Be("group_guests_not_allowed");
        await OkAsync(w.Admin, HttpMethod.Post, $"{Groups}/{second}/members", new { userId = w.Person });
        await OkAsync(w.Admin, HttpMethod.Post, $"{Groups}/{security}/members", new { userId = w.Guest });

        // Another organisation is not touched, and the naming and expiry policy, kept in the same row, neither.
        var other = await WorldAsync();
        var theirs = (await CreateAsync(other, "open", new { displayName = "Open", type = "COLLABORATION", mail = other.Address("open"), allowGuests = true })).GetProperty("id").GetGuid();
        (await AccessAsync(other, theirs)).Should().Equal(true);
        var naming = await OkAsync(w.Admin, HttpMethod.Get, "/admin/v1/policies/groups");
        await OkAsync(w.Admin, HttpMethod.Put, "/admin/v1/policies/groups", naming);
        (await OkAsync(w.Admin, HttpMethod.Get, Policy)).GetProperty("guestsMayAccess").GetBoolean().Should().BeFalse("saving the other policy leaves the switch");

        await OkAsync(w.Admin, HttpMethod.Put, Policy, new { guestsMayAccess = true });
        (await AccessAsync(w, open, closed, security)).Should().Equal([true, true, null], "whether new guests may join is another question");
        (await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.TenantId == w.Tenant && e.EventType == "tenant.collaboration_groups_changed").OrderBy(e => e.Id)
            .Select(e => e.Payload).ToListAsync())).Select(p => JsonDocument.Parse(p).RootElement.GetProperty("guestsMayAccess").GetBoolean())
            .Should().BeEquivalentTo([false, true], "one event for each change, none for saying it again");
    }

    [Fact]
    public async Task A_rule_keeps_the_guests_it_has_takes_no_new_ones_and_catches_up_afterwards()
    {
        var w = await WorldAsync();
        var team = (await CreateAsync(w, "team", new
        {
            displayName = "Team", type = "COLLABORATION", mail = w.Address("team"), allowGuests = true, membership = "DYNAMIC", dynamicRule = "department eq \"Sales\"",
        })).GetProperty("id").GetGuid();
        var late = (await WriterAsync(x => x.CreateUserAsync(w.Tenant, new NewUser(w.Address("late"), "Late Guest", Password: StackFixture.UserPassword), Actor.System, default))).Id;
        await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == late).ExecuteUpdateAsync(u => u.SetProperty(x => x.AccountType, AccountType.Guest)));
        Task Sales(Guid person) => OkAsync(w.Admin, HttpMethod.Patch, $"/admin/v1/users/{person}", new { department = "Sales" });
        await Sales(w.Guest);
        (await MembersAsync(team)).Should().Equal(w.Guest);

        await OkAsync(w.Admin, HttpMethod.Put, Policy, new { guestsMayAccess = false });
        await Sales(late);
        await Sales(w.Person);
        (await MembersAsync(team)).Should().BeEquivalentTo([w.Guest, w.Person]);
        // The whole group worked out again: the same answer.
        await OkAsync(w.Admin, HttpMethod.Patch, $"{Groups}/{team}", new { dynamicRule = "department eq \"Sales\" and accountEnabled eq true" });
        (await MembersAsync(team)).Should().BeEquivalentTo([w.Guest, w.Person]);

        await OkAsync(w.Admin, HttpMethod.Put, Policy, new { guestsMayAccess = true });
        (await MembersAsync(team)).Should().BeEquivalentTo([w.Guest, w.Person, late]);
    }

    private async Task<List<bool?>> AccessAsync(World w, params Guid[] groups)
    {
        var all = new List<bool?>();
        foreach (var g in groups)
        {
            var access = (await OkAsync(w.Admin, HttpMethod.Get, $"{Groups}/{g}")).GetProperty("guestAccess");
            all.Add(access.ValueKind == JsonValueKind.Null ? null : access.GetBoolean());
        }

        return all;
    }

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
