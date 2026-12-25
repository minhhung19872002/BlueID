using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.78 (docs/05 13.51, BUG-201): my groups say which ones I can leave, and groups I am in already are not offered again.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract178Tests(StackFixture stack)
{
    [Fact]
    public async Task Only_groups_I_am_in_directly_can_be_left_and_no_group_is_offered_twice()
    {
        const string upn = "nested@leave178.test";
        Guid team, company, everyone, club;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var tenant = await w.CreateTenantAsync("Leave 178", "leave178", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, "leave178.test", true, true, Actor.System, default);
            var person = await w.CreateUserAsync(tenant.Id, new NewUser(upn, "Nested Person", Password: StackFixture.UserPassword), Actor.System, default);
            team = (await w.CreateGroupAsync(tenant.Id, new NewGroup("Team", Visibility: GroupVisibility.Public), Actor.System, default)).Id;
            company = (await w.CreateGroupAsync(tenant.Id, new NewGroup("Company", Visibility: GroupVisibility.Public), Actor.System, default)).Id;
            club = (await w.CreateGroupAsync(tenant.Id, new NewGroup("Club", Visibility: GroupVisibility.Public), Actor.System, default)).Id;
            everyone = (await w.CreateGroupAsync(tenant.Id, new NewGroup("Everyone", Membership: GroupMembership.Dynamic, DynamicRule: "accountType eq \"MEMBER\""),
                Actor.System, default)).Id;
            await w.AddMemberAsync(tenant.Id, team, person.Id, null, Actor.System, default);
            await w.AddMemberAsync(tenant.Id, company, null, team, Actor.System, default);
        }

        var me = await stack.CookieOfAsync(upn);
        var mine = await ListAsync(me, "/me/v1/groups");
        mine.ToDictionary(g => g.GetProperty("id").GetGuid(), g => g.GetProperty("canLeave").GetBoolean()).Should().BeEquivalentTo(
            new Dictionary<Guid, bool> { [team] = true, [company] = false, [everyone] = false });
        (await ListAsync(me, "/me/v1/groups/joinable")).Select(g => g.GetProperty("id").GetGuid()).Should().Equal([club], "the company is reached through the team");

        // What canLeave says is what leaving does.
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{company}/leave")).Status.Should().Be(HttpStatusCode.NotFound);
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{everyone}/leave")).Status.Should().Be(HttpStatusCode.UnprocessableEntity);
        (await stack.ApiAsync(me, HttpMethod.Post, $"/me/v1/groups/{team}/leave")).Status.Should().Be(HttpStatusCode.OK);
        (await ListAsync(me, "/me/v1/groups")).Select(g => g.GetProperty("id").GetGuid()).Should().Equal(everyone);
        (await ListAsync(me, "/me/v1/groups/joinable")).Select(g => g.GetProperty("id").GetGuid()).Should().BeEquivalentTo([club, company, team]);
    }

    private async Task<List<JsonElement>> ListAsync(string cookie, string path)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, path);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return [.. body.GetProperty("data").EnumerateArray()];
    }
}
