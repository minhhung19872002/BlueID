using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Apps;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.68 (docs/05 13.42, docs/00 D147): the groups assigned to an application are pushed with their people.</summary>
public sealed partial class Phase11Tests
{
    /// <summary>Users and groups of an application: POST, PUT, PATCH active, and lookup by the quoted name in the filter.</summary>
    private sealed class FakeGroupApp : HttpMessageHandler
    {
        public ConcurrentDictionary<string, JsonObject> Users { get; } = new();
        public ConcurrentDictionary<string, JsonObject> Groups { get; } = new();
        public int GroupWrites;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var parts = request.RequestUri!.AbsolutePath.Split("/scim/v2/")[1].Split('/');
            var (store, key) = parts[0] == "Groups" ? (Groups, "displayName") : (Users, "userName");
            var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))!.AsObject();
            if (request.Method == HttpMethod.Get)
            {
                var filter = Uri.UnescapeDataString(request.RequestUri.Query["?filter=".Length..]);
                filter.Should().StartWith(key + " eq \"").And.EndWith("\"");
                var name = filter[(key.Length + 5)..^1];
                return Json(HttpStatusCode.OK, new JsonObject { ["Resources"] = new JsonArray([.. store.Values.Where(x => x[key]!.ToString() == name).Select(x => (JsonNode)x.DeepClone())]) });
            }

            if (parts[0] == "Groups")
            {
                Interlocked.Increment(ref GroupWrites);
                body!["members"]!.AsArray().Select(m => m!["value"]!.ToString()).All(Users.ContainsKey).Should().BeTrue("members are named by the application's own ids");
            }

            if (request.Method == HttpMethod.Post)
            {
                var id = Guid.NewGuid().ToString("N");
                body!["id"] = id;
                store[id] = body;
                return Json(HttpStatusCode.Created, body);
            }

            if (!store.TryGetValue(parts[1], out var existing))
            {
                return Json(HttpStatusCode.NotFound, new JsonObject { ["detail"] = "not found" });
            }

            if (request.Method == HttpMethod.Put)
            {
                body!["id"] = parts[1];
                store[parts[1]] = body;
                return Json(HttpStatusCode.OK, body);
            }

            existing["active"] = false;
            return Json(HttpStatusCode.OK, existing);
        }

        public IEnumerable<string> PeopleOf(string group) => Groups.Values.Single(g => g["displayName"]!.ToString() == group && g["externalId"] is not null)["members"]!.AsArray()
            .Select(m => Users[m!["value"]!.ToString()]["userName"]!.ToString());

        private static HttpResponseMessage Json(HttpStatusCode s, JsonNode body) => new(s) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/scim+json") };
    }

    [Fact]
    public async Task Assigned_groups_are_pushed_with_their_people_and_emptied_when_unassigned()
    {
        var tenant = await TenantAsync();
        var target = new FakeGroupApp();
        const string sales = "Kinh doanh miền Bắc", admins = "Administrators";
        stack.OutboundTarget = target;
        try
        {
            Guid appId, salesId, nested, adminsId, mai, long_, provisioning;
            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                async Task<Guid> PersonAsync(string n) => (await w.CreateUserAsync(tenant, new NewUser($"{n}.push@{Domain}", n + " Push", Password: StackFixture.UserPassword), Actor.System, default)).Id;
                async Task<Guid> GroupAsync(string n) => (await w.CreateGroupAsync(tenant, new NewGroup(n), Actor.System, default)).Id;
                (mai, long_) = (await PersonAsync("mai"), await PersonAsync("long"));
                (salesId, nested, adminsId) = (await GroupAsync(sales), await GroupAsync("Nested push"), await GroupAsync(admins));
                await w.AddMemberAsync(tenant, salesId, mai, null, Actor.System, default);
                await w.AddMemberAsync(tenant, salesId, null, nested, Actor.System, default);
                await w.AddMemberAsync(tenant, nested, long_, null, Actor.System, default);
                await w.AddMemberAsync(tenant, adminsId, long_, null, Actor.System, default);
                appId = (await w.SaveSamlApplicationAsync(tenant, null, "CRM groups", "https://crm.apps11.example", "https://crm.apps11.example/acs",
                    SamlNameIdFormat.Email, "[]", true, true, Actor.System, default)).Id;
                await w.AssignAppAsync(tenant, appId, null, salesId, Actor.System, default);
                await w.AssignAppAsync(tenant, appId, null, adminsId, Actor.System, default);
            }

            // The application's own Administrators group: never taken over because of its name.
            target.Groups["own"] = new JsonObject { ["id"] = "own", ["displayName"] = admins, ["members"] = new JsonArray() };
            var admin = await stack.CookieOfAsync(Admin);
            async Task SaveAsync(bool? pushGroups) => (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
                new { targetUrl = "https://crm.apps11.example/scim/v2", token = "crm-token", enabled = true, pushGroups })).Status.Should().Be(HttpStatusCode.OK);
            await SaveAsync(null);
            await using (var scope = stack.WebScope())
            {
                provisioning = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().OutboundProvisionings.IgnoreQueryFilters().Where(o => o.AppId == appId).Select(o => o.Id).SingleAsync();
            }

            var push = stack.Web.Services.GetRequiredService<OutboundScim>();
            (await push.RunAsync(provisioning, default)).Created.Should().Be(2);
            target.GroupWrites.Should().Be(0, "groups are pushed only when chosen");

            await SaveAsync(true);
            var first = await push.RunAsync(provisioning, default);
            (first.GroupsCreated, first.Failed).Should().Be((1, 1));
            first.Errors.Should().ContainSingle().Which.Should().StartWith(admins + ": the application already has a group of this name");
            target.Groups["own"]["members"]!.AsArray().Should().BeEmpty();
            target.PeopleOf(sales).Should().BeEquivalentTo([$"mai.push@{Domain}", $"long.push@{Domain}"], "people of nested groups are in it too");

            // A run that created the group but could not remember it: found again by the BlueID id, not doubled.
            await using (var scope = stack.WebScope())
            {
                (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ProvisionedGroups.IgnoreQueryFilters().Where(g => g.GroupId == salesId).ExecuteDeleteAsync()).Should().Be(1);
                await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().UnassignAppAsync(tenant,
                    await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().AppAssignments.IgnoreQueryFilters().Where(a => a.AppId == appId && a.GroupId == adminsId).Select(a => a.Id).SingleAsync(),
                    Actor.System, default);
            }

            (await push.RunAsync(provisioning, default)).Failed.Should().Be(0);
            target.Groups.Should().HaveCount(2);
            var writes = target.GroupWrites;
            await push.RunAsync(provisioning, default);
            target.GroupWrites.Should().Be(writes, "nothing changed, nothing is sent");

            // Someone leaves: switched off at the application and out of the group there.
            await using (var scope = stack.WebScope())
            {
                await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(tenant, long_, false, "test", Actor.System, default);
            }

            var third = await push.RunAsync(provisioning, default);
            (third.Deactivated, third.GroupsUpdated, third.Failed).Should().Be((1, 1, 0));
            target.PeopleOf(sales).Should().Equal($"mai.push@{Domain}");

            // Deleted at the application: reported once, created again by the next run.
            await using (var scope = stack.WebScope())
            {
                await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(tenant, long_, true, "test", Actor.System, default);
            }

            foreach (var g in target.Groups.Where(g => g.Key != "own").ToList())
            {
                target.Groups.TryRemove(g.Key, out _);
            }

            (await push.RunAsync(provisioning, default)).Failed.Should().Be(1);
            (await push.RunAsync(provisioning, default)).GroupsCreated.Should().Be(1);
            target.PeopleOf(sales).Should().HaveCount(2);

            // BUG-166: an account removed at the application is created again, not reported as an error for ever.
            var gone = target.Users.Single(u => u.Value["userName"]!.ToString() == $"mai.push@{Domain}").Key;
            target.Users.TryRemove(gone, out _);
            await using (var scope = stack.WebScope())
            {
                await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().UpdateUserAsync(tenant, mai, new UserPatch(JobTitle: "Lead"), Actor.System, default);
            }

            (await push.RunAsync(provisioning, default)).Failed.Should().Be(1);
            var healed = await push.RunAsync(provisioning, default);
            (healed.Created, healed.Failed).Should().Be((1, 0), string.Join(" | ", healed.Errors));
            target.PeopleOf(sales).Should().HaveCount(2);

            // BUG-167: another application at a new address may use the same ids for other people: nobody there is overwritten.
            var other = new FakeGroupApp();
            foreach (var id in target.Users.Keys)
            {
                other.Users[id] = new JsonObject { ["id"] = id, ["userName"] = "stranger-" + id };
            }

            stack.OutboundTarget = other;
            (await stack.ApiAsync(admin, HttpMethod.Put, $"/admin/v1/enterprise-apps/{appId}/provisioning",
                new { targetUrl = "https://crm2.apps11.example/scim/v2", token = "crm2-token", enabled = true })).Status.Should().Be(HttpStatusCode.OK);
            var moved = await push.RunAsync(provisioning, default);
            (moved.Created, moved.Updated, moved.GroupsCreated, moved.Failed).Should().Be((2, 0, 1, 0), string.Join(" | ", moved.Errors));
            other.Users.Values.Count(u => u["userName"]!.ToString().StartsWith("stranger-", StringComparison.Ordinal)).Should().Be(target.Users.Count);
            target = other;

            // BUG-168: an application whose token cannot be read is reported and does not stop the others, whichever comes first.
            var stuck = new List<Guid>();
            await using (var scope = stack.WebScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
                foreach (var id in new[] { Guid.Parse("00000000-0000-0000-0000-0000000000a1"), Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffa1") })
                {
                    db.OutboundProvisionings.Add(new OutboundProvisioning { Id = id, TenantId = tenant, AppId = Guid.NewGuid(), TargetUrl = "https://stuck.apps11.example/scim", TokenCiphertext = [1] });
                    stuck.Add(id);
                }

                await db.SaveChangesAsync();
                await db.OutboundProvisionings.IgnoreQueryFilters().Where(o => o.Id == provisioning).ExecuteUpdateAsync(o => o.SetProperty(x => x.LastRunAt, (DateTimeOffset?)null));
            }

            await push.RunOnceAsync(default);
            await using (var scope = stack.WebScope())
            {
                var all = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().OutboundProvisionings.IgnoreQueryFilters();
                (await all.Where(o => o.Id == provisioning).Select(o => o.LastRunAt).SingleAsync()).Should().NotBeNull("it ran");
                (await all.Where(o => stuck.Contains(o.Id)).Select(o => o.LastReport).ToListAsync()).Should().HaveCount(2).And.OnlyContain(r => r!.Contains("the run stopped"));
                await all.Where(o => stuck.Contains(o.Id)).ExecuteDeleteAsync();
            }

            // The group is deleted in BlueID: nobody stays in it there, the group itself stays.
            await using (var scope = stack.WebScope())
            {
                await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().DeleteGroupAsync(tenant, salesId, Actor.System, default);
            }

            (await push.RunAsync(provisioning, default)).GroupsEmptied.Should().Be(1);
            target.PeopleOf(sales).Should().BeEmpty();
            (await push.RunAsync(provisioning, default)).GroupsEmptied.Should().Be(0);
            var dto = (await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/enterprise-apps")).Body.GetProperty("data").GetProperty("saml").EnumerateArray()
                .Single(a => a.GetProperty("id").GetGuid() == appId).GetProperty("provisioning");
            dto.GetProperty("pushGroups").GetBoolean().Should().BeTrue();
            dto.GetProperty("lastReport").GetProperty("groupsEmptied").ValueKind.Should().Be(JsonValueKind.Number);
        }
        finally
        {
            stack.OutboundTarget = null;
        }
    }
}
