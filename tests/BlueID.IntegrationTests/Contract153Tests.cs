using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.53 (docs/05 8.7, 13.27; docs/00 D131), B-45 of BlueAdmin: members take over groups without an owner.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract153Tests(StackFixture stack)
{
    private const string Scope = "directory.groups.owner_claims";

    [Fact]
    public async Task A_member_takes_over_a_group_without_an_owner_with_their_own_link_once()
    {
        var w = await WorldAsync();
        var answer = await IssueAsync(w, w.People[0], w.People[1], w.Outsider, w.Disabled);
        answer.Links.Keys.Should().BeEquivalentTo([w.People[0], w.People[1]]);
        answer.Skipped.Should().BeEquivalentTo(new Dictionary<Guid, string> { [w.Outsider] = "not_member", [w.Disabled] = "not_eligible" });
        var url = new Uri(answer.Links[w.People[0]]);
        (url.GetLeftPart(UriPartial.Authority), url.AbsolutePath).Should().Be((StackFixture.Issuer.TrimEnd('/'), "/portal/claim-group"));

        // Only the person it was made for; the page says what it is about.
        var (first, second) = (CodeOf(answer.Links[w.People[0]]), CodeOf(answer.Links[w.People[1]]));
        Code(await MineAsync(w.Cookies[1], "view", first)).Should().Be("owner_claim_invalid");
        Code(await MineAsync(w.Cookies[1], "accept", first)).Should().Be("owner_claim_invalid");
        Code(await MineAsync(w.Cookies[0], "view", "nonsense")).Should().Be("owner_claim_invalid");
        var view = (await MineAsync(w.Cookies[0], "view", first)).Body.GetProperty("data");
        view.GetProperty("groupName").GetString().Should().Be("Orphans");
        view.GetProperty("hasOwner").GetBoolean().Should().BeFalse();

        // A new link replaces the one before.
        var again = CodeOf((await IssueAsync(w, w.People[0])).Links[w.People[0]]);
        Code(await MineAsync(w.Cookies[0], "accept", first)).Should().Be("owner_claim_invalid");

        // Both say yes at the same moment: one owner.
        var results = await Task.WhenAll(MineAsync(w.Cookies[0], "accept", again), MineAsync(w.Cookies[1], "accept", second));
        results.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1);
        Code(results.Single(r => r.Status != HttpStatusCode.OK)).Should().Be("group_has_owner");
        (await OwnersAsync(w)).Should().HaveCount(1);
        var winner = results[0].Status == HttpStatusCode.OK ? 0 : 1;
        Code(await MineAsync(w.Cookies[winner], "accept", winner == 0 ? again : second)).Should().Be("owner_claim_invalid", "a link works once");
        (await MineAsync(w.Cookies[1 - winner], "view", winner == 0 ? second : again)).Body.GetProperty("data").GetProperty("hasOwner").GetBoolean().Should().BeTrue();
        Code(await PostAsync(w, new { userIds = new[] { w.People[2] } })).Should().Be("group_has_owner");
        (await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == w.Group && e.EventType == "group.updated").Select(e => e.Payload).ToListAsync()))
            .Should().Contain(p => p.Contains("owners"));

        // The owner's account is deleted: the group can be taken over again.
        await WriterAsync(x => x.DeleteUserAsync(w.Tenant, w.People[winner], Actor.System, default));
        (await IssueAsync(w, w.People[2])).Links.Should().ContainKey(w.People[2]);
    }

    [Fact]
    public async Task Who_said_no_is_not_asked_again_and_old_links_and_former_members_are_refused()
    {
        var w = await WorldAsync();
        var codes = (await IssueAsync(w, [.. w.People])).Links.ToDictionary(l => l.Key, l => CodeOf(l.Value));
        (await MineAsync(w.Cookies[0], "decline", codes[w.People[0]])).Status.Should().Be(HttpStatusCode.OK);
        Code(await MineAsync(w.Cookies[0], "accept", codes[w.People[0]])).Should().Be("owner_claim_invalid");
        (await IssueAsync(w, w.People[0])).Skipped.Should().Contain(w.People[0], "declined");

        await WriterAsync(x => x.RemoveMemberAsync(w.Tenant, w.Group, w.People[1], Actor.System, default));
        Code(await MineAsync(w.Cookies[1], "accept", codes[w.People[1]])).Should().Be("owner_claim_invalid", "no longer a member");

        await DbAsync(db => db.GroupOwnerClaims.IgnoreQueryFilters().Where(c => c.UserId == w.People[2]).ExecuteUpdateAsync(c => c.SetProperty(x => x.ExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1))));
        Code(await MineAsync(w.Cookies[2], "view", codes[w.People[2]])).Should().Be("owner_claim_invalid");
        Code(await MineAsync(w.Cookies[2], "accept", codes[w.People[2]])).Should().Be("owner_claim_invalid");
        (await OwnersAsync(w)).Should().BeEmpty();

        Code(await PostAsync(w, new { userIds = Array.Empty<Guid>() })).Should().Be("owner_claim_people_invalid");
        Code(await PostAsync(w, new { userIds = new[] { w.People[2] }, expiresInDays = 31 })).Should().Be("owner_claim_days_invalid");
        (await stack.ApiAsync(w.Cookies[2], HttpMethod.Post, $"/admin/v1/groups/{w.Group}/owner-claims", new { userIds = new[] { w.People[2] } })).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Dynamic_and_privileged_groups_stay_with_administrators()
    {
        var w = await WorldAsync();
        await WriterAsync(async x =>
        {
            var resource = await DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => new { r.Id, r.AppRoles }).SingleAsync());
            var role = JsonDocument.Parse(resource.AppRoles).RootElement[0].EnumerateObject().First(p => p.Name.Equals("value", StringComparison.OrdinalIgnoreCase)).Value.GetString()!;
            await x.AssignAppRoleAsync(w.Tenant, resource.Id, role, new RoleHolder(null, w.Group), Actor.System, default);
        });
        Code(await PostAsync(w, new { userIds = new[] { w.People[0] } })).Should().Be("group_privileged");
        var dynamic = Guid.Empty;
        await WriterAsync(async x => dynamic = (await x.CreateGroupAsync(w.Tenant,
            new NewGroup("Rule", Membership: GroupMembership.Dynamic, DynamicRule: "accountEnabled eq true"), Actor.System, default)).Id);
        Code(await stack.ApiAsync(w.Admin, HttpMethod.Post, $"/admin/v1/groups/{dynamic}/owner-claims", new { userIds = new[] { w.People[0] } })).Should().Be("group_managed_elsewhere");
    }

    [Fact]
    public async Task The_admin_center_makes_links_without_anyone_signed_in_and_nobody_else_does()
    {
        var w = await WorldAsync();
        var token = await AppTokenAsync("blueadmin", "admin-test", stack.AdminKey, Scope, w.Tenant);
        token.Status.Should().Be(HttpStatusCode.OK, token.Body.ToString());
        var world = new DirectoryWorld(stack);
        var path = $"/directory/v1/groups/{w.Group}/ownerClaims";
        var (status, body, _) = await world.CallAsync(token.AccessToken!, HttpMethod.Post, path, new { userIds = new[] { w.People[0] } });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        (await MineAsync(w.Cookies[0], "accept", CodeOf(body.GetProperty("data").GetProperty("links")[0].GetProperty("url").GetString()!))).Status.Should().Be(HttpStatusCode.OK);
        (await OwnersAsync(w)).Should().Equal(w.People[0]);

        // The scope writes nothing else and reads nothing; another tenant's group is unknown to this tenant's token.
        (await world.CallAsync(token.AccessToken!, HttpMethod.Post, $"/directory/v1/groups/{w.Group}/members", new { userId = w.Outsider })).Status.Should().Be(HttpStatusCode.Forbidden);
        (await world.CallAsync(token.AccessToken!, HttpMethod.Get, $"/directory/v1/groups/{w.Group}")).Status.Should().Be(HttpStatusCode.Forbidden);
        var other = await WorldAsync();
        (await world.CallAsync(token.AccessToken!, HttpMethod.Post, $"/directory/v1/groups/{other.Group}/ownerClaims", new { userIds = new[] { other.People[0] } })).Status.Should().Be(HttpStatusCode.NotFound);
        (await world.CallAsync(await world.AppTokenAsync(), HttpMethod.Post, path, new { userIds = new[] { w.People[1] } })).Status.Should().Be(HttpStatusCode.Forbidden, "directory.readwrite.all is not enough");

        var app = await stack.ApiAsync(w.Admin, HttpMethod.Post, "/admin/v1/applications", new { name = "Claimer", kind = "confidential", redirectUris = new[] { OAuthHelper.Redirect }, scopes = new[] { Scope } });
        app.Body.ToString().Should().Contain("scope_product_only");
    }

    private Task<TokenResult> AppTokenAsync(string client, string kid, RSA key, string scope, Guid tenant) => new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
    {
        ["grant_type"] = "client_credentials", ["client_id"] = client, ["resource"] = DirectoryWorld.DirectoryResource, ["scope"] = scope, ["tenant"] = tenant.ToString("D"),
        ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ["client_assertion"] = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = client, Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
            Claims = new Dictionary<string, object> { ["sub"] = client, ["jti"] = Guid.NewGuid().ToString("N") },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key) { KeyId = kid }, SecurityAlgorithms.RsaSha256),
        }),
    });

    private sealed record World(Guid Tenant, string Admin, Guid Group, List<Guid> People, List<string> Cookies, Guid Outsider, Guid Disabled);

    private async Task<World> WorldAsync()
    {
        var slug = "oc" + Guid.NewGuid().ToString("N")[..8];
        Guid tenant = default, group = default, outsider = default, disabled = default;
        var people = new List<Guid>();
        await WriterAsync(async x =>
        {
            tenant = (await x.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await x.AddDomainAsync(tenant, slug + ".test", true, true, Actor.System, default);
            async Task<Guid> Add(string name) => (await x.CreateUserAsync(tenant, new NewUser($"{name}@{slug}.test", "P " + name, Password: StackFixture.UserPassword), Actor.System, default)).Id;
            await x.AssignAdminRoleAsync(tenant, await Add("chief"), AdminRoles.GlobalAdmin, Actor.System, default);
            group = (await x.CreateGroupAsync(tenant, new NewGroup("Orphans"), Actor.System, default)).Id;
            foreach (var name in new[] { "ann", "bob", "cat" })
            {
                people.Add(await Add(name));
                await x.AddMemberAsync(tenant, group, people[^1], null, Actor.System, default);
            }

            (outsider, disabled) = (await Add("out"), await Add("off"));
            await x.AddMemberAsync(tenant, group, disabled, null, Actor.System, default);
        });
        await DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == disabled).ExecuteUpdateAsync(u => u.SetProperty(x => x.Status, UserStatus.Disabled)));
        var cookies = new List<string>();
        foreach (var name in new[] { "ann", "bob", "cat" })
        {
            cookies.Add(await stack.CookieOfAsync($"{name}@{slug}.test"));
        }

        return new World(tenant, await stack.CookieOfAsync($"chief@{slug}.test"), group, people, cookies, outsider, disabled);
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> PostAsync(World w, object body) => stack.ApiAsync(w.Admin, HttpMethod.Post, $"/admin/v1/groups/{w.Group}/owner-claims", body);

    private async Task<(Dictionary<Guid, string> Links, Dictionary<Guid, string> Skipped)> IssueAsync(World w, params Guid[] people)
    {
        var (status, body) = await PostAsync(w, new { userIds = people });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        Dictionary<Guid, string> Read(string list, string value) => body.GetProperty("data").GetProperty(list).EnumerateArray()
            .ToDictionary(x => x.GetProperty("userId").GetGuid(), x => x.GetProperty(value).GetString()!);
        return (Read("links", "url"), Read("skipped", "code"));
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> MineAsync(string cookie, string action, string code) =>
        stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/owner-claims/" + action, new { code });

    private Task<List<Guid>> OwnersAsync(World w) => DbAsync(db => db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == w.Group && o.DeletedAt == null).Select(o => o.UserId).ToListAsync());

    private static string CodeOf(string url) => url[(url.IndexOf("code=", StringComparison.Ordinal) + 5)..];

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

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
