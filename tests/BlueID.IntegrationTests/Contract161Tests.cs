using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.61 (docs/05 13.35, docs/00 D139, docs/13 row 3d): asking to join a private group.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract161Tests(StackFixture stack)
{
    [Fact]
    public async Task A_member_asks_the_owner_lets_them_in_and_a_closed_group_stays_unknown()
    {
        var t = await TenantAsync();
        var (owner, ann, bob) = (await PersonAsync(t, "keeper"), await PersonAsync(t, "ann"), await PersonAsync(t, "bob"));
        var (o, a, b) = (await stack.CookieOfAsync(owner.UserPrincipalName), await stack.CookieOfAsync(ann.UserPrincipalName), await stack.CookieOfAsync(bob.UserPrincipalName));
        var group = await GroupAsync(t, "Merger plan", GroupVisibility.Private, owner);

        // Closed: not in the list, and asking tells nothing.
        (await RequestableAsync(a)).Should().BeEmpty();
        var closed = await AskAsync(a, group, "please");
        closed.Status.Should().Be(HttpStatusCode.NotFound);
        Code(closed).Should().Be(Code(await AskAsync(a, Guid.NewGuid(), "please"))).And.Be("group_not_found");
        // Only an owner opens it.
        Code(await stack.ApiAsync(a, HttpMethod.Put, Path(group), new { enabled = true })).Should().Be("group_not_found");
        Data(await stack.ApiAsync(o, HttpMethod.Put, Path(group), new { enabled = true }));

        (await RequestableAsync(a)).Should().ContainSingle().Which.GetProperty("requestedAt").ValueKind.Should().Be(JsonValueKind.Null);
        // Two clicks at once: one request, one mail.
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => AskAsync(a, group, "I work on it")));
        Data(await AskAsync(a, group, "I work on it since May"));
        Data(await AskAsync(b, group, null));
        (await RequestableAsync(a)).Single().GetProperty("requestedAt").ValueKind.Should().Be(JsonValueKind.String);
        (await stack.MailToAsync(owner.UserPrincipalName)).Count(m => m.Subject.Contains("Person ann") && m.Subject.Contains("Merger plan")).Should().Be(1);

        Code(await stack.ApiAsync(a, HttpMethod.Get, Path(group))).Should().Be("group_not_found", "only owners see who asked");
        var waiting = Data(await stack.ApiAsync(o, HttpMethod.Get, Path(group))).EnumerateArray().ToList();
        waiting.Should().HaveCount(2);
        var annRequest = waiting.Single(r => r.GetProperty("userId").GetGuid() == ann.Id);
        annRequest.GetProperty("reason").GetString().Should().Be("I work on it since May");
        Data(await stack.ApiAsync(o, HttpMethod.Get, "/me/v1/groups/owned")).EnumerateArray().Single().GetProperty("waitingJoinRequests").GetInt32().Should().Be(2);

        // Two owners at once: one decision.
        var approve = $"{Path(group)}/{annRequest.GetProperty("id").GetGuid()}/approve";
        Code(await stack.ApiAsync(a, HttpMethod.Post, approve, new { })).Should().Be("group_not_found", "nobody lets themselves in");
        var both = await Task.WhenAll(stack.ApiAsync(o, HttpMethod.Post, approve, new { message = "welcome" }), stack.ApiAsync(o, HttpMethod.Post, approve, new { }));
        both.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1);
        (await MembersAsync(group)).Should().Equal(ann.Id);
        (await stack.MailToAsync(ann.UserPrincipalName)).Should().Contain(m => m.Subject.Contains("Merger plan"));
        (await RequestableAsync(a)).Should().BeEmpty();
        Code(await AskAsync(a, group, null)).Should().Be("member_exists");

        // A refusal holds for a week.
        var bobRequest = waiting.Single(r => r.GetProperty("userId").GetGuid() == bob.Id).GetProperty("id").GetGuid();
        Data(await stack.ApiAsync(o, HttpMethod.Post, $"{Path(group)}/{bobRequest}/deny", new { message = "not now" }));
        Code(await stack.ApiAsync(o, HttpMethod.Post, $"{Path(group)}/{bobRequest}/approve", new { })).Should().Be("group_join_request_decided");
        Code(await AskAsync(b, group, null)).Should().Be("group_join_refused");
        await AgeAsync(bob.Id, 8);
        Data(await AskAsync(b, group, null));

        // Nobody answered for a month: gone for the owner; asking again starts anew and tells the owner again.
        var mails = (await stack.MailToAsync(owner.UserPrincipalName)).Count(m => m.Subject.Contains("Person bob"));
        await AgeAsync(bob.Id, 31);
        Data(await stack.ApiAsync(o, HttpMethod.Get, Path(group))).GetArrayLength().Should().Be(0);
        Data(await AskAsync(b, group, null));
        (await stack.MailToAsync(owner.UserPrincipalName)).Count(m => m.Subject.Contains("Person bob")).Should().Be(mails + 1);
        (await MembersAsync(group)).Should().Equal(ann.Id);
    }

    [Fact]
    public async Task Public_ownerless_and_foreign_groups_take_no_requests_and_purging_a_person_clears_theirs()
    {
        var t = await TenantAsync();
        var (owner, ann) = (await PersonAsync(t, "keeper"), await PersonAsync(t, "ann"));
        var (o, a) = (await stack.CookieOfAsync(owner.UserPrincipalName), await stack.CookieOfAsync(ann.UserPrincipalName));
        Code(await stack.ApiAsync(o, HttpMethod.Put, Path(await GroupAsync(t, "Open", GroupVisibility.Public, owner)), new { enabled = true })).Should().Be("group_join_requests_private_only");

        var group = await GroupAsync(t, "Closed", GroupVisibility.Private, owner);
        Data(await stack.ApiAsync(o, HttpMethod.Put, Path(group), new { enabled = true }));
        var other = await TenantAsync();
        var stranger = await stack.CookieOfAsync((await PersonAsync(other, "eve")).UserPrincipalName);
        (await RequestableAsync(stranger)).Should().BeEmpty();
        Code(await AskAsync(stranger, group, null)).Should().Be("group_not_found");
        Data(await AskAsync(a, group, new string('x', 500)));
        (await AskAsync(a, group, new string('x', 501))).Status.Should().Be(HttpStatusCode.BadRequest);

        await using (var scope = stack.WebScope())
        {
            // The only owner is blocked: nobody could answer.
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetUserEnabledAsync(t.Id, owner.Id, false, "admin", Actor.System, default);
        }

        (await RequestableAsync(a)).Should().BeEmpty();
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.ConvertToSharedMailboxAsync(t.Id, ann.Id, null, Actor.System, default);
        }

        (await new DirectoryWorld(stack).DbAsync(db => db.GroupJoinRequests.IgnoreQueryFilters().CountAsync(r => r.UserId == ann.Id))).Should().Be(0);
    }

    private static string Path(Guid group) => $"/me/v1/groups/{group}/join-requests";

    private static string Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    private static JsonElement Data((HttpStatusCode Status, JsonElement Body) r)
    {
        r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
        return r.Body.GetProperty("data");
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> AskAsync(string cookie, Guid group, string? reason) => stack.ApiAsync(cookie, HttpMethod.Post, Path(group), new { reason });

    private async Task<List<JsonElement>> RequestableAsync(string cookie) =>
        Data(await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/groups/requestable")).EnumerateArray().Select(e => e.Clone()).ToList();

    private Task<List<Guid>> MembersAsync(Guid group) => new DirectoryWorld(stack).DbAsync(db => db.GroupMembers.IgnoreQueryFilters().AsNoTracking()
        .Where(m => m.GroupId == group && m.DeletedAt == null && m.MemberUserId != null).Select(m => m.MemberUserId!.Value).ToListAsync());

    private Task<int> AgeAsync(Guid user, int days) => new DirectoryWorld(stack).DbAsync(db => db.GroupJoinRequests.IgnoreQueryFilters().Where(r => r.UserId == user)
        .ExecuteUpdateAsync(s => s.SetProperty(r => r.RequestedAt, r => r.RequestedAt.AddDays(-days)).SetProperty(r => r.DecidedAt, r => r.DecidedAt!.Value.AddDays(-days))));

    private async Task<Guid> GroupAsync(TestTenant t, string name, GroupVisibility visibility, User owner)
    {
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var group = await w.CreateGroupAsync(t.Id, new NewGroup(name, Visibility: visibility), Actor.System, default);
        await w.AddOwnerAsync(t.Id, group.Id, owner.Id, Actor.System, default);
        return group.Id;
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c161-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
        var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
        await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
        return new TestTenant(tenant.Id, domain, admin);
    }

    private async Task<User> PersonAsync(TestTenant t, string local)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().CreateUserAsync(t.Id,
            new NewUser($"{local}-{Guid.NewGuid().ToString("N")[..6]}@{t.Domain}", "Person " + local, Password: StackFixture.UserPassword), Actor.System, default);
    }
}
