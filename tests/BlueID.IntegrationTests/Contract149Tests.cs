using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Guests;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.49 (docs/05 4.1, 13.23; docs/00 D127), B-42 of BlueAdmin: owners invite guests into the groups they own.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract149Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/guest-invitations";

    [Fact]
    public async Task An_owner_invites_guests_only_into_their_own_group_and_only_when_the_organisation_lets_owners()
    {
        var w = await WorldAsync();
        var address = Address();

        // Off by default, and a client that does not know the option leaves it as it is.
        (await OwnedAsync(w.Owner)).GetProperty("mayInviteGuests").GetBoolean().Should().BeFalse();
        Code(await InviteAsync(w.Owner, w.Group, address)).Should().Be("guest_invitation_not_allowed");
        await PutAsync(w.Admin, new { whoMayInvite = "ADMINS", domainMode = "ALL", ownersMayInvite = true });
        await PutAsync(w.Admin, new { whoMayInvite = "ADMINS", domainMode = "ALL" });
        var (_, policy) = await stack.ApiAsync(w.Admin, HttpMethod.Get, Policy);
        policy.GetProperty("data").GetProperty("ownersMayInvite").GetBoolean().Should().BeTrue();
        policy.GetProperty("data").GetProperty("whoMayInvite").GetString().Should().Be("ADMINS");
        (await OwnedAsync(w.Owner)).GetProperty("mayInviteGuests").GetBoolean().Should().BeTrue();

        var (status, body) = await InviteAsync(w.Owner, w.Group, address);
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var guest = body.GetProperty("data");
        guest.GetProperty("invitationState").GetString().Should().Be("PENDING_ACCEPTANCE");
        guest.GetProperty("existing").GetBoolean().Should().BeFalse();
        var guestId = guest.GetProperty("id").GetGuid();
        (await MembersAsync(w.Group)).Should().Contain(guestId, "the guest is in the group with the invitation");
        (await stack.MailToAsync(address)).Should().ContainSingle().Which.Body.Should().Contain("Owner of the group");

        var (again, second) = await InviteAsync(w.Owner, w.Group, address);
        again.Should().Be(HttpStatusCode.OK, second.ToString());
        second.GetProperty("data").GetProperty("existing").GetBoolean().Should().BeTrue();
        second.GetProperty("data").GetProperty("id").GetGuid().Should().Be(guestId);
        (await stack.MailToAsync(address)).Should().ContainSingle("no second mail");

        // A plain member of the group is not its owner; the option gives nothing without a group.
        Code(await InviteAsync(w.Member, w.Group, Address())).Should().Be("group_not_found");
        await using (var scope = stack.WebScope())
        {
            var invitations = scope.ServiceProvider.GetRequiredService<Invitations>();
            var ownerId = await DbAsync(db => db.GroupOwners.IgnoreQueryFilters().Where(o => o.GroupId == w.Group).Select(o => o.UserId).FirstAsync());
            var refused = await FluentActions.Awaiting(() => invitations.InviteForPersonAsync(w.Tenant, ownerId, Address(), null, 30, Actor.System, default))
                .Should().ThrowAsync<BlueID.Application.Common.AppException>();
            refused.Which.Code.Should().Be("guest_invitation_not_allowed");
        }

        // The organisation's other rules still hold.
        await PutAsync(w.Admin, new { whoMayInvite = "ADMINS", domainMode = "ALLOW", domains = new[] { "partner.example" }, ownersMayInvite = true });
        Code(await InviteAsync(w.Owner, w.Group, Address())).Should().Be("guest_domain_not_allowed");
        await PutAsync(w.Admin, new { whoMayInvite = "NOBODY", domainMode = "ALL", ownersMayInvite = true });
        Code(await InviteAsync(w.Owner, w.Group, Address())).Should().Be("guest_invitations_disabled");
        (await OwnedAsync(w.Owner)).GetProperty("mayInviteGuests").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task A_guest_that_cannot_join_the_group_is_not_invited()
    {
        var w = await WorldAsync();
        await PutAsync(w.Admin, new { whoMayInvite = "ADMINS", domainMode = "ALL", ownersMayInvite = true });
        var address = Address();

        // The group gives a licence whose only seat its member holds: the guest would need a second one.
        const string sku = "drive.standard";
        await WriterAsync(async x =>
        {
            await x.SetSubscriptionAsync(w.Tenant, sku, 1, null, Actor.System, default);
            await x.AssignLicenseAsync(w.Tenant, null, w.Group, sku, Actor.System, default);
            return true;
        });
        var (status, body) = await InviteAsync(w.Owner, w.Group, address);
        status.Should().Be(HttpStatusCode.Conflict, body.ToString());
        (await DbAsync(db => db.Users.IgnoreQueryFilters().CountAsync(u => u.TenantId == w.Tenant && u.Mail == address))).Should().Be(0, "nobody is left behind");
        (await stack.MailToAsync(address)).Should().BeEmpty();
    }

    [Fact]
    public async Task Two_invitations_of_one_address_at_once_make_one_guest_in_the_group()
    {
        var w = await WorldAsync();
        await PutAsync(w.Admin, new { whoMayInvite = "ADMINS", domainMode = "ALL", ownersMayInvite = true });
        var address = Address();
        var results = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => InviteAsync(w.Owner, w.Group, address)));
        results.Should().OnlyContain(r => r.Status == HttpStatusCode.Created || r.Status == HttpStatusCode.OK, string.Join("\n", results.Select(r => r.Body.ToString())));
        results.Count(r => r.Status == HttpStatusCode.Created).Should().Be(1);
        var ids = results.Select(r => r.Body.GetProperty("data").GetProperty("id").GetGuid()).Distinct().ToList();
        ids.Should().ContainSingle();
        (await MembersAsync(w.Group)).Count(id => id == ids[0]).Should().Be(1);
        (await stack.MailToAsync(address)).Should().ContainSingle();
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------------------------

    private sealed record World(Guid Tenant, string Admin, string Owner, string Member, Guid Group);

    private async Task<World> WorldAsync()
    {
        var slug = "c149-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var (tenant, group) = await WriterAsync(async w =>
        {
            var t = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(t, domain, true, true, Actor.System, default);
            var admin = await w.CreateUserAsync(t, new NewUser("chief@" + domain, "Chief " + slug, Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(t, admin.Id, BlueID.Application.Security.AdminRoles.GlobalAdmin, Actor.System, default);
            var owner = await w.CreateUserAsync(t, new NewUser("lead@" + domain, "Owner of the group", Password: StackFixture.UserPassword), Actor.System, default);
            var member = await w.CreateUserAsync(t, new NewUser("plain@" + domain, "Plain member", Password: StackFixture.UserPassword), Actor.System, default);
            var g = await w.CreateGroupAsync(t, new NewGroup("Project " + slug), Actor.System, default);
            await w.AddOwnerAsync(t, g.Id, owner.Id, Actor.System, default);
            await w.AddMemberAsync(t, g.Id, member.Id, null, Actor.System, default);
            return (t, g.Id);
        });
        return new World(tenant, await stack.CookieOfAsync("chief@" + domain), await stack.CookieOfAsync("lead@" + domain), await stack.CookieOfAsync("plain@" + domain), group);
    }

    private static string Address() => "guest-" + Guid.NewGuid().ToString("N")[..10] + "@outside.example";

    private Task<(HttpStatusCode Status, JsonElement Body)> InviteAsync(string cookie, Guid group, string email) =>
        stack.ApiAsync(cookie, HttpMethod.Post, $"/me/v1/groups/{group}/guests", new { email });

    private async Task<JsonElement> OwnedAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/groups/owned");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data").EnumerateArray().Single();
    }

    private async Task PutAsync(string cookie, object policy)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Put, Policy, policy);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
    }

    private Task<List<Guid>> MembersAsync(Guid group) =>
        DbAsync(db => db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == group && m.DeletedAt == null && m.MemberUserId != null).Select(m => m.MemberUserId!.Value).ToListAsync());

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<T> WriterAsync<T>(Func<IDirectoryWriter, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<IDirectoryWriter>());
    }

    private async Task<T> DbAsync<T>(Func<BlueIdDbContext, Task<T>> work)
    {
        await using var scope = stack.WebScope();
        return await work(scope.ServiceProvider.GetRequiredService<BlueIdDbContext>());
    }
}
