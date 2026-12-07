using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// Contract 1.28 (docs/05 8.7, 7.2, 12; docs/00 D67): the tenant's group naming and expiry policy (BlueAdmin B-22) — prefix, suffix and blocked
/// words wherever a group is created or renamed, reminders and soft deletion of groups not renewed, renewal by administrators, owners and products.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class Contract128Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/groups";

    [Fact]
    public async Task The_policy_defaults_to_nothing_and_its_ETag_guards_concurrent_writes()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (status, etag, body) = await RawAsync(admin, HttpMethod.Get, Policy);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var d = body.GetProperty("data");
        d.GetProperty("naming").GetProperty("prefix").GetString().Should().BeEmpty();
        d.GetProperty("naming").GetProperty("blockedWords").GetArrayLength().Should().Be(0);
        d.GetProperty("expiration").GetProperty("enabled").GetBoolean().Should().BeFalse();
        d.GetProperty("expiration").GetProperty("days").GetInt32().Should().Be(365);
        d.GetProperty("expiration").GetProperty("appliesTo").GetString().Should().Be("ALL");
        d.GetProperty("expiration").GetProperty("since").ValueKind.Should().Be(JsonValueKind.Null);
        etag.Should().NotBeNullOrEmpty();

        var first = new { naming = new { prefix = "GRP-", blockedWords = new[] { "ceo" } } };
        var (s1, etag1, b1) = await RawAsync(admin, HttpMethod.Put, Policy, first, etag);
        s1.Should().Be(HttpStatusCode.OK, b1.ToString());
        etag1.Should().NotBe(etag);
        b1.GetProperty("data").GetProperty("naming").GetProperty("prefix").GetString().Should().Be("GRP-");
        // BUG-127: the tag a PUT returns is the tag of the stored row (a GET gives the same; it works as the next If-Match).
        (await RawAsync(admin, HttpMethod.Get, Policy)).ETag.Should().Be(etag1);
        var (again, etagAgain, bAgain) = await RawAsync(admin, HttpMethod.Put, Policy, first, etag1);
        again.Should().Be(HttpStatusCode.OK, bAgain.ToString());
        etag1 = etagAgain;

        // Another administrator still holding the first ETag loses.
        var (s2, _, b2) = await RawAsync(admin, HttpMethod.Put, Policy, new { naming = new { prefix = "X-" } }, etag);
        s2.Should().Be(HttpStatusCode.PreconditionFailed);
        b2.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("etag_mismatch");
        (await RawAsync(admin, HttpMethod.Get, Policy)).Body.GetProperty("data").GetProperty("naming").GetProperty("prefix").GetString().Should().Be("GRP-");

        // Without If-Match it overwrites, like the other policies.
        (await RawAsync(admin, HttpMethod.Put, Policy, new { naming = new { prefix = "G-" } })).Status.Should().Be(HttpStatusCode.OK);

        (await FieldCodeAsync(admin, new { expiration = new { enabled = true, days = 10 } })).Should().Be(("expiration.days", "policy_value_invalid"));
        (await FieldCodeAsync(admin, new { expiration = new { enabled = true, appliesTo = "GROUPS", groupIds = Array.Empty<Guid>() } }))
            .Should().Be(("expiration.groupIds", "policy_value_invalid"));
        (await FieldCodeAsync(admin, new { expiration = new { enabled = true, appliesTo = "GROUPS", groupIds = new[] { Guid.NewGuid() } } }))
            .Should().Be(("expiration.groupIds", "group_not_found"));
        (await FieldCodeAsync(admin, new { naming = new { prefix = new string('p', 51) } })).Should().Be(("naming.prefix", "policy_value_invalid"));
        (await FieldCodeAsync(admin, new { naming = new { blockedWords = new[] { "--" } } })).Should().Be(("naming.blockedWords", "policy_value_invalid"));
    }

    [Fact]
    public async Task Names_get_the_prefix_and_suffix_once_and_blocked_words_are_refused_but_synchronised_groups_are_left_alone()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        (await RawAsync(admin, HttpMethod.Put, Policy, new { naming = new { prefix = "GRP-", suffix = "-HN", blockedWords = new[] { "CEO", "lương thưởng" } } }))
            .Status.Should().Be(HttpStatusCode.OK);

        var (status, created) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Sales", type = "SECURITY" });
        status.Should().Be(HttpStatusCode.Created, created.ToString());
        created.GetProperty("data").GetProperty("displayName").GetString().Should().Be("GRP-Sales-HN");
        var id = created.GetProperty("data").GetProperty("id").GetString();
        (await CreateAsync(admin, "grp-Support-hn")).Should().Be("grp-Support-hn", "already carries them, in any case");
        (await CreateAsync(admin, "ceosoft partners")).Should().Be("GRP-ceosoft partners-HN", "a blocked word must be a whole word");

        (await CreateCodeAsync(admin, "Office of the CEO")).Should().Be("group_name_blocked");
        (await CreateCodeAsync(admin, "Bảng LƯƠNG THƯỞNG 2027")).Should().Be("group_name_blocked");
        (await CreateCodeAsync(admin, new string('a', 250))).Should().Be("group_name_policy");

        var (renameStatus, renamed) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/groups/{id}", new { displayName = "Marketing" });
        renameStatus.Should().Be(HttpStatusCode.OK, renamed.ToString());
        renamed.GetProperty("data").GetProperty("displayName").GetString().Should().Be("GRP-Marketing-HN");
        var (badRename, refused) = await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/groups/{id}", new { displayName = "ceo" });
        badRename.Should().Be(HttpStatusCode.BadRequest);
        refused.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("group_name_blocked");

        // SCIM/LDAP groups keep the source system's names (docs/00 D67).
        var synced = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("CEO staff", Source: UserSource.Scim, ExternalId: "ext-1"), Actor.System, default));
        synced.DisplayName.Should().Be("CEO staff");
    }

    [Fact]
    public async Task Owners_are_reminded_and_a_group_not_renewed_is_soft_deleted_then_restoring_renews_it()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var owner = await PersonAsync(t, "owner");
        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Project X"), Actor.System, default));
        await WriterAsync(w => w.AddOwnerAsync(t.Id, group.Id, owner.Id, Actor.System, default));
        var orphan = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Nobody's"), Actor.System, default));
        var synced = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("From LDAP", Source: UserSource.LdapSync, ExternalId: "ldap-1"), Actor.System, default));
        var privileged = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Sample admins"), Actor.System, default));
        var sample = await DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        await WriterAsync(w => w.AssignAppRoleAsync(t.Id, sample, "Sample.Admin", new RoleHolder(GroupId: privileged.Id), Actor.System, default));
        await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.TenantId == t.Id)
            .ExecuteUpdateAsync(g => g.SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow.AddDays(-400))));

        (await RawAsync(admin, HttpMethod.Put, Policy, new { expiration = new { enabled = true, days = 180 } })).Status.Should().Be(HttpStatusCode.OK);

        // Old groups get 30 days from now, not an immediate deletion.
        var expiration = await ExpirationAsync(admin, group.Id);
        expiration.GetProperty("covered").GetBoolean().Should().BeTrue();
        expiration.GetProperty("expiresAt").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(30), TimeSpan.FromMinutes(5));
        (await ExpirationAsync(admin, synced.Id)).GetProperty("covered").GetBoolean().Should().BeFalse();
        (await ExpirationAsync(admin, privileged.Id)).GetProperty("covered").GetBoolean().Should().BeFalse();

        var monitor = stack.Web.Services.GetRequiredService<GroupExpiryMonitor>();
        await monitor.RunOnceAsync(default);
        var expiring = await PayloadsAsync(group.Id, "group.expiring");
        expiring.Should().ContainSingle();
        expiring[0].GetProperty("daysLeft").GetInt32().Should().Be(30);
        (await stack.MailToAsync(owner.UserPrincipalName)).Should().ContainSingle(m => m.Subject.Contains("Project X"));
        (await stack.MailToAsync(t.Admin)).Should().Contain(m => m.Subject.Contains("Nobody's"), "a group without owners is reported to global administrators");
        (await PayloadsAsync(synced.Id, "group.expiring")).Should().BeEmpty();
        (await PayloadsAsync(privileged.Id, "group.expiring")).Should().BeEmpty();

        await monitor.RunOnceAsync(default);
        (await PayloadsAsync(group.Id, "group.expiring")).Should().ContainSingle("each reminder once");

        // 10 days left: the 15-day reminder.
        await ShiftSinceAsync(t.Id, -20);
        await monitor.RunOnceAsync(default);
        (await PayloadsAsync(group.Id, "group.expiring")).Select(p => p.GetProperty("daysLeft").GetInt32()).Should().Equal(30, 10);

        // Past the date: soft-deleted, restorable, products told why.
        await ShiftSinceAsync(t.Id, -11);
        await monitor.RunOnceAsync(default);
        var deleted = await PayloadsAsync(group.Id, "group.deleted");
        deleted.Should().ContainSingle();
        deleted[0].GetProperty("reason").GetString().Should().Be("expired");
        deleted[0].GetProperty("permanent").GetBoolean().Should().BeFalse();
        (await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.Id == orphan.Id).Select(g => g.DeletedAt).SingleAsync())).Should().NotBeNull();
        (await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.Id == synced.Id).Select(g => g.DeletedAt).SingleAsync())).Should().BeNull();
        (await DbAsync(db => db.Groups.IgnoreQueryFilters().Where(g => g.Id == privileged.Id).Select(g => g.DeletedAt).SingleAsync())).Should().BeNull();

        var (restoreStatus, restored) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group.Id}/restore");
        restoreStatus.Should().Be(HttpStatusCode.OK, restored.ToString());
        (await ExpirationAsync(admin, group.Id)).GetProperty("expiresAt").GetDateTimeOffset()
            .Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(180), TimeSpan.FromMinutes(5), "restoring renews");
        await monitor.RunOnceAsync(default);
        (await PayloadsAsync(group.Id, "group.deleted")).Should().ContainSingle("not deleted again");
    }

    [Fact]
    public async Task Administrators_owners_and_products_renew_and_products_hear_it()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var owner = await PersonAsync(t, "owner");
        var other = await PersonAsync(t, "other");
        var group = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Book club"), Actor.System, default));
        await WriterAsync(w => w.AddOwnerAsync(t.Id, group.Id, owner.Id, Actor.System, default));
        (await RawAsync(admin, HttpMethod.Put, Policy, new { expiration = new { enabled = true, days = 90, appliesTo = "GROUPS", groupIds = new[] { group.Id } } }))
            .Status.Should().Be(HttpStatusCode.OK);

        var (status, renewed) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group.Id}/renew");
        status.Should().Be(HttpStatusCode.OK, renewed.ToString());
        renewed.GetProperty("data").GetProperty("covered").GetBoolean().Should().BeTrue();
        renewed.GetProperty("data").GetProperty("renewedAt").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromMinutes(1));
        var events = await PayloadsAsync(group.Id, "group.renewed");
        events.Should().ContainSingle();
        events[0].GetProperty("expiresAt").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(90), TimeSpan.FromMinutes(5));

        // The owner sees it in their account and renews it there; someone else cannot.
        var ownerCookie = await stack.CookieOfAsync(owner.UserPrincipalName);
        var (listStatus, owned) = await stack.ApiAsync(ownerCookie, HttpMethod.Get, "/me/v1/groups/owned");
        listStatus.Should().Be(HttpStatusCode.OK, owned.ToString());
        var row = owned.GetProperty("data").EnumerateArray().Single();
        row.GetProperty("id").GetString().Should().Be(group.Id.ToString("D"));
        row.GetProperty("expiresAt").GetDateTimeOffset().Should().BeAfter(DateTimeOffset.UtcNow.AddDays(89));
        (await stack.ApiAsync(ownerCookie, HttpMethod.Post, $"/me/v1/groups/{group.Id}/renew")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(await stack.CookieOfAsync(other.UserPrincipalName), HttpMethod.Post, $"/me/v1/groups/{group.Id}/renew"))
            .Status.Should().Be(HttpStatusCode.NotFound);
        (await PayloadsAsync(group.Id, "group.renewed")).Should().HaveCount(2);

        // A group outside the policy is renewed all the same (the scope can change later).
        var outside = await WriterAsync(w => w.CreateGroupAsync(t.Id, new NewGroup("Outside"), Actor.System, default));
        var (_, uncovered) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{outside.Id}/renew");
        uncovered.GetProperty("data").GetProperty("covered").GetBoolean().Should().BeFalse();
        uncovered.GetProperty("data").GetProperty("expiresAt").ValueKind.Should().Be(JsonValueKind.Null);
        (await PayloadsAsync(outside.Id, "group.renewed")).Single().GetProperty("expiresAt").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public async Task A_product_renews_through_the_directory_api_for_an_owner_but_not_for_anyone()
    {
        var world = new DirectoryWorld(stack);
        var owner = await world.UserAsync("c128-owner-" + Guid.NewGuid().ToString("N")[..6]);
        var other = await world.UserAsync("c128-other-" + Guid.NewGuid().ToString("N")[..6]);
        var group = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup("Renew via product " + Guid.NewGuid().ToString("N")[..6]), Actor.System, default));
        await world.WriterAsync((w, t) => w.AddOwnerAsync(t, group.Id, owner.Id, Actor.System, default));

        async Task<string> TokenOf(User u)
        {
            var r = await world.UserTokenAsync(await stack.CookieOfAsync(u.UserPrincipalName), "openid directory.readwrite", DirectoryWorld.DirectoryResource);
            r.Status.Should().Be(HttpStatusCode.OK, r.Body.ToString());
            return r.AccessToken!;
        }

        var (status, body, _) = await world.CallAsync(await TokenOf(owner), HttpMethod.Post, $"/directory/v1/groups/{group.Id}/renew");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        body.GetProperty("data").GetProperty("groupId").GetString().Should().Be(group.Id.ToString("D"));
        // A private group someone cannot see is not there for them; a member who does not own it may not renew it.
        (await world.CallAsync(await TokenOf(other), HttpMethod.Post, $"/directory/v1/groups/{group.Id}/renew")).Status.Should().Be(HttpStatusCode.NotFound);
        await world.WriterAsync((w, t) => w.AddMemberAsync(t, group.Id, other.Id, null, Actor.System, default));
        (await world.CallAsync(await TokenOf(other), HttpMethod.Post, $"/directory/v1/groups/{group.Id}/renew")).Status.Should().Be(HttpStatusCode.Forbidden);
        (await world.CallAsync(await world.AppTokenAsync(), HttpMethod.Post, $"/directory/v1/groups/{group.Id}/renew")).Status.Should().Be(HttpStatusCode.OK);
        (await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().CountAsync(e => e.SubjectId == group.Id && e.EventType == "group.renewed"))).Should().Be(2);
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------------------------

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c128-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        var admin = "owner@" + domain;
        var id = await WriterAsync(async w =>
        {
            var tenant = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(tenant.Id, domain, true, true, Actor.System, default);
            var owner = await w.CreateUserAsync(tenant.Id, new NewUser(admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
            await w.AssignAdminRoleAsync(tenant.Id, owner.Id, AdminRoles.GlobalAdmin, Actor.System, default);
            return tenant.Id;
        });
        return new TestTenant(id, domain, admin);
    }

    private Task<User> PersonAsync(TestTenant t, string local) =>
        WriterAsync(w => w.CreateUserAsync(t.Id, new NewUser($"{local}-{Guid.NewGuid():N}"[..(local.Length + 7)] + "@" + t.Domain, "Person " + local,
            Password: StackFixture.UserPassword), Actor.System, default));

    /// <summary>A request with the admin cookie that also returns the ETag and sends If-Match when given.</summary>
    private async Task<(HttpStatusCode Status, string? ETag, JsonElement Body)> RawAsync(string cookie, HttpMethod method, string path, object? body = null,
        string? ifMatch = null)
    {
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Add("Cookie", cookie);
        req.Headers.Add("X-BlueID-CSRF", "1");
        if (ifMatch is not null)
        {
            req.Headers.TryAddWithoutValidation("If-Match", ifMatch);
        }

        if (body is not null)
        {
            req.Content = JsonContent.Create(body);
        }

        using var res = await c.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, res.Headers.ETag?.ToString(), text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
    }

    private async Task<(string? Field, string? Code)> FieldCodeAsync(string cookie, object body)
    {
        var (status, _, response) = await RawAsync(cookie, HttpMethod.Put, Policy, body);
        status.Should().Be(HttpStatusCode.BadRequest, response.ToString());
        var e = response.GetProperty("errors")[0];
        return (e.GetProperty("field").GetString(), e.GetProperty("code").GetString());
    }

    private async Task<string?> CreateAsync(string cookie, string name)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/groups", new { displayName = name, type = "SECURITY" });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        return body.GetProperty("data").GetProperty("displayName").GetString();
    }

    private async Task<string?> CreateCodeAsync(string cookie, string name)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/groups", new { displayName = name, type = "SECURITY" });
        status.Should().Be(HttpStatusCode.BadRequest, body.ToString());
        return body.GetProperty("errors")[0].GetProperty("code").GetString();
    }

    private async Task<JsonElement> ExpirationAsync(string cookie, Guid groupId)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/groups/{groupId}/expiration");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data");
    }

    private async Task<IReadOnlyList<JsonElement>> PayloadsAsync(Guid subject, string type) =>
        (await DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == subject && e.EventType == type).OrderBy(e => e.Id).Select(e => e.Payload).ToListAsync()))
        .Select(p => JsonDocument.Parse(p).RootElement.Clone()).ToList();

    private Task<int> ShiftSinceAsync(Guid tenantId, int days) =>
        DbAsync(db => db.GroupPolicies.IgnoreQueryFilters().Where(p => p.TenantId == tenantId)
            .ExecuteUpdateAsync(p => p.SetProperty(x => x.ExpirationSince, x => x.ExpirationSince!.Value.AddDays(days))));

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
