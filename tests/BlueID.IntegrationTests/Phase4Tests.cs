using System.Net;
using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.IntegrationTests;

[Collection(StackCollection.Name)]
public sealed class Phase4Tests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    private async Task<string> AdminCookieAsync()
    {
        await world.TenantAsync();
        return await stack.CookieOfAsync(DirectoryWorld.Admin);
    }

    [Fact]
    public async Task Domain_is_verified_by_its_txt_record_and_then_belongs_to_one_tenant_only()
    {
        var admin = await AdminCookieAsync();
        var (st, added) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/domains", new { domain = "OK.dns.test" });
        st.Should().Be(HttpStatusCode.OK, added.ToString());
        var d = added.GetProperty("data");
        d.GetProperty("name").GetString().Should().Be("ok.dns.test");
        d.GetProperty("verified").GetBoolean().Should().BeFalse();
        var id = d.GetProperty("id").GetString();
        d.GetProperty("verificationRecord").GetString().Should().StartWith("blueid-verify=");

        // An unverified claim blocks nobody: another tenant may add the same name.
        var acme = await stack.CookieOfAsync("admin@acme.test");
        var (st2, other) = await stack.ApiAsync(acme, HttpMethod.Post, "/admin/v1/domains", new { domain = "ok.dns.test" });
        st2.Should().Be(HttpStatusCode.OK, other.ToString());

        // Real DNS (CoreDNS): the published TXT does not hold this tenant's token yet.
        var (st3, fail) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/domains/{id}/verify");
        st3.Should().Be(HttpStatusCode.UnprocessableEntity);
        fail.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("domain_txt_not_found");
        await world.DbAsync(db => db.Domains.IgnoreQueryFilters().Where(x => x.Id == Guid.Parse(id!))
            .ExecuteUpdateAsync(x => x.SetProperty(v => v.VerificationToken, StackFixture.DnsToken)));
        var (st4, ok) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/domains/{id}/verify");
        st4.Should().Be(HttpStatusCode.OK, ok.ToString());
        ok.GetProperty("data").GetProperty("verified").GetBoolean().Should().BeTrue();
        var tenant = await world.TenantAsync();
        (await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == tenant && e.EventType == "tenant.domain_verified").Select(e => e.Payload).ToListAsync()))
            .Should().Contain(p => p.Contains("ok.dns.test"));

        // Now verified here, the other tenant cannot verify it, even with the right record.
        var otherId = other.GetProperty("data").GetProperty("id").GetString();
        await world.DbAsync(db => db.Domains.IgnoreQueryFilters().Where(x => x.Id == Guid.Parse(otherId!))
            .ExecuteUpdateAsync(x => x.SetProperty(v => v.VerificationToken, StackFixture.DnsToken)));
        (await stack.ApiAsync(acme, HttpMethod.Post, $"/admin/v1/domains/{otherId}/verify")).Status.Should().Be(HttpStatusCode.Conflict);

        // In use by a person: cannot be removed.
        await world.WriterAsync((w, t) => w.CreateUserAsync(t, new NewUser("someone@ok.dns.test", "Someone Here", Password: StackFixture.UserPassword), Actor.System, default));
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/domains/{id}")).Status.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Rename_keeps_the_old_address_as_an_alias_and_addresses_stay_unique()
    {
        var admin = await AdminCookieAsync();
        var u = await world.UserAsync("rename.me");
        var (st, renamed) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{u.Id}/rename", new { userPrincipalName = "renamed.person@dir.test" });
        st.Should().Be(HttpStatusCode.OK, renamed.ToString());
        var data = renamed.GetProperty("data");
        data.GetProperty("userPrincipalName").GetString().Should().Be("renamed.person@dir.test");
        data.GetProperty("addresses").EnumerateArray().Select(a => (a.GetProperty("address").GetString(), a.GetProperty("type").GetString()))
            .Should().BeEquivalentTo([("renamed.person@dir.test", "PRIMARY"), ("rename.me@dir.test", "ALIAS")]);
        (await stack.SignInAsync("renamed.person@dir.test", StackFixture.UserPassword)).Cookie.Should().NotBeNull();

        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{u.Id}/aliases", new { address = "nick@not-ours.test" })).Status
            .Should().Be(HttpStatusCode.UnprocessableEntity, "only verified domains of the tenant");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{u.Id}/aliases", new { address = DirectoryWorld.Admin })).Status
            .Should().Be(HttpStatusCode.Conflict, "an address belongs to one person in the whole system");
        var other = await world.UserAsync("taken.name");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{other.Id}/rename", new { userPrincipalName = "rename.me@dir.test" })).Status
            .Should().Be(HttpStatusCode.Conflict, "the old name stays reserved as an alias");
    }

    [Fact]
    public async Task Soft_delete_restore_and_purge_follow_the_contract()
    {
        var admin = await AdminCookieAsync();
        var u = await world.UserAsync("leaver.one");
        var cookie = await stack.CookieOfAsync(u.UserPrincipalName);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{u.Id}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1")).Status.Should().Be(HttpStatusCode.Unauthorized, "sessions end at once");
        (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/users/{u.Id}")).Status.Should().Be(HttpStatusCode.NotFound);
        var (_, deleted) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/users/deleted");
        deleted.GetProperty("data").EnumerateArray().Select(x => x.GetProperty("id").GetGuid()).Should().Contain(u.Id);
        // The address stays reserved while the person can come back.
        var (stTaken, _) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users",
            new { userPrincipalName = u.UserPrincipalName, displayName = "Impostor Copy", password = "Lantern-Orchid-Twenty", mustChangePassword = false });
        stTaken.Should().Be(HttpStatusCode.Conflict);

        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{u.Id}/restore")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.SignInAsync(u.UserPrincipalName, StackFixture.UserPassword)).Cookie.Should().NotBeNull();

        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{u.Id}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{u.Id}/permanent")).Status.Should().Be(HttpStatusCode.OK);
        (await world.DbAsync(db => db.Users.IgnoreQueryFilters().AnyAsync(x => x.Id == u.Id))).Should().BeFalse();
        var events = await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == u.Id).OrderBy(e => e.SubjectSeq)
            .Select(e => new { e.EventType, e.Payload }).ToListAsync());
        events.Select(e => e.EventType).Should().ContainInOrder("user.created", "user.deleted", "user.restored", "user.deleted", "user.deleted");
        JsonDocument.Parse(events.Last().Payload).RootElement.GetProperty("permanent").GetBoolean().Should().BeTrue();
        var soft = JsonDocument.Parse(events.First(e => e.EventType == "user.deleted").Payload).RootElement;
        soft.GetProperty("permanent").GetBoolean().Should().BeFalse();
        soft.GetProperty("restoreUntil").GetDateTimeOffset().Should().BeCloseTo(DateTimeOffset.UtcNow.AddDays(30), TimeSpan.FromMinutes(5));
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users",
            new { userPrincipalName = u.UserPrincipalName, displayName = "New Holder", password = "Lantern-Orchid-Twenty", mustChangePassword = false })).Status
            .Should().Be(HttpStatusCode.Created, "after the purge the address is free again");
    }

    [Fact]
    public async Task Managers_cannot_loop_and_direct_reports_follow()
    {
        var boss = await world.UserAsync("chain.boss");
        var mid = await world.UserAsync("chain.mid");
        var low = await world.UserAsync("chain.low");
        await world.WriterAsync(async (w, t) =>
        {
            await w.SetManagerAsync(t, mid.Id, boss.Id, Actor.System, default);
            await w.SetManagerAsync(t, low.Id, mid.Id, Actor.System, default);
        });
        var ex = await FluentActions.Awaiting(() => world.WriterAsync((w, t) => w.SetManagerAsync(t, boss.Id, low.Id, Actor.System, default)))
            .Should().ThrowAsync<AppException>();
        ex.Which.Code.Should().Be("manager_cycle");
        var token = await world.AppTokenAsync();
        var (_, reports, _) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{mid.Id}/directReports");
        reports.GetProperty("data").GetProperty("items").EnumerateArray().Select(x => x.GetProperty("id").GetGuid()).Should().Equal(low.Id);
        var (_, mgr, _) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/upn:{low.UserPrincipalName}/manager");
        mgr.GetProperty("data").GetProperty("id").GetGuid().Should().Be(mid.Id);
    }

    [Fact]
    public async Task Nested_groups_are_transitive_acyclic_and_limited_in_depth_even_in_parallel()
    {
        var admin = await AdminCookieAsync();
        async Task<Guid> Group(string name)
        {
            var (st, g) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new { displayName = name, type = "SECURITY", membership = "ASSIGNED", visibility = "PUBLIC" });
            st.Should().Be(HttpStatusCode.Created, g.ToString());
            return g.GetProperty("data").GetProperty("id").GetGuid();
        }

        var levels = new List<Guid>();
        for (var i = 0; i < 7; i++)
        {
            levels.Add(await Group("Nest " + i));
        }

        var person = await world.UserAsync("nested.member");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{levels[5]}/members", new { userId = person.Id })).Status.Should().Be(HttpStatusCode.OK);
        for (var i = 0; i < 5; i++)
        {
            (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{levels[i]}/members", new { groupId = levels[i + 1] })).Status.Should().Be(HttpStatusCode.OK);
        }

        var (_, deep) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{levels[5]}/members", new { groupId = levels[6] });
        deep.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("group_nesting_too_deep");
        var (_, cycle) = await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{levels[4]}/members", new { groupId = levels[1] });
        cycle.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("group_nesting_cycle");

        var token = await world.AppTokenAsync();
        var (_, transitive, _) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/groups/{levels[0]}/transitiveMembers");
        transitive.GetProperty("data").GetProperty("items").EnumerateArray().Where(m => m.GetProperty("type").GetString() == "user")
            .Select(m => m.GetProperty("id").GetGuid()).Should().Equal(person.Id);
        var (_, memberOf, _) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{person.Id}/transitiveMemberOf");
        memberOf.GetProperty("data").GetProperty("items").GetArrayLength().Should().Be(6);

        // Two administrators nest A in B and B in A at the same moment: exactly one wins.
        var a = await Group("Race A");
        var b = await Group("Race B");
        var results = await Task.WhenAll(
            Task.Run(() => stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{a}/members", new { groupId = b })),
            Task.Run(() => stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{b}/members", new { groupId = a })));
        results.Count(r => r.Status == HttpStatusCode.OK).Should().Be(1);
    }

    [Fact]
    public async Task Dynamic_groups_follow_attributes_and_say_so_in_events()
    {
        var admin = await AdminCookieAsync();
        var (st, g) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new
        {
            displayName = "Kế toán (động)", type = "SECURITY", membership = "DYNAMIC", visibility = "PRIVATE", dynamicRule = "department eq \"Kế toán\" and accountEnabled eq true",
        });
        st.Should().Be(HttpStatusCode.Created, g.ToString());
        var groupId = g.GetProperty("data").GetProperty("id").GetGuid();
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Bad rule", type = "SECURITY", membership = "DYNAMIC", visibility = "PUBLIC",
            dynamicRule = "salary gt 5" })).Status.Should().Be(HttpStatusCode.BadRequest);

        var accountant = await world.UserAsync("ke.toan", "KẾ TOÁN");
        var engineer = await world.UserAsync("ky.su", "Kỹ thuật");
        async Task<List<Guid>> Members() => (await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/groups/{groupId}/members")).Body.GetProperty("data")
            .EnumerateArray().Select(m => m.GetProperty("id").GetGuid()).ToList();
        (await Members()).Should().Contain(accountant.Id).And.NotContain(engineer.Id, "the rule ignores case, like every text filter");

        await world.WriterAsync((w, t) => w.UpdateUserAsync(t, engineer.Id, new UserPatch(Department: "Kế toán"), Actor.System, default));
        await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, accountant.Id, false, "admin_action", Actor.System, default));
        var now = await Members();
        now.Should().Contain(engineer.Id).And.NotContain(accountant.Id);
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{groupId}/members", new { userId = accountant.Id })).Status
            .Should().Be(HttpStatusCode.UnprocessableEntity, "members of a dynamic group are not edited by hand");
        var events = await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == groupId && e.EventType == "group.membership_changed")
            .OrderBy(e => e.SubjectSeq).Select(e => e.Payload).ToListAsync());
        static IEnumerable<Guid> Ids(string payload, string list) =>
            JsonDocument.Parse(payload).RootElement.GetProperty(list).EnumerateArray().Select(m => m.GetProperty("id").GetGuid()).ToList();
        events.Any(p => Ids(p, "added").Contains(engineer.Id)).Should().BeTrue();
        events.Any(p => Ids(p, "removed").Contains(accountant.Id)).Should().BeTrue();
    }

    [Fact]
    public async Task Licences_never_exceed_the_seats_bought_even_in_parallel_and_reach_the_token()
    {
        var tenant = await world.TenantAsync();
        await world.WriterAsync((w, t) => w.SetSubscriptionAsync(t, "sample.standard", 2, null, Actor.System, default));
        var admin = await AdminCookieAsync();
        var people = new List<User>();
        for (var i = 0; i < 3; i++)
        {
            people.Add(await world.UserAsync("seat.holder" + i));
        }

        var results = await Task.WhenAll(people.Select(p => Task.Run(() =>
            stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{p.Id}/licenses", new { sku = "sample.standard" }))));
        results.Count(r => r.Status == HttpStatusCode.OK).Should().Be(2);
        results.Single(r => r.Status != HttpStatusCode.OK).Body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("license_seats_exhausted");
        var (_, subs) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/subscriptions");
        var sub = subs.GetProperty("data").EnumerateArray().Single(s => s.GetProperty("sku").GetString() == "sample.standard");
        sub.GetProperty("used").GetInt32().Should().Be(2);
        sub.GetProperty("seats").GetInt32().Should().Be(2);
        (await FluentActions.Awaiting(() => world.WriterAsync((w, t) => w.SetSubscriptionAsync(t, "sample.standard", 1, null, Actor.System, default)))
            .Should().ThrowAsync<AppException>()).Which.Code.Should().Be("license_seats_in_use");

        var holder = people.First(p => results[people.IndexOf(p)].Status == HttpStatusCode.OK);
        var sampleResource = await world.DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());
        (await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().Where(e => e.SubjectId == holder.Id && e.EventType == "user.license_changed" &&
                                                                           e.ResourceId == sampleResource).Select(e => e.Payload).ToListAsync()))
            .Should().Contain(p => p.Contains("sample.standard"), "the product learns about the licence of its own SKU");

        // The access token of that product carries lic; a group-based licence counts too.
        var tokens = await world.UserTokenAsync(await stack.CookieOfAsync(holder.UserPrincipalName), "openid sample.read", StackFixture.SampleApi);
        OAuthHelper.Read(tokens.AccessToken!).Claims.Where(c => c.Type == "lic").Select(c => c.Value).Should().Equal("sample.standard");
        _ = tenant;
    }

    [Fact]
    public async Task App_roles_through_nested_groups_reach_only_their_own_resource()
    {
        var admin = await AdminCookieAsync();
        var person = await world.UserAsync("role.holder");
        var (_, outer) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Sample admins", type = "SECURITY", membership = "ASSIGNED", visibility = "PRIVATE" });
        var (_, inner) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Sample admins EU", type = "SECURITY", membership = "ASSIGNED", visibility = "PRIVATE" });
        var outerId = outer.GetProperty("data").GetProperty("id").GetGuid();
        var innerId = inner.GetProperty("data").GetProperty("id").GetGuid();
        await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{outerId}/members", new { groupId = innerId });
        await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{innerId}/members", new { userId = person.Id });
        var (_, resources) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/resources");
        var sample = resources.GetProperty("data").EnumerateArray().Single(r => r.GetProperty("identifier").GetString() == StackFixture.SampleApi);
        sample.GetProperty("appRoles").EnumerateArray().Select(r => r.GetProperty("value").GetString()).Should().Contain("Sample.Admin");
        var resourceId = sample.GetProperty("id").GetGuid();
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/app-role-assignments", new { resourceId, role = "Sample.Nope", groupId = outerId })).Status
            .Should().Be(HttpStatusCode.BadRequest);
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/app-role-assignments", new { resourceId, role = "Sample.Admin", groupId = outerId })).Status
            .Should().Be(HttpStatusCode.OK);

        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var sampleToken = OAuthHelper.Read((await world.UserTokenAsync(cookie, "openid sample.read", StackFixture.SampleApi)).AccessToken!);
        sampleToken.Claims.Where(c => c.Type == "roles").Select(c => c.Value).Should().Equal("Sample.Admin");
        sampleToken.Claims.Where(c => c.Type == "groups").Select(c => Guid.Parse(c.Value)).Should().BeEquivalentTo([outerId, innerId], "groupClaims = SECURITY, transitive");
        var directoryToken = OAuthHelper.Read((await world.UserTokenAsync(cookie, "openid directory.read", DirectoryWorld.DirectoryResource)).AccessToken!);
        directoryToken.Claims.Should().NotContain(c => c.Type == "roles" || c.Type == "groups", "another resource's roles never travel");
        (await world.DbAsync(db => db.Outbox.IgnoreQueryFilters().AnyAsync(e => e.SubjectId == outerId && e.EventType == "role.assignment_changed" && e.ResourceId == resourceId)))
            .Should().BeTrue();
    }

    [Fact]
    public async Task Directory_api_filters_selects_pages_counts_and_checks_etags()
    {
        var tenant = await world.TenantAsync();
        for (var i = 0; i < 5; i++)
        {
            await world.UserAsync($"paged.person{i}", "Phòng Phân Trang");
        }

        var token = await world.AppTokenAsync();
        var seen = new List<Guid>();
        string? cursor = null;
        long? count = null;
        do
        {
            var path = "/directory/v1/users?top=2&count=true&select=displayName,department&filter=" + Uri.EscapeDataString("department eq \"phòng phân trang\"") +
                       (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
            var (st, body, _) = await world.CallAsync(token, HttpMethod.Get, path);
            st.Should().Be(HttpStatusCode.OK, body.ToString());
            var data = body.GetProperty("data");
            count ??= data.GetProperty("count").GetInt64();
            foreach (var item in data.GetProperty("items").EnumerateArray())
            {
                item.EnumerateObject().Select(p => p.Name).Should().BeEquivalentTo(["id", "displayName", "department"]);
                seen.Add(item.GetProperty("id").GetGuid());
            }

            cursor = data.GetProperty("nextCursor").GetString();
        }
        while (cursor is not null);

        // docs/05 8.2: "count" only with count=true (absent, not null, otherwise).
        var (plain, plainBody, _) = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/users?top=1");
        plain.Should().Be(HttpStatusCode.OK, plainBody.ToString());
        plainBody.GetProperty("data").TryGetProperty("count", out _).Should().BeFalse();
        seen.Should().HaveCount(5).And.OnlyHaveUniqueItems();
        count.Should().Be(5, "count runs on the same rows as the list (lesson 9)");
        (await world.CallAsync(token, HttpMethod.Get, "/directory/v1/users?filter=" + Uri.EscapeDataString("password eq \"x\""))).Status.Should().Be(HttpStatusCode.BadRequest);

        // PATCH needs the current ETag.
        var (_, one, res) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{seen[0]}");
        var etag = res.Headers.ETag!.ToString();
        (await world.CallAsync(token, HttpMethod.Patch, $"/directory/v1/users/{seen[0]}", new { jobTitle = "Lead" })).Status.Should().Be(HttpStatusCode.PreconditionFailed);
        var (st2, patched, res2) = await world.CallAsync(token, HttpMethod.Patch, $"/directory/v1/users/{seen[0]}", new { jobTitle = "Lead" }, etag);
        st2.Should().Be(HttpStatusCode.OK, patched.ToString());
        (await world.CallAsync(token, HttpMethod.Patch, $"/directory/v1/users/{seen[0]}", new { jobTitle = "Other" }, etag)).Status
            .Should().Be(HttpStatusCode.PreconditionFailed, "the old ETag no longer matches");
        res2.Headers.ETag!.ToString().Should().NotBe(etag);
        one.GetProperty("data").GetProperty("tenantId").GetGuid().Should().Be(tenant);

        // Another tenant's user is invisible; a token without the scope is refused.
        var acmeUser = await world.DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == "admin@acme.test").Select(u => u.Id).SingleAsync());
        (await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{acmeUser}")).Status.Should().Be(HttpStatusCode.NotFound);
        var readOnly = await world.AppTokenAsync("directory.delta");
        var (st3, refused, _) = await world.CallAsync(readOnly, HttpMethod.Get, "/directory/v1/users");
        st3.Should().Be(HttpStatusCode.Forbidden);
        refused.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("insufficient_scope");
        (await world.CallAsync("not-a-token", HttpMethod.Get, "/directory/v1/users")).Status.Should().Be(HttpStatusCode.Unauthorized);
        var (_, domains, _) = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/domains");
        domains.GetProperty("data").EnumerateArray().Select(d => d.GetProperty("name").GetString()).Should().Contain(DirectoryWorld.Domain);
    }

    [Fact]
    public async Task Delta_returns_each_change_once_with_removals_and_membership_changes()
    {
        await world.TenantAsync();
        var token = await world.AppTokenAsync();
        async Task<(List<JsonElement> Items, string Token)> RoundAsync(string kind, string? deltaToken)
        {
            var items = new List<JsonElement>();
            string? cursor = null;
            while (true)
            {
                var path = $"/directory/v1/{kind}/delta?top=7" + (deltaToken is null ? "" : "&deltaToken=" + Uri.EscapeDataString(deltaToken)) +
                           (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
                var (st, body, _) = await world.CallAsync(token, HttpMethod.Get, path);
                st.Should().Be(HttpStatusCode.OK, body.ToString());
                var data = body.GetProperty("data");
                items.AddRange(data.GetProperty("items").EnumerateArray());
                if (data.GetProperty("nextCursor").ValueKind == JsonValueKind.String)
                {
                    cursor = data.GetProperty("nextCursor").GetString();
                    continue;
                }

                return (items, data.GetProperty("deltaToken").GetString()!);
            }
        }

        var (initial, userToken) = await RoundAsync("users", null);
        initial.Select(i => i.GetProperty("id").GetGuid()).Should().OnlyHaveUniqueItems().And.Contain(
            await world.DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == DirectoryWorld.Admin).Select(u => u.Id).SingleAsync()));
        var (_, groupToken) = await RoundAsync("groups", null);

        var changed = await world.UserAsync("delta.changed");
        var leaver = await world.UserAsync("delta.leaver");
        var group = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup("Delta group"), Actor.System, default));
        await world.WriterAsync(async (w, t) =>
        {
            await w.UpdateUserAsync(t, changed.Id, new UserPatch(JobTitle: "First"), Actor.System, default);
            await w.UpdateUserAsync(t, changed.Id, new UserPatch(JobTitle: "Second"), Actor.System, default);
            await w.AddMemberAsync(t, group.Id, changed.Id, null, Actor.System, default);
            await w.AddMemberAsync(t, group.Id, leaver.Id, null, Actor.System, default);
            await w.RemoveMemberAsync(t, group.Id, leaver.Id, Actor.System, default);
            await w.DeleteUserAsync(t, leaver.Id, Actor.System, default);
        });

        var (delta, nextToken) = await RoundAsync("users", userToken);
        delta.Select(i => i.GetProperty("id").GetGuid()).Should().OnlyHaveUniqueItems().And.Contain([changed.Id, leaver.Id]);
        delta.Single(i => i.GetProperty("id").GetGuid() == changed.Id).GetProperty("jobTitle").GetString().Should().Be("Second", "latest state, once");
        delta.Single(i => i.GetProperty("id").GetGuid() == leaver.Id).GetProperty("@removed").GetProperty("reason").GetString().Should().Be("deleted");
        var (again, _) = await RoundAsync("users", nextToken);
        again.Should().BeEmpty("nothing changed since the last token");

        var (groups, _) = await RoundAsync("groups", groupToken);
        var g = groups.Single(i => i.GetProperty("id").GetGuid() == group.Id);
        g.GetProperty("membersDelta").GetProperty("added").EnumerateArray().Select(m => m.GetProperty("id").GetGuid()).Should().BeEquivalentTo(new[] { changed.Id },
            "added then removed in the same round cancels out");
        (await world.CallAsync(token, HttpMethod.Get, "/directory/v1/users/delta?deltaToken=garbage")).Status.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Delegated_tokens_see_public_groups_lose_access_with_the_session_and_need_admin_roles_to_write()
    {
        var admin = await AdminCookieAsync();
        var person = await world.UserAsync("plain.reader");
        var secret = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup("Secret board", Visibility: GroupVisibility.Private), Actor.System, default));
        var open = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup("Open club", Visibility: GroupVisibility.Public), Actor.System, default));
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        var token = (await world.UserTokenAsync(cookie, "openid directory.read directory.readwrite", DirectoryWorld.DirectoryResource)).AccessToken!;
        var (_, groups, _) = await world.CallAsync(token, HttpMethod.Get, "/directory/v1/groups?top=999");
        var ids = groups.GetProperty("data").GetProperty("items").EnumerateArray().Select(x => x.GetProperty("id").GetGuid()).ToList();
        ids.Should().Contain(open.Id).And.NotContain(secret.Id);
        (await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/groups/{secret.Id}")).Status.Should().Be(HttpStatusCode.NotFound);
        (await world.CallAsync(token, HttpMethod.Post, "/directory/v1/users", new { userPrincipalName = "nope@dir.test", displayName = "Nope Nope", password = "Lantern-Orchid-Twenty" }))
            .Status.Should().Be(HttpStatusCode.Forbidden, "readwrite needs the person's own administrator role");

        await world.WriterAsync((w, t) => w.AddMemberAsync(t, secret.Id, person.Id, null, Actor.System, default));
        (await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/groups/{secret.Id}")).Status.Should().Be(HttpStatusCode.OK, "members see their private group");

        // Signing out everywhere ends the token's use at once (lesson 2), not when it expires.
        var (_, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/users?search=plain.reader");
        (await stack.ApiAsync(admin, HttpMethod.Post, $"/admin/v1/users/{person.Id}/revoke-sessions")).Status.Should().Be(HttpStatusCode.OK);
        (await world.CallAsync(token, HttpMethod.Get, "/directory/v1/users")).Status.Should().Be(HttpStatusCode.Unauthorized);
        _ = list;
    }

    [Fact]
    public async Task Org_unit_administrators_reach_only_their_units()
    {
        var admin = await AdminCookieAsync();
        var (_, north) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/org-units", new { name = "North" });
        var northId = north.GetProperty("data").GetProperty("id").GetGuid();
        var (_, hanoi) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/org-units", new { name = "Hà Nội", parentId = northId });
        var hanoiId = hanoi.GetProperty("data").GetProperty("id").GetGuid();
        var (_, south) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/org-units", new { name = "South" });
        var southId = south.GetProperty("data").GetProperty("id").GetGuid();
        (await stack.ApiAsync(admin, HttpMethod.Patch, $"/admin/v1/org-units/{northId}", new { parentId = hanoiId })).Status.Should().Be(HttpStatusCode.UnprocessableEntity);

        var inside = await world.UserAsync("ou.inside");
        var outside = await world.UserAsync("ou.outside");
        var regional = await world.UserAsync("ou.regional");
        await world.WriterAsync(async (w, t) =>
        {
            await w.SetOrgUnitAsync(t, inside.Id, hanoiId, Actor.System, default);
            await w.SetOrgUnitAsync(t, outside.Id, southId, Actor.System, default);
            await w.AssignAdminRoleAsync(t, regional.Id, Application.Security.AdminRoles.UserAdmin, AdminScope.OrgUnit, northId, Actor.System, default);
        });
        var cookie = await stack.CookieOfAsync(regional.UserPrincipalName);
        var (_, list) = await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/users?top=999");
        list.GetProperty("data").GetProperty("items").EnumerateArray().Select(u => u.GetProperty("id").GetGuid()).Should().Equal(inside.Id);
        (await stack.ApiAsync(cookie, HttpMethod.Get, $"/admin/v1/users/{outside.Id}")).Status.Should().Be(HttpStatusCode.NotFound);
        (await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{inside.Id}", new { jobTitle = "Trưởng nhóm" })).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(cookie, HttpMethod.Post, $"/admin/v1/users/{outside.Id}/disable")).Status.Should().Be(HttpStatusCode.NotFound);
        (await stack.ApiAsync(cookie, HttpMethod.Put, $"/admin/v1/users/{inside.Id}/org-unit", new { orgUnitId = southId })).Status.Should().Be(HttpStatusCode.Forbidden);
        (await stack.ApiAsync(cookie, HttpMethod.Get, "/admin/v1/groups")).Body.GetProperty("data").GetProperty("items").GetArrayLength()
            .Should().Be(0, "since contract 1.48 a unit role reaches the groups placed in its units, and there are none");
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/org-units/{northId}")).Status.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task Photos_are_checked_by_size_and_served_with_an_etag()
    {
        var person = await world.UserAsync("photo.owner");
        var cookie = await stack.CookieOfAsync(person.UserPrincipalName);
        static string Png(int size)
        {
            var bytes = new byte[33];
            new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, (byte)'I', (byte)'H', (byte)'D', (byte)'R' }.CopyTo(bytes, 0);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(16), (uint)size);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(20), (uint)size);
            return Convert.ToBase64String(bytes);
        }

        (await stack.ApiAsync(cookie, HttpMethod.Put, "/me/v1/photo", new { sizes = new Dictionary<string, string> { ["48"] = Png(48), ["96"] = Png(96), ["240"] = Png(96) } }))
            .Status.Should().Be(HttpStatusCode.BadRequest, "the 240 picture must really be 240 px");
        (await stack.ApiAsync(cookie, HttpMethod.Put, "/me/v1/photo", new { sizes = new Dictionary<string, string> { ["48"] = Png(48), ["96"] = Png(96), ["240"] = Png(240) } }))
            .Status.Should().Be(HttpStatusCode.OK);
        var token = await world.AppTokenAsync();
        var (st, _, res) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{person.Id}/photo?size=240");
        st.Should().Be(HttpStatusCode.OK);
        res.Content.Headers.ContentType!.MediaType.Should().Be("image/png");
        res.Headers.ETag.Should().NotBeNull();
        (await res.Content.ReadAsByteArrayAsync()).Should().Equal(Convert.FromBase64String(Png(240)));
        var (_, dto, _) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{person.Id}?select=photo");
        dto.GetProperty("data").GetProperty("photo").GetProperty("etag").GetString().Should().NotBeNullOrEmpty();
        (await stack.ApiAsync(cookie, HttpMethod.Delete, "/me/v1/photo")).Status.Should().Be(HttpStatusCode.OK);
        (await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{person.Id}/photo")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Csv_import_reports_each_bad_row_and_export_is_safe_for_spreadsheets()
    {
        var admin = await AdminCookieAsync();
        var existing = await world.UserAsync("csv.existing");
        var csv = string.Join("\r\n",
            "userPrincipalName;displayName;department;password",
            "csv.new@dir.test;Người Mới;Kinh doanh;Lantern-Orchid-Thirty",
            $"{existing.UserPrincipalName};;Kế toán;",
            "csv.wrongdomain@elsewhere.test;Wrong Domain;;Lantern-Orchid-Thirty",
            "csv.weak@dir.test;Weak Password;;password1234",
            "csv.formula@dir.test;=HYPERLINK(\"http://evil\");;Lantern-Orchid-Thirty",
            "");
        var (st, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users/import", new { csv });
        st.Should().Be(HttpStatusCode.OK, body.ToString());
        var data = body.GetProperty("data");
        data.GetProperty("created").GetInt32().Should().Be(2);
        data.GetProperty("updated").GetInt32().Should().Be(1);
        var errors = data.GetProperty("errors").EnumerateArray().Select(e => (e.GetProperty("row").GetInt32(), e.GetProperty("code").GetString())).ToList();
        errors.Should().BeEquivalentTo([(4, "domain_not_verified"), (5, "password_common")]);
        (await world.DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == existing.Id).Select(u => u.Department).SingleAsync())).Should().Be("Kế toán");
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users/import", new { csv = string.Join("\r\n", "userPrincipalName,secret", "x@dir.test,1") })).Status
            .Should().Be(HttpStatusCode.BadRequest);

        using var c = stack.Api.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, "/admin/v1/users/export.csv");
        req.Headers.Add("Cookie", admin);
        req.Headers.Add("X-BlueID-CSRF", "1");
        var res = await c.SendAsync(req);
        res.Content.Headers.ContentType!.MediaType.Should().Be("text/csv");
        var text = await res.Content.ReadAsStringAsync();
        var rows = Csv.Parse(text, 100_000);
        rows[0].Should().Contain(["userPrincipalName", "displayName", "status"]).And.NotContain("password");
        rows.Single(r => r[0] == "csv.formula@dir.test")[1].Should().StartWith("'=", "formula injection is defused");
    }

    [Fact]
    public async Task Bulk_actions_report_per_person_and_have_a_ceiling()
    {
        var admin = await AdminCookieAsync();
        var a = await world.UserAsync("bulk.one");
        var b = await world.UserAsync("bulk.two");
        var me = await world.DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == DirectoryWorld.Admin).Select(u => u.Id).SingleAsync());
        var (st, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users/bulk", new { action = "disable", ids = new[] { a.Id, b.Id, me, Guid.NewGuid() } });
        st.Should().Be(HttpStatusCode.OK, body.ToString());
        var results = body.GetProperty("data").EnumerateArray().ToDictionary(r => r.GetProperty("id").GetGuid(), r => r.GetProperty("ok").GetBoolean() ? "ok" : r.GetProperty("code").GetString());
        results[a.Id].Should().Be("ok");
        results[b.Id].Should().Be("ok");
        results[me].Should().Be("cannot_disable_self");
        results.Values.Should().Contain("user_not_found");
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users/bulk", new { action = "disable", ids = Enumerable.Range(0, 501).Select(_ => Guid.NewGuid()) })).Status
            .Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task People_deleted_more_than_thirty_days_ago_are_purged()
    {
        var u = await world.UserAsync("old.leaver");
        await world.WriterAsync((w, t) => w.DeleteUserAsync(t, u.Id, Actor.System, default));
        await world.DbAsync(db => db.Users.IgnoreQueryFilters().Where(x => x.Id == u.Id)
            .ExecuteUpdateAsync(x => x.SetProperty(v => v.DeletedRestoreUntil, DateTimeOffset.UtcNow.AddMinutes(-1))));
        var purger = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<Application.Features.Directory.DeletedUserPurger>(stack.Web.Services);
        (await purger.RunOnceAsync(default)).Should().BeGreaterThanOrEqualTo(1);
        (await world.DbAsync(db => db.Users.IgnoreQueryFilters().AnyAsync(x => x.Id == u.Id))).Should().BeFalse();
        (await world.DbAsync(db => db.UserAddresses.IgnoreQueryFilters().AnyAsync(x => x.UserId == u.Id))).Should().BeFalse();
    }

    [Fact]
    public async Task Look_alike_names_and_mixed_script_domains_are_refused()
    {
        var admin = await AdminCookieAsync();
        var (st, body) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users",
            new { userPrincipalName = "\u043ewner@dir.test", displayName = "Someone Else", password = "Lantern-Orchid-Thirty", mustChangePassword = false });
        st.Should().Be(HttpStatusCode.UnprocessableEntity, body.ToString());
        body.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("confusable_name", "Cyrillic o next to owner@dir.test");
        var (st2, body2) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users",
            new { userPrincipalName = "impostor.a@dir.test", displayName = "Tenant \u041ewner", password = "Lantern-Orchid-Thirty", mustChangePassword = false });
        st2.Should().Be(HttpStatusCode.UnprocessableEntity, body2.ToString());
        var (st3, _) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/users",
            new { userPrincipalName = "impostor.b@dir.test", displayName = "Tenant Owner", password = "Lantern-Orchid-Thirty", mustChangePassword = false });
        st3.Should().Be(HttpStatusCode.Created, "the same name spelt the same way is two people with one name, not a spoof");

        var (st4, body4) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/domains", new { domain = "p\u0430ypal-mixed.test" });
        st4.Should().Be(HttpStatusCode.UnprocessableEntity);
        body4.GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("mixed_script_domain");
        (await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/domains", new { domain = "p\u0430ypal-mixed.test", confirmMixedScript = true })).Status
            .Should().Be(HttpStatusCode.OK);
    }
}
