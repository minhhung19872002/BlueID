using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.59 (docs/05 8.2, docs/00 D137, docs/13 row 7l): extension attributes in filters and dynamic group rules.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract159Tests(StackFixture stack)
{
    /// <summary>Rules and who of ann (CC-42, 10, contractor, 2026-03-01), bob (cc-7, 9, false, 2025-12-31) and eve (nothing) they pick.</summary>
    private static readonly (string Rule, string Expected)[] Rules =
    [
        ("extensions.costCenter eq \"cc-42\"", "ann"),
        ("extensions.costCenter ne \"CC-42\" and displayName sw \"Person\"", "bob,eve"),
        ("extensions.costCenter sw \"CC\"", "ann,bob"),
        ("extensions.level gt 9", "ann"),
        ("extensions.level in (9, 11)", "bob"),
        ("not (extensions.level ge 10) and displayName sw \"Person\"", "bob,eve"),
        ("extensions.contractor eq true", "ann"),
        ("extensions.contractor ne true and displayName sw \"Person\"", "bob,eve"),
        ("extensions.startDate lt \"2026-01-01\"", "bob"),
        ("extensions.startDate eq null and displayName sw \"Person\"", "eve"),
    ];

    [Fact]
    public async Task The_same_rule_picks_the_same_people_in_a_list_a_new_group_and_after_a_change()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        foreach (var (name, type) in new[] { ("costCenter", "STRING"), ("level", "INTEGER"), ("contractor", "BOOLEAN"), ("startDate", "DATE") })
        {
            await DefineAsync(admin, name, type);
        }

        var people = new Dictionary<string, User> { ["ann"] = await PersonAsync(t, "ann"), ["bob"] = await PersonAsync(t, "bob"), ["eve"] = await PersonAsync(t, "eve") };
        string Names(IEnumerable<Guid> ids) => string.Join(',', people.Where(p => ids.Contains(p.Value.Id)).Select(p => p.Key).Order(StringComparer.Ordinal));

        // Groups made before anyone has a value: their members come from the change of each person (in memory).
        var early = new Dictionary<string, Guid>();
        foreach (var (rule, _) in Rules)
        {
            early[rule] = await GroupAsync(admin, rule);
        }

        await SetAsync(admin, people["ann"].Id, new() { ["costCenter"] = "CC-42", ["level"] = 10, ["contractor"] = true, ["startDate"] = "2026-03-01" });
        await SetAsync(admin, people["bob"].Id, new() { ["costCenter"] = "cc-7", ["level"] = 9, ["contractor"] = false, ["startDate"] = "2025-12-31" });
        foreach (var (rule, expected) in Rules)
        {
            var (status, list) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/users?top=50&filter=" + Uri.EscapeDataString(rule));
            status.Should().Be(HttpStatusCode.OK, rule + " " + list);
            Names(list.GetProperty("data").GetProperty("items").EnumerateArray().Select(u => u.GetProperty("id").GetGuid())).Should().Be(expected, "list: " + rule);
            Names(await MembersAsync(early[rule])).Should().Be(expected, "in memory: " + rule);
            Names(await MembersAsync(await GroupAsync(admin, rule))).Should().Be(expected, "in SQL: " + rule);
        }

        // A value taken away takes the membership with it.
        await SetAsync(admin, people["ann"].Id, new() { ["level"] = null });
        Names(await MembersAsync(early["extensions.level gt 9"])).Should().BeEmpty();
    }

    [Fact]
    public async Task Unknown_names_wrong_values_and_security_attributes_are_refused_and_an_attribute_in_a_rule_stays()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        await DefineAsync(admin, "level", "INTEGER");
        await DefineAsync(admin, "startDate", "DATE");
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SaveExtensionAttributeAsync(t.Id, null, "clearance", "Clearance", "STRING", null, Actor.System, default, security: true);
        }

        foreach (var bad in new[] { "extensions.nothing eq 1", "extensions.level eq \"high\"", "extensions.level co \"1\"", "extensions.startDate gt \"1/2/2026\"", "extensions.clearance eq \"secret\"" })
        {
            var (status, body) = await stack.ApiAsync(admin, HttpMethod.Get, "/admin/v1/users?filter=" + Uri.EscapeDataString(bad));
            status.Should().Be(HttpStatusCode.BadRequest, bad);
            Code(body).Should().Be("filter_invalid", bad);
            Code((await CreateGroupAsync(admin, bad)).Body).Should().Be("group_rule_invalid", bad);
        }

        // Another organisation's attribute is unknown here.
        var other = await TenantAsync();
        Code((await CreateGroupAsync(await stack.CookieOfAsync(other.Admin), "extensions.level gt 1")).Body).Should().Be("group_rule_invalid");

        var group = await GroupAsync(admin, "extensions.level gt 1");
        // Only naming it counts, not a value that looks like it.
        await GroupAsync(admin, "department eq \"extensions.startDate\"");
        var refused = await stack.ApiAsync(admin, HttpMethod.Delete, "/admin/v1/extension-attributes/level");
        refused.Status.Should().Be(HttpStatusCode.Conflict);
        Code(refused.Body).Should().Be("extension_in_use");
        refused.Body.ToString().Should().Contain("Rule group");
        (await stack.ApiAsync(admin, HttpMethod.Delete, "/admin/v1/extension-attributes/startDate")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Delete, $"/admin/v1/groups/{group}")).Status.Should().Be(HttpStatusCode.OK);
        (await stack.ApiAsync(admin, HttpMethod.Delete, "/admin/v1/extension-attributes/level")).Status.Should().Be(HttpStatusCode.OK);
    }

    private static string Code(JsonElement body) => body.GetProperty("errors")[0].GetProperty("code").GetString()!;

    private async Task DefineAsync(string cookie, string name, string type) =>
        (await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/extension-attributes", new { name, displayName = name, type })).Status.Should().Be(HttpStatusCode.OK);

    private async Task SetAsync(string cookie, Guid user, Dictionary<string, object?> extensions)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Patch, $"/admin/v1/users/{user}", new { extensions });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
    }

    private Task<(HttpStatusCode Status, JsonElement Body)> CreateGroupAsync(string cookie, string rule) =>
        stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/groups",
            new { displayName = "Rule group " + Guid.NewGuid().ToString("N")[..6], type = "SECURITY", membership = "DYNAMIC", dynamicRule = rule });

    private async Task<Guid> GroupAsync(string cookie, string rule)
    {
        var (status, body) = await CreateGroupAsync(cookie, rule);
        ((int)status).Should().BeInRange(200, 201, body.ToString());
        return body.GetProperty("data").GetProperty("id").GetGuid();
    }

    private Task<List<Guid>> MembersAsync(Guid group) => new DirectoryWorld(stack).DbAsync(db => db.GroupMembers.IgnoreQueryFilters().AsNoTracking()
        .Where(m => m.GroupId == group && m.DeletedAt == null && m.MemberUserId != null).Select(m => m.MemberUserId!.Value).ToListAsync());

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c159-" + Guid.NewGuid().ToString("N")[..8];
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
