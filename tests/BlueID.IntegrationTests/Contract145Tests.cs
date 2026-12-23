using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.45 (docs/05 8.7, docs/00 D123, BlueAdmin B-37): who is assigned a licence and does not get it.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract145Tests(StackFixture stack)
{
    private const string Sku = "drive.standard";
    private const string Path = "/admin/v1/license-errors";

    [Fact]
    public async Task People_assigned_a_licence_they_do_not_get_are_listed_with_the_reason_until_it_is_gone()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, bob) = (await PersonAsync(t, "ann"), await PersonAsync(t, "bob"));
        var group = await GroupAsync(admin);
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/licenses", new { sku = Sku });
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/members", new { userId = ann.Id });
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/members", new { userId = bob.Id });

        // No subscription at all: the members are let in and get nothing.
        (await ErrorsAsync(admin)).Should().Equal((ann.Id, group, "license_subscription_missing"), (bob.Id, group, "license_subscription_missing"));
        await MatchesRealLicencesAsync(admin, ann, bob);

        await SubscribeAsync(t, 5, null);
        (await ErrorsAsync(admin)).Should().BeEmpty();
        await MatchesRealLicencesAsync(admin, ann, bob);

        // A direct licence beside the one of the group, then the subscription ends: one row for each way.
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/users/{ann.Id}/licenses", new { sku = Sku });
        var ended = DateTimeOffset.UtcNow.AddSeconds(1);
        await SetAsync(t, s => s.SetProperty(x => x.ValidTo, ended));
        await Task.Delay(1200);
        (await ErrorsAsync(admin)).Should().Equal((ann.Id, null, "license_subscription_expired"), (ann.Id, group, "license_subscription_expired"), (bob.Id, group, "license_subscription_expired"));
        var (_, body) = await stack.ApiAsync(admin, HttpMethod.Get, Path + "?userId=" + bob.Id);
        var row = body.GetProperty("data").GetProperty("items")[0];
        row.GetProperty("since").GetDateTimeOffset().Should().BeCloseTo(ended, TimeSpan.FromMilliseconds(1));
        row.GetProperty("userPrincipalName").GetString().Should().Be(bob.UserPrincipalName);
        row.GetProperty("sku").GetString().Should().Be(Sku);
        row.GetProperty("groupName").GetString().Should().StartWith("Licensed ");
        await MatchesRealLicencesAsync(admin, ann, bob);

        await SetAsync(t, s => s.SetProperty(x => x.ValidTo, (DateTimeOffset?)null).SetProperty(x => x.Status, SubscriptionStatus.Suspended));
        (await ErrorsAsync(admin, "?userId=" + bob.Id)).Should().Equal((bob.Id, group, "license_subscription_suspended"));
        await MatchesRealLicencesAsync(admin, ann, bob);
        await SetAsync(t, s => s.SetProperty(x => x.Status, SubscriptionStatus.Active).SetProperty(x => x.ValidFrom, DateTimeOffset.UtcNow.AddDays(1)));
        (await ErrorsAsync(admin, "?userId=" + bob.Id)).Should().Equal((bob.Id, group, "license_subscription_not_started"));
        await MatchesRealLicencesAsync(admin, ann, bob);

        // Leaving the group, or the organisation, leaves the list.
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/groups/{group}/members/{bob.Id}", null);
        await OkAsync(admin, HttpMethod.Delete, $"/admin/v1/users/{ann.Id}", null);
        (await ErrorsAsync(admin)).Should().BeEmpty();
    }

    [Fact]
    public async Task No_one_waits_for_a_seat_and_a_resource_account_in_the_group_is_named()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var (ann, bob) = (await PersonAsync(t, "ann"), await PersonAsync(t, "bob"));
        var group = await GroupAsync(admin);
        await SubscribeAsync(t, 1, null);
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/licenses", new { sku = Sku });
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/members", new { userId = ann.Id });
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/members", new { userId = bob.Id })).Code.Should().Be("license_seats_exhausted");
        (await CodeAsync(admin, HttpMethod.Post, $"/admin/v1/users/{bob.Id}/licenses", new { sku = Sku })).Code.Should().Be("license_seats_exhausted");
        (await ErrorsAsync(admin)).Should().BeEmpty();

        var (status, room) = await stack.ApiAsync(admin, HttpMethod.Post, "/admin/v1/resource-accounts",
            new { userPrincipalName = "room@" + t.Domain, displayName = "Room", kind = "ROOM" });
        status.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.Created);
        var roomId = room.GetProperty("data").GetProperty("id").GetGuid();
        await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/members", new { userId = roomId });
        (await ErrorsAsync(admin)).Should().Equal((roomId, group, "resource_account_unlicensed"));
    }

    [Fact]
    public async Task The_list_pages_filters_and_stays_inside_the_tenant_and_the_permission()
    {
        var t = await TenantAsync();
        var admin = await stack.CookieOfAsync(t.Admin);
        var people = new List<User>();
        for (var i = 0; i < 5; i++)
        {
            people.Add(await PersonAsync(t, "p" + i));
        }

        var (one, two) = (await GroupAsync(admin), await GroupAsync(admin));
        foreach (var group in new[] { one, two })
        {
            await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/licenses", new { sku = Sku });
        }

        foreach (var group in new[] { one, two })
        {
            foreach (var p in people)
            {
                await OkAsync(admin, HttpMethod.Post, $"/admin/v1/groups/{group}/members", new { userId = p.Id });
            }
        }

        var seen = new List<(Guid, Guid?, string)>();
        string? cursor = null;
        do
        {
            var (_, body) = await stack.ApiAsync(admin, HttpMethod.Get, $"{Path}?top=3&count=true" + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)));
            var page = body.GetProperty("data");
            page.GetProperty("count").GetInt64().Should().Be(10);
            seen.AddRange(Rows(page));
            cursor = page.GetProperty("nextCursor").GetString();
        }
        while (cursor is not null);
        seen.Should().HaveCount(10).And.OnlyHaveUniqueItems();
        seen.Select(x => x.Item1).Should().Equal(people.SelectMany(p => new[] { p.Id, p.Id }), "ordered by sign-in name");

        (await ErrorsAsync(admin, "?groupId=" + one)).Should().HaveCount(5);
        (await ErrorsAsync(admin, "?sku=mail.standard")).Should().BeEmpty();
        (await ErrorsAsync(admin, "?sku=" + Sku)).Should().HaveCount(10);

        var other = await TenantAsync();
        (await ErrorsAsync(await stack.CookieOfAsync(other.Admin), "?groupId=" + one)).Should().BeEmpty();
        (await stack.ApiAsync(await stack.CookieOfAsync(people[0].UserPrincipalName), HttpMethod.Get, Path)).Status.Should().Be(HttpStatusCode.Forbidden);
    }

    // ---- helpers ----------------------------------------------------------------------------------------------------------------------

    /// <summary>The list and Licensing.EffectiveAsync (what tokens carry) must tell the same story.</summary>
    private async Task MatchesRealLicencesAsync(string admin, params User[] people)
    {
        await using var scope = stack.WebScope();
        var effective = await scope.ServiceProvider.GetRequiredService<Licensing>().EffectiveAsync([.. people.Select(p => p.Id)], default);
        var failing = (await ErrorsAsync(admin)).Select(x => x.Item1).ToHashSet();
        foreach (var p in people)
        {
            failing.Contains(p.Id).Should().Be(!effective[p.Id].Contains(Sku));
        }
    }

    private static List<(Guid, Guid?, string)> Rows(JsonElement page) => page.GetProperty("items").EnumerateArray()
        .Select(e => (e.GetProperty("userId").GetGuid(), e.GetProperty("groupId").ValueKind == JsonValueKind.Null ? (Guid?)null : e.GetProperty("groupId").GetGuid(), e.GetProperty("code").GetString()!))
        .ToList();

    private async Task<List<(Guid, Guid?, string)>> ErrorsAsync(string cookie, string query = "")
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, Path + query);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return Rows(body.GetProperty("data"));
    }

    private async Task<Guid> GroupAsync(string cookie)
    {
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/groups", new { displayName = "Licensed " + Guid.NewGuid().ToString("N")[..6], type = "SECURITY" });
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        return body.GetProperty("data").GetProperty("id").GetGuid();
    }

    private async Task SubscribeAsync(TestTenant t, int seats, DateTimeOffset? validTo)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SetSubscriptionAsync(t.Id, Sku, seats, validTo, Actor.System, default);
    }

    private async Task SetAsync(TestTenant t, Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<Subscription>> change)
    {
        await using var scope = stack.WebScope();
        await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Subscriptions.IgnoreQueryFilters().Where(s => s.TenantId == t.Id).ExecuteUpdateAsync(change);
    }

    private async Task OkAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, response.ToString());
    }

    private async Task<(HttpStatusCode Status, string? Code, string? Field)> CodeAsync(string cookie, HttpMethod method, string path, object? body)
    {
        var (status, response) = await stack.ApiAsync(cookie, method, path, body);
        var error = response.GetProperty("errors")[0];
        return (status, error.GetProperty("code").GetString(), error.GetProperty("field").GetString());
    }

    private sealed record TestTenant(Guid Id, string Domain, string Admin);

    private async Task<TestTenant> TenantAsync()
    {
        var slug = "c145-" + Guid.NewGuid().ToString("N")[..8];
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
