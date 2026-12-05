using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>SCIM versions (ETag, If-Match, If-None-Match) and sorting — contract 1.21, docs/00 D52.</summary>
public sealed partial class Phase10Tests
{
    private static string VersionOf(JsonElement resource) => resource.GetProperty("meta").GetProperty("version").GetString()!;

    [Fact]
    public async Task Versions_follow_every_change_and_guard_writes_with_if_match()
    {
        await TenantAsync();
        var (cfgStatus, cfg, _) = await ScimAsync(HttpMethod.Get, Base + "/ServiceProviderConfig");
        cfgStatus.Should().Be(HttpStatusCode.OK);
        cfg.GetProperty("etag").GetProperty("supported").GetBoolean().Should().BeTrue();
        cfg.GetProperty("sort").GetProperty("supported").GetBoolean().Should().BeTrue();

        var (created, user, raw) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser("versioned@" + Domain, "aad-v1"));
        created.Should().Be(HttpStatusCode.Created, user.ToString());
        var id = user.GetProperty("id").GetString()!;
        var v1 = VersionOf(user);
        v1.Should().StartWith("W/\"");
        raw.Headers.ETag!.ToString().Should().Be(v1);

        // GET: same version, 304 for a caller that holds it, 200 with "*"-less other tags.
        var (got, body, getRaw) = await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}");
        got.Should().Be(HttpStatusCode.OK);
        VersionOf(body).Should().Be(v1);
        getRaw.Headers.ETag!.ToString().Should().Be(v1);
        var (notModified, _, nmRaw) = await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}", headers: [("If-None-Match", v1)]);
        notModified.Should().Be(HttpStatusCode.NotModified);
        nmRaw.Headers.ETag!.ToString().Should().Be(v1);
        (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}", headers: [("If-None-Match", "W/\"other\"")])).Status.Should().Be(HttpStatusCode.OK);
        // Projection does not change the version.
        VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}?attributes=userName,meta")).Body).Should().Be(v1);

        // PATCH with the current version: passes, new version.
        var rename = new { Operations = new object[] { new { op = "Replace", path = "displayName", value = "Linh V." } } };
        var (patched, after, patchRaw) = await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}", rename, headers: [("If-Match", v1)]);
        patched.Should().Be(HttpStatusCode.OK, after.ToString());
        var v2 = VersionOf(after);
        v2.Should().NotBe(v1);
        patchRaw.Headers.ETag!.ToString().Should().Be(v2);

        // A stale version: 412, nothing changes (PATCH, PUT, DELETE).
        var other = new { Operations = new object[] { new { op = "Replace", path = "displayName", value = "Stale write" } } };
        var (stale, err, _) = await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}", other, headers: [("If-Match", v1)]);
        stale.Should().Be(HttpStatusCode.PreconditionFailed, err.ToString());
        err.GetProperty("status").GetString().Should().Be("412");
        (await ScimAsync(HttpMethod.Put, $"{Base}/Users/{id}", NewUser("versioned@" + Domain, "aad-v1"), headers: [("If-Match", v1)])).Status
            .Should().Be(HttpStatusCode.PreconditionFailed);
        (await ScimAsync(HttpMethod.Delete, $"{Base}/Users/{id}", headers: [("If-Match", v1)])).Status.Should().Be(HttpStatusCode.PreconditionFailed);
        var still = (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}")).Body;
        still.GetProperty("displayName").GetString().Should().Be("Linh V.");
        VersionOf(still).Should().Be(v2);

        // Weak and strong forms of the tag are the same; "*" matches anything.
        var strong = v2[2..];
        var (put, putBody, _) = await ScimAsync(HttpMethod.Put, $"{Base}/Users/{id}", NewUser("versioned@" + Domain, "aad-v1"), headers: [("If-Match", strong)]);
        put.Should().Be(HttpStatusCode.OK, putBody.ToString());
        var v3 = VersionOf(putBody);

        // Membership changes the user's version (its groups attribute), and a group's rename changes it too.
        var (gs, group, _) = await ScimAsync(HttpMethod.Post, Base + "/Groups", new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }, displayName = "Versioned team", members = new[] { new { value = id } },
        });
        gs.Should().Be(HttpStatusCode.Created, group.ToString());
        var gid = group.GetProperty("id").GetString()!;
        var g1 = VersionOf(group);
        var v4 = VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}")).Body);
        v4.Should().NotBe(v3, "the user is now shown in a group");

        var (renamed, _, renameRaw) = await ScimAsync(HttpMethod.Patch, $"{Base}/Groups/{gid}",
            new { Operations = new object[] { new { op = "Replace", path = "displayName", value = "Versioned squad" } } }, headers: [("If-Match", g1)]);
        renamed.Should().Be(HttpStatusCode.NoContent);
        var g2 = renameRaw.Headers.ETag!.ToString();
        g2.Should().NotBe(g1);
        VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Groups/{gid}")).Body).Should().Be(g2);
        VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}")).Body).Should().NotBe(v4, "the group name the user shows changed");

        // A member's change (outside SCIM: an administrator renames the person) changes the group's version.
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.UpdateUserAsync(_tenant, Guid.Parse(id), new UserPatch(DisplayName: "Linh Vo (HQ)"), Actor.System, default);
        }

        var g3 = VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Groups/{gid}")).Body);
        g3.Should().NotBe(g2);
        (await ScimAsync(HttpMethod.Delete, $"{Base}/Groups/{gid}", headers: [("If-Match", g2)])).Status.Should().Be(HttpStatusCode.PreconditionFailed);

        // Removing the only member changes the version even though no live member row is left to point at.
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Groups/{gid}", new { Operations = new object[] { new { op = "Remove", path = "members" } } },
            headers: [("If-Match", g3)])).Status.Should().Be(HttpStatusCode.NoContent);
        var g4 = VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Groups/{gid}")).Body);
        g4.Should().NotBe(g3);

        // Lists carry the same versions.
        var listed = (await ScimAsync(HttpMethod.Get, Base + "/Groups?filter=" + Uri.EscapeDataString($"id eq \"{gid}\""))).Body;
        VersionOf(listed.GetProperty("Resources")[0]).Should().Be(g4);

        (await ScimAsync(HttpMethod.Delete, $"{Base}/Groups/{gid}", headers: [("If-Match", "*")])).Status.Should().Be(HttpStatusCode.NoContent);
        var current = VersionOf((await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}")).Body);
        (await ScimAsync(HttpMethod.Delete, $"{Base}/Users/{id}", headers: [("If-Match", current)])).Status.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Two_writes_with_the_same_version_run_in_parallel_and_only_one_wins()
    {
        await TenantAsync();
        var (created, user, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser("racer@" + Domain, "aad-race"));
        created.Should().Be(HttpStatusCode.Created, user.ToString());
        var id = user.GetProperty("id").GetString()!;
        var version = VersionOf(user);

        var start = new TaskCompletionSource();
        var writes = Enumerable.Range(0, 6).Select(async i =>
        {
            await start.Task;
            return (await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}",
                new { Operations = new object[] { new { op = "Replace", path = "title", value = $"Writer {i}" } } }, headers: [("If-Match", version)])).Status;
        }).ToList();
        start.SetResult();
        var statuses = await Task.WhenAll(writes);
        statuses.Count(s => s == HttpStatusCode.OK).Should().Be(1, string.Join(",", statuses));
        statuses.Count(s => s == HttpStatusCode.PreconditionFailed).Should().Be(5);
        (await ScimAsync(HttpMethod.Delete, $"{Base}/Users/{id}")).Status.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Lists_sort_by_an_attribute_in_both_orders_and_page_without_overlap()
    {
        await TenantAsync();
        var names = new[] { "Sort Cuong", "Sort An", "Sort Dung", "Sort Binh", "Sort Em" };
        var ids = new List<string>();
        for (var i = 0; i < names.Length; i++)
        {
            var body = (Dictionary<string, object>)NewUser($"sorted{i}@{Domain}", $"aad-sort{i}");
            body["displayName"] = names[i];
            var (s, u, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", body);
            s.Should().Be(HttpStatusCode.Created, u.ToString());
            ids.Add(u.GetProperty("id").GetString()!);
        }

        var filter = Uri.EscapeDataString("displayName sw \"Sort \"");
        async Task<List<string>> Names(string query) => [.. (await ScimAsync(HttpMethod.Get, $"{Base}/Users?filter={filter}&{query}")).Body.GetProperty("Resources")
            .EnumerateArray().Select(r => r.GetProperty("displayName").GetString()!)];

        (await Names("sortBy=displayName")).Should().Equal(names.Order(StringComparer.Ordinal));
        (await Names("sortBy=displayName&sortOrder=descending")).Should().Equal(names.OrderDescending(StringComparer.Ordinal));
        var paged = (await Names("sortBy=displayName&count=2")).Concat(await Names("sortBy=displayName&count=2&startIndex=3"))
            .Concat(await Names("sortBy=displayName&count=2&startIndex=5")).ToList();
        paged.Should().Equal(names.Order(StringComparer.Ordinal));
        (await Names("sortBy=urn:ietf:params:scim:schemas:core:2.0:User:userName")).Should()
            .Equal(names.Select((n, i) => (n, u: $"sorted{i}@{Domain}")).OrderBy(x => x.u, StringComparer.Ordinal).Select(x => x.n));

        // POST .search takes the same parameters.
        var (searched, result, _) = await ScimAsync(HttpMethod.Post, Base + "/Users/.search", new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:SearchRequest" }, filter = "displayName sw \"Sort \"", sortBy = "displayName", sortOrder = "descending",
            count = 1,
        });
        searched.Should().Be(HttpStatusCode.OK, result.ToString());
        result.GetProperty("Resources")[0].GetProperty("displayName").GetString().Should().Be("Sort Em");

        // Unknown attribute or order: invalidValue.
        var (bad, err, _) = await ScimAsync(HttpMethod.Get, Base + "/Users?sortBy=password");
        bad.Should().Be(HttpStatusCode.BadRequest);
        err.GetProperty("scimType").GetString().Should().Be("invalidValue");
        (await ScimAsync(HttpMethod.Get, Base + "/Users?sortBy=displayName&sortOrder=sideways")).Status.Should().Be(HttpStatusCode.BadRequest);

        foreach (var id in ids)
        {
            (await ScimAsync(HttpMethod.Delete, $"{Base}/Users/{id}")).Status.Should().Be(HttpStatusCode.NoContent);
        }
    }
}
