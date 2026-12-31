using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.90 (docs/05 13.63, docs/00 D172): groups without an owner, people without a licence of a product, unknown body fields.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract190Tests(StackFixture stack)
{
    private const string Users = "/directory/v1/users";
    private const string Groups = "/directory/v1/groups";
    private readonly DirectoryWorld world = new(stack);

    [Fact]
    public async Task Groups_are_listed_by_whether_they_have_an_owner()
    {
        var tag = "own" + Guid.NewGuid().ToString("N")[..8];
        var (keeper, leaver) = (await world.UserAsync(tag + ".keeper"), await world.UserAsync(tag + ".leaver"));
        async Task<Guid> Add(string name, Guid? owner)
        {
            var g = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup($"{tag} {name}", GroupType.Security), Actor.System, default));
            if (owner is { } o)
            {
                await world.WriterAsync((w, t) => w.AddOwnerAsync(t, g.Id, o, Actor.System, default));
            }

            return g.Id;
        }

        var (owned, bare, left) = (await Add("a", keeper.Id), await Add("b", null), await Add("c", leaver.Id));
        await world.WriterAsync((w, t) => w.DeleteUserAsync(t, leaver.Id, Actor.System, default));

        var token = await world.AppTokenAsync();
        var mine = "&count=true&filter=" + Uri.EscapeDataString($"displayName sw \"{tag}\"");
        (await ListAsync(token, $"{Groups}?hasOwner=false{mine}")).Should().BeEquivalentTo([bare, left], "a deleted owner owns nothing");
        (await ListAsync(token, $"{Groups}?hasOwner=true{mine}")).Should().Equal(owned);
        (await ListAsync(token, $"{Groups}?{mine[1..]}")).Should().HaveCount(3);

        // Pages keep the condition, and the count is of the same rows.
        var (_, first, _) = await world.CallAsync(token, HttpMethod.Get, $"{Groups}?hasOwner=false&top=1{mine}");
        first.GetProperty("data").GetProperty("count").GetInt64().Should().Be(2);
        var next = first.GetProperty("data").GetProperty("nextCursor").GetString()!;
        (await ListAsync(token, $"{Groups}?hasOwner=false&top=1&cursor={Uri.EscapeDataString(next)}{mine}", counted: false)).Should().Equal(left);

        // The administration API: private groups the administrator is not in are there too (those above are private).
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        foreach (var (asked, expected) in new[] { ("false", new[] { bare, left }), ("true", [owned]) })
        {
            var (status, body) = await stack.ApiAsync(admin, HttpMethod.Get, $"/admin/v1/groups?hasOwner={asked}{mine}");
            status.Should().Be(HttpStatusCode.OK, body.ToString());
            body.GetProperty("data").GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).Should().BeEquivalentTo(expected);
            body.GetProperty("data").GetProperty("count").GetInt64().Should().Be(expected.Length);
        }

        (await world.CallAsync(token, HttpMethod.Get, $"{Groups}?hasOwner=perhaps")).Status.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task People_without_a_licence_of_a_product_are_those_whose_licences_do_not_name_it()
    {
        const string sku = "sample.standard";
        var tag = "lic" + Guid.NewGuid().ToString("N")[..8];
        await world.WriterAsync((w, t) => w.SetSubscriptionAsync(t, sku, 500, null, Actor.System, default));
        var (direct, through, none) = (await world.UserAsync(tag + ".direct"), await world.UserAsync(tag + ".through"), await world.UserAsync(tag + ".none"));
        var team = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup(tag, GroupType.Security), Actor.System, default));
        await world.WriterAsync(async (w, t) =>
        {
            await w.AddMemberAsync(t, team.Id, through.Id, null, Actor.System, default);
            await w.AssignLicenseAsync(t, direct.Id, null, sku, Actor.System, default);
            await w.AssignLicenseAsync(t, null, team.Id, sku, Actor.System, default);
            await w.CreateUserAsync(t, new NewUser($"{tag}.room@{DirectoryWorld.Domain}", tag + " room", AccountType: AccountType.Resource, ResourceKind: ResourceKind.Room), Actor.System, default);
        });

        var token = await world.AppTokenAsync();
        var path = $"{Users}?withoutLicense={Uri.EscapeDataString(StackFixture.SampleApi)}&count=true&filter=" + Uri.EscapeDataString($"userPrincipalName sw \"{tag}\"");
        (await ListAsync(token, path)).Should().Equal([none.Id], "neither the holders nor the room");

        // The subscription ends: "licenses" is empty for everybody, and so the list has everybody.
        await SetStatusAsync(SubscriptionStatus.Suspended);
        try
        {
            (await ListAsync(token, path)).Should().BeEquivalentTo([direct.Id, through.Id, none.Id]);
        }
        finally
        {
            await SetStatusAsync(SubscriptionStatus.Active);
        }

        foreach (var wrong in new[] { "https://nothing.example", DirectoryWorld.DirectoryResource, "" })
        {
            var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, $"{Users}?withoutLicense={Uri.EscapeDataString(wrong)}");
            if (wrong.Length == 0)
            {
                status.Should().Be(HttpStatusCode.OK, "an empty parameter is no condition, as with filter");
                continue;
            }

            status.Should().Be(HttpStatusCode.BadRequest, body.ToString());
            Errors(body).Should().Equal(("license_resource_unknown", "withoutLicense"));
        }

        async Task SetStatusAsync(SubscriptionStatus status)
        {
            var tenant = await world.TenantAsync();
            await world.DbAsync(db => db.Subscriptions.IgnoreQueryFilters().Where(s => s.TenantId == tenant && s.ProductSku == sku)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.Status, status)));
        }
    }

    [Fact]
    public async Task A_new_person_takes_office_phone_and_country_and_a_wrong_country_is_refused()
    {
        var token = await world.AppTokenAsync();
        var upn = $"new{Guid.NewGuid():N}"[..14] + "@" + DirectoryWorld.Domain;
        object Body(string country) => new
        {
            userPrincipalName = upn, displayName = "New " + upn[..8], password = StackFixture.UserPassword, office = "HN-3", mobilePhone = "+84 90 000 0000", usageLocation = country,
        };
        var (status, body, _) = await world.CallAsync(token, HttpMethod.Post, Users, Body("Vietnam"));
        status.Should().Be(HttpStatusCode.BadRequest);
        Errors(body).Should().Equal(("usage_location_invalid", "usageLocation"));

        (status, body, _) = await world.CallAsync(token, HttpMethod.Post, Users, Body("VN"));
        status.Should().Be(HttpStatusCode.Created, body.ToString());
        var person = body.GetProperty("data");
        (person.GetProperty("office").GetString(), person.GetProperty("mobilePhone").GetString(), person.GetProperty("usageLocation").GetString())
            .Should().Be(("HN-3", "+84 90 000 0000", "VN"));
    }

    [Fact]
    public async Task Unknown_fields_are_ignored_unless_the_caller_asks_to_be_told()
    {
        var token = await world.AppTokenAsync();
        var person = await world.UserAsync("strict" + Guid.NewGuid().ToString("N")[..8]);
        var path = $"{Users}/{person.Id}";
        const string body = """{ "jobTitle": "Lead", "managerId": "x", "extensions": {}, "shoeSize": 41 }""";

        var (status, answer, applied) = await PatchAsync(body, "respond-async, handling=strict");
        status.Should().Be(HttpStatusCode.BadRequest);
        applied.Should().Be("handling=strict");
        Errors(answer).Should().Equal(("field_unknown", "managerId"), ("field_unknown", "shoeSize"));
        (await TitleAsync()).Should().BeNull("nothing is written");

        (status, _, applied) = await PatchAsync(body, null);
        status.Should().Be(HttpStatusCode.OK, "as before 1.90");
        applied.Should().BeNull();
        (await TitleAsync()).Should().Be("Lead");

        (status, _, _) = await PatchAsync("""{ "JobTitle": "Chief" }""", "handling=strict");
        status.Should().Be(HttpStatusCode.OK, "names are read whatever their case, as without the header");
        (await TitleAsync()).Should().Be("Chief");
        (status, answer, _) = await PatchAsync("{ broken", "handling=strict");
        status.Should().Be(HttpStatusCode.BadRequest);
        Errors(answer)[0].Code.Should().Be("bad_request");

        // Fields inside the resource block are looked at too.
        using var c = stack.Api.CreateClient();
        using var create = Request(HttpMethod.Post, Users, """{ "accountType": "RESOURCE", "resource": { "kind": "ROOM", "colour": "red" } }""", "handling=\"strict\"");
        var res = await c.SendAsync(create);
        Errors(JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement).Should().Equal(("field_unknown", "resource.colour"));

        async Task<(HttpStatusCode, JsonElement, string?)> PatchAsync(string json, string? prefer)
        {
            using var client = stack.Api.CreateClient();
            using var request = Request(HttpMethod.Patch, path, json, prefer);
            request.Headers.TryAddWithoutValidation("If-Match", "*");
            var response = await client.SendAsync(request);
            return (response.StatusCode, JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone(),
                response.Headers.TryGetValues("Preference-Applied", out var v) ? v.Single() : null);
        }

        HttpRequestMessage Request(HttpMethod method, string to, string json, string? prefer)
        {
            var request = new HttpRequestMessage(method, to) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (prefer is not null)
            {
                request.Headers.TryAddWithoutValidation("Prefer", prefer);
            }

            return request;
        }

        Task<string?> TitleAsync() => world.DbAsync(db => db.Users.IgnoreQueryFilters().Where(u => u.Id == person.Id).Select(u => u.JobTitle).SingleAsync());
    }

    private static List<(string Code, string? Field)> Errors(JsonElement body) =>
        [.. body.GetProperty("errors").EnumerateArray().Select(e => (e.GetProperty("code").GetString()!, e.GetProperty("field").GetString()))];

    private async Task<List<Guid>> ListAsync(string token, string path, bool counted = true)
    {
        var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, path);
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var ids = body.GetProperty("data").GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToList();
        if (counted)
        {
            body.GetProperty("data").GetProperty("count").GetInt64().Should().Be(ids.Count);
        }

        return ids;
    }
}
