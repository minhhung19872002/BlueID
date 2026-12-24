using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.66 (docs/05 13.40, docs/00 D145): the organisation's own extension attributes over SCIM.</summary>
public sealed partial class Phase10Tests
{
    private const string Own = "urn:blueid:params:scim:schemas:extension:organisation:1.0:User";

    [Fact]
    public async Task The_organisations_own_attributes_travel_over_SCIM()
    {
        await TenantAsync();
        var tag = Guid.NewGuid().ToString("N")[..6];
        string[] names = ["costCenter", "grade", "remote", "badgeUntil"];
        try
        {
            // Nothing defined: discovery does not show the extension, and nobody can send into it.
            (await ScimAsync(HttpMethod.Get, Base + "/Schemas/" + Own)).Status.Should().Be(HttpStatusCode.NotFound);
            await DefineAsync("costCenter", "STRING");
            await DefineAsync("grade", "INTEGER");
            await DefineAsync("remote", "BOOLEAN");
            await DefineAsync("badgeUntil", "DATE");
            await DefineAsync("clearance", "STRING", security: true);

            var schema = (await ScimAsync(HttpMethod.Get, Base + "/Schemas/" + Own)).Body;
            schema.GetProperty("attributes").EnumerateArray().Select(a => a.GetProperty("name").GetString() + ":" + a.GetProperty("type").GetString())
                .Should().BeEquivalentTo(["badgeUntil:string", "costCenter:string", "grade:integer", "remote:boolean"], "security attributes are never shown (D110)");
            (await ScimAsync(HttpMethod.Get, Base + "/Schemas")).Body.GetProperty("totalResults").GetInt32().Should().Be(5);
            (await ScimAsync(HttpMethod.Get, Base + "/ResourceTypes/User")).Body.GetProperty("schemaExtensions").EnumerateArray()
                .Select(x => x.GetProperty("schema").GetString()).Should().Contain(Own);

            // Create, with the spellings identity providers use.
            var (created, body, _) = await ScimAsync(HttpMethod.Post, Base + "/Users",
                Person("ann", new { costCenter = "CC-" + tag, GRADE = "7", remote = "True", badgeUntil = "2027-06-30T00:00:00Z" }));
            created.Should().Be(HttpStatusCode.Created, body.ToString());
            var ann = $"{Base}/Users/{body.GetProperty("id").GetString()}";
            body.GetProperty("schemas").EnumerateArray().Select(s => s.GetString()).Should().Contain(Own);
            Values(body).Should().Be($$"""{"badgeUntil":"2027-06-30","costCenter":"CC-{{tag}}","grade":7,"remote":true}""");

            // A value that does not fit, an unknown name or a security attribute refuses the whole create: no half-made account.
            foreach (var bad in new object[] { new { grade = "seven" }, new { badgeUntil = "30/06/2027" }, new { shoeSize = 42 }, new { clearance = "top" }, new { costCenter = new[] { "a" } } })
            {
                var (st, error, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", Person("bad", bad));
                st.Should().Be(HttpStatusCode.BadRequest, JsonSerializer.Serialize(bad));
                error.GetProperty("scimType").GetString().Should().Be("invalidValue");
            }

            await using (var scope = stack.WebScope())
            {
                (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == $"bad.{tag}@{Domain}"))
                    .Should().BeFalse();
            }

            // Filters and projection.
            await ScimAsync(HttpMethod.Post, Base + "/Users", Person("ben", new { costCenter = "ZZ-" + tag, grade = 12 }));
            (await FoundAsync($"{Own}:costCenter eq \"cc-{tag}\"")).Should().Equal($"ann.{tag}@{Domain}");
            (await FoundAsync($"{Own}:costCenter ew \"-{tag}\" and {Own}:grade eq 12")).Should().Equal($"ben.{tag}@{Domain}");
            (await FoundAsync($"{Own}:remote eq true and {Own}:costCenter pr")).Should().Contain($"ann.{tag}@{Domain}").And.NotContain($"ben.{tag}@{Domain}");
            (await FoundAsync($"{Own}:badgeUntil gt \"2027-06-01\" and userName sw \"ann.{tag}\"")).Should().Equal($"ann.{tag}@{Domain}");
            foreach (var refused in new[] { $"{Own}:grade gt 5", $"{Own}:clearance eq \"top\"" })
            {
                (await ScimAsync(HttpMethod.Get, $"{Base}/Users?filter={Uri.EscapeDataString(refused)}")).Status.Should().Be(HttpStatusCode.BadRequest, refused);
            }

            var only = (await ScimAsync(HttpMethod.Get, $"{ann}?attributes={Uri.EscapeDataString(Own + ":grade")}")).Body;
            Values(only).Should().Be("""{"grade":7}""");
            only.TryGetProperty("userName", out _).Should().BeFalse();

            // PATCH: by path, by the extension's object, and removal. The version follows.
            var before = (await ScimAsync(HttpMethod.Get, ann)).Body.GetProperty("meta").GetProperty("version").GetString();
            var patched = (await ScimAsync(HttpMethod.Patch, ann, Patch(
                new { op = "Replace", path = Own + ":grade", value = (object)8 },
                new { op = "remove", path = Own + ":remote", value = (object)"" },
                new { op = "add", path = (string?)null, value = (object)new Dictionary<string, object> { [Own] = new { costCenter = "CC2-" + tag } } }))).Body;
            Values(patched).Should().Be($$"""{"badgeUntil":"2027-06-30","costCenter":"CC2-{{tag}}","grade":8}""");
            patched.GetProperty("meta").GetProperty("version").GetString().Should().NotBe(before);

            // A PUT that does not know the extension leaves the values alone; one that has it replaces the whole set; removing the object clears it.
            Values((await ScimAsync(HttpMethod.Put, ann, Person("ann", null))).Body).Should().Contain("CC2-");
            Values((await ScimAsync(HttpMethod.Put, ann, Person("ann", new { grade = 9 }))).Body).Should().Be("""{"grade":9}""");
            var cleared = (await ScimAsync(HttpMethod.Patch, ann, Patch(new { op = "remove", path = Own, value = (object)"" }))).Body;
            cleared.TryGetProperty(Own, out _).Should().BeFalse();
        }
        finally
        {
            await using var scope = stack.WebScope();
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            foreach (var x in await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => names.Contains(x.Name) || x.Name == "clearance")
                         .Where(x => db.Domains.IgnoreQueryFilters().Any(d => d.TenantId == x.TenantId && d.Domain == Domain)).ToListAsync())
            {
                await w.DeleteExtensionAttributeAsync(x.TenantId, x.Name, Actor.System, default, x.Security);
            }
        }

        Dictionary<string, object?> Person(string name, object? own)
        {
            var p = new Dictionary<string, object?>
            {
                ["schemas"] = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" }, ["userName"] = $"{name}.{tag}@{Domain}", ["displayName"] = name + " " + tag,
            };
            if (own is not null)
            {
                p[Own] = own;
            }

            return p;
        }

        static object Patch(params object[] operations) => new { schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" }, Operations = operations };

        static string Values(JsonElement user) => JsonSerializer.Serialize(user.GetProperty(Own));

        async Task<List<string?>> FoundAsync(string filter)
        {
            var (st, list, _) = await ScimAsync(HttpMethod.Get, $"{Base}/Users?filter={Uri.EscapeDataString(filter)}");
            st.Should().Be(HttpStatusCode.OK, list.ToString());
            return list.GetProperty("Resources").EnumerateArray().Select(u => u.GetProperty("userName").GetString()).ToList();
        }
    }

    private async Task DefineAsync(string name, string type, bool security = false)
    {
        await using var scope = stack.WebScope();
        var tenant = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Domains.IgnoreQueryFilters().Where(d => d.Domain == Domain).Select(d => d.TenantId).FirstAsync();
        await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>().SaveExtensionAttributeAsync(tenant, null, name, "The " + name, type, null, Actor.System, default, security);
    }
}
