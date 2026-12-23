using System.Net;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;

namespace BlueID.IntegrationTests;

/// <summary>Contract 1.52 (docs/05 8.7, 13.26; docs/00 D130), B-44 of BlueAdmin: the organisation chooses the fields of the profile card.</summary>
[Collection(StackCollection.Name)]
public sealed class Contract152Tests(StackFixture stack)
{
    private const string Policy = "/admin/v1/policies/profile-card";

    [Fact]
    public async Task The_organisation_chooses_the_fields_and_products_get_the_card_ready_made()
    {
        var world = new DirectoryWorld(stack);
        var slug = Guid.NewGuid().ToString("N")[..6];
        var (cost, secret) = ("cost" + slug, "secret" + slug);
        var person = await world.UserAsync("card." + slug, "Accounts");
        var boss = await world.UserAsync("boss." + slug);
        await world.WriterAsync(async (w, t) =>
        {
            await w.SaveExtensionAttributeAsync(t, null, cost, "Cost centre", "INTEGER", null, Actor.System, default);
            await w.SaveExtensionAttributeAsync(t, null, secret, "Clearance", "STRING", null, Actor.System, default, security: true);
            await w.SetManagerAsync(t, person.Id, boss.Id, Actor.System, default);
            var unit = await w.CreateOrgUnitAsync(t, "Unit " + slug, null, Actor.System, default);
            await w.SetOrgUnitAsync(t, person.Id, unit.Id, Actor.System, default);
        });
        var admin = await stack.CookieOfAsync(DirectoryWorld.Admin);
        var token = await world.AppTokenAsync();
        await OkAsync(admin, HttpMethod.Patch, $"/admin/v1/users/{person.Id}", new { jobTitle = "Lead", employeeId = "E-1", employeeHireDate = "2026-01-05",
            extensions = new Dictionary<string, object> { [cost] = 42 } });
        try
        {
            var policy = await OkAsync(admin, HttpMethod.Get, Policy);
            policy.GetProperty("isDefault").GetBoolean().Should().BeTrue();
            policy.GetProperty("fields").EnumerateArray().Select(f => f.GetString()).Should().Equal(ProfileCards.Default);
            var available = policy.GetProperty("available").EnumerateArray().ToDictionary(f => f.GetProperty("name").GetString()!);
            available["extensions." + cost].GetProperty("label").GetString().Should().Be("Cost centre");
            available.Keys.Should().NotContain("extensions." + secret, "security attributes never show").And.NotContain("employeeLeaveDate");
            // Pronouns are off for this organisation and the phones are empty: left out.
            Names(await CardAsync(world, token, person.Id)).Should().Equal("jobTitle", "department", "manager", "mail");

            string[] chosen = ["extensions." + cost, "manager", "orgUnit", "employeeHireDate", "office", "jobTitle"];
            var set = await OkAsync(admin, HttpMethod.Put, Policy, new { fields = chosen });
            set.GetProperty("isDefault").GetBoolean().Should().BeFalse();
            set.GetProperty("fields").EnumerateArray().Select(f => f.GetString()).Should().Equal(chosen);
            var card = await CardAsync(world, token, person.Id);
            Names(card).Should().Equal("extensions." + cost, "manager", "orgUnit", "employeeHireDate", "jobTitle");
            var fields = card.GetProperty("fields");
            (fields[0].GetProperty("label").GetString(), fields[0].GetProperty("type").GetString(), fields[0].GetProperty("value").GetInt32()).Should().Be(("Cost centre", "INTEGER", 42));
            (fields[1].GetProperty("type").GetString(), fields[1].GetProperty("value").GetProperty("id").GetGuid()).Should().Be(("PERSON", boss.Id));
            fields[2].GetProperty("value").GetString().Should().Be("Unit " + slug);
            (fields[3].GetProperty("type").GetString(), fields[3].GetProperty("value").GetString()).Should().Be(("DATE", "2026-01-05"));

            Code(await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { fields = new[] { "password" } })).Should().Be("profile_card_field_invalid");
            Code(await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { fields = new[] { "mail", "mail" } })).Should().Be("profile_card_field_invalid");
            Code(await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { fields = new[] { "extensions." + secret } })).Should().Be("profile_card_field_invalid");
            Code(await stack.ApiAsync(admin, HttpMethod.Put, Policy, new { fields = new[] { "extensions.unknown" } })).Should().Be("profile_card_field_invalid");
            (await stack.ApiAsync(await stack.CookieOfAsync(person.UserPrincipalName), HttpMethod.Put, Policy, new { fields = Array.Empty<string>() })).Status
                .Should().Be(HttpStatusCode.Forbidden);

            // An older client saves the optional profile fields: the choice stays.
            await OkAsync(admin, HttpMethod.Put, "/admin/v1/policies/profile-fields", new { pronouns = false, namePronunciation = false });
            (await OkAsync(admin, HttpMethod.Get, Policy)).GetProperty("fields").GetArrayLength().Should().Be(chosen.Length);

            // A deleted attribute leaves the card; the card can be empty.
            await world.WriterAsync((w, t) => w.DeleteExtensionAttributeAsync(t, cost, Actor.System, default));
            (await OkAsync(admin, HttpMethod.Get, Policy)).GetProperty("fields").EnumerateArray().Select(f => f.GetString()).Should().Equal(chosen[1..]);
            await OkAsync(admin, HttpMethod.Put, Policy, new { fields = Array.Empty<string>() });
            var bare = await CardAsync(world, token, person.Id);
            Names(bare).Should().BeEmpty();
            bare.GetProperty("displayName").GetString().Should().Be(person.DisplayName);
        }
        finally
        {
            (await OkAsync(admin, HttpMethod.Put, Policy, new { fields = (string[]?)null })).GetProperty("isDefault").GetBoolean().Should().BeTrue();
        }
    }

    private static async Task<JsonElement> CardAsync(DirectoryWorld world, string token, Guid id)
    {
        var (status, body, _) = await world.CallAsync(token, HttpMethod.Get, $"/directory/v1/users/{id}/card");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        return body.GetProperty("data");
    }

    private static IEnumerable<string?> Names(JsonElement card) => card.GetProperty("fields").EnumerateArray().Select(f => f.GetProperty("name").GetString());

    private static string? Code((HttpStatusCode Status, JsonElement Body) r) => r.Body.GetProperty("errors")[0].GetProperty("code").GetString();

    private async Task<JsonElement> OkAsync(string cookie, HttpMethod method, string path, object? body = null)
    {
        var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
        status.Should().Be(HttpStatusCode.OK, answer.ToString());
        return answer.GetProperty("data");
    }
}
