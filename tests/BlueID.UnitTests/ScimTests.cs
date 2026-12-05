using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Scim;
using BlueID.Domain;

namespace BlueID.UnitTests;

/// <summary>SCIM filter (RFC 7644 3.4.2.2) and PATCH (3.5.2) as large IdPs send them; random input never escapes as anything but invalidFilter.</summary>
public sealed class ScimTests
{
    private static readonly Dictionary<string, ScimComparison> Attributes = new(StringComparer.Ordinal)
    {
        ["id"] = ScimCompare.Id<User>(u => u.Id),
        ["externalid"] = ScimCompare.Text<User>(u => u.ExternalId, caseExact: true),
        ["username"] = ScimCompare.Text<User>(u => u.UserPrincipalName),
        ["displayname"] = ScimCompare.Text<User>(u => u.DisplayName),
        ["name.givenname"] = ScimCompare.Text<User>(u => u.GivenName),
        ["active"] = ScimCompare.Flag<User>(u => u.Status == UserStatus.Active),
        ["emails.value"] = ScimCompare.Text<User>(u => u.UserPrincipalName),
        ["emails.type"] = ScimCompare.Constant("work"),
        ["meta.lastmodified"] = ScimCompare.Date<User>(u => u.UpdatedAt),
        ["enterprise.department"] = ScimCompare.Text<User>(u => u.Department),
    };

    private static readonly User[] People =
    [
        new() { UserPrincipalName = "lan@acme.test", DisplayName = "Lan Pham", GivenName = "Lan", ExternalId = "A-1", Department = "Sales", UpdatedAt = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero) },
        new() { UserPrincipalName = "minh@acme.test", DisplayName = "Minh Tran", GivenName = "Minh", ExternalId = "a-2", Department = "R&D", Status = UserStatus.Disabled,
            UpdatedAt = new(2026, 11, 20, 0, 0, 0, TimeSpan.Zero) },
        new() { UserPrincipalName = "kenji@other.test", DisplayName = "Kenji Sato", ExternalId = null, UpdatedAt = new(2026, 11, 25, 0, 0, 0, TimeSpan.Zero) },
    ];

    private static string[] Match(string filter)
    {
        var f = ScimFilter.Parse<User>(filter, Attributes).Compile();
        return People.Where(f).Select(u => u.UserPrincipalName).ToArray();
    }

    [Theory]
    [InlineData("userName eq \"LAN@acme.test\"", "lan@acme.test")]
    [InlineData("USERNAME Eq \"minh@acme.test\"", "minh@acme.test")]
    [InlineData("externalId eq \"a-1\"", "")]
    [InlineData("externalId eq \"A-1\"", "lan@acme.test")]
    [InlineData("userName ew \"@acme.test\" and active eq true", "lan@acme.test")]
    [InlineData("not (userName sw \"lan\") and userName co \"acme\"", "minh@acme.test")]
    [InlineData("externalId pr", "lan@acme.test,minh@acme.test")]
    [InlineData("emails[type eq \"work\" and value co \"kenji\"]", "kenji@other.test")]
    [InlineData("urn:ietf:params:scim:schemas:core:2.0:User:userName eq \"kenji@other.test\"", "kenji@other.test")]
    [InlineData("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq \"r&d\"", "minh@acme.test")]
    [InlineData("meta.lastModified gt \"2026-11-10T00:00:00Z\" or name.givenName eq \"Lan\"", "lan@acme.test,minh@acme.test,kenji@other.test")]
    [InlineData("displayName eq \"Lan \\\"The\\\" Pham\"", "")]
    [InlineData("id eq \"not-a-guid\"", "")]
    public void Filters_match_as_rfc7644_says(string filter, string expected) =>
        Match(filter).Should().Equal(expected.Length == 0 ? [] : expected.Split(','));

    [Theory]
    [InlineData("")]
    [InlineData("userName")]
    [InlineData("userName eq")]
    [InlineData("userName xx \"a\"")]
    [InlineData("password eq \"secret\"")]
    [InlineData("(userName eq \"a\"")]
    [InlineData("userName eq \"a\" and")]
    [InlineData("not userName eq \"a\"")]
    [InlineData("emails[type eq \"work\"")]
    [InlineData("emails[type eq \"work\"][value eq \"x\"]")]
    [InlineData("userName eq \"unterminated")]
    [InlineData("active eq \"maybe\"")]
    public void Bad_filters_are_invalidFilter(string filter)
    {
        var act = () => ScimFilter.Parse<User>(filter, Attributes);
        act.Should().Throw<ScimException>().Which.ScimType.Should().Be("invalidFilter");
    }

    [Fact]
    public void Random_filters_fail_only_as_invalidFilter()
    {
        var rnd = new Random(20261129);
        var pieces = new[] { "userName", "eq", "ne", "co", "sw", "pr", "and", "or", "not", "(", ")", "[", "]", "\"x\"", "\"", "\\", "true", "1.5", "null",
            "emails", ".", "value", "urn:ietf:params:scim:schemas:core:2.0:User:", " ", "\u0000", "é", "active" };
        for (var i = 0; i < 5000; i++)
        {
            var text = string.Concat(Enumerable.Range(0, rnd.Next(1, 14)).Select(_ => pieces[rnd.Next(pieces.Length)] + (rnd.Next(3) == 0 ? "" : " ")));
            try
            {
                var f = ScimFilter.Parse<User>(text, Attributes).Compile();
                _ = People.Where(f).ToList();
            }
            catch (ScimException e)
            {
                e.ScimType.Should().Be("invalidFilter", text);
            }
        }

        // Limits: depth and length.
        var deep = string.Concat(Enumerable.Repeat("(", 40)) + "userName eq \"a\"" + string.Concat(Enumerable.Repeat(")", 40));
        ((Action)(() => ScimFilter.Parse<User>(deep, Attributes))).Should().Throw<ScimException>();
        ((Action)(() => ScimFilter.Parse<User>("userName eq \"" + new string('a', 3000) + "\"", Attributes))).Should().Throw<ScimException>();
    }

    private static JsonObject Doc() => JsonNode.Parse("""
        {"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"1","userName":"lan@acme.test","active":true,"displayName":"Lan",
         "name":{"givenName":"Lan","familyName":"Pham"},"emails":[{"value":"lan@acme.test","type":"work","primary":true}],
         "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Sales"},
         "members":[{"value":"a"},{"value":"b"}]}
        """)!.AsObject();

    private static JsonObject Patch(string operations)
    {
        var doc = Doc();
        ScimPatch.Apply(doc, JsonDocument.Parse($$"""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":{{operations}}}""").RootElement);
        return doc;
    }

    [Fact]
    public void Patch_follows_rfc7644_and_what_entra_and_okta_send()
    {
        Patch("""[{"op":"Replace","path":"active","value":"False"}]""")["active"]!.ToString().Should().Be("False");
        Patch("""[{"op":"replace","path":"name.familyName","value":"Vo"}]""")["name"]!["familyName"]!.ToString().Should().Be("Vo");
        Patch("""[{"op":"replace","value":{"displayName":"Lan P","name.givenName":"Thu Lan"}}]""")["displayName"]!.ToString().Should().Be("Lan P");
        Patch("""[{"op":"add","path":"phoneNumbers[type eq \"work\"].value","value":"123"}]""")["phoneNumbers"]![0]!["type"]!.ToString().Should().Be("work");
        Patch("""[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"R&D"}]""")
            ["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]!["department"]!.ToString().Should().Be("R&D");
        Patch("""[{"op":"add","value":{"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"E1"}}}]""")
            ["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]!["employeeNumber"]!.ToString().Should().Be("E1");
        Patch("""[{"op":"add","path":"members","value":[{"value":"b"},{"value":"c"}]}]""")["members"]!.AsArray().Select(m => m!["value"]!.ToString())
            .Should().Equal("a", "b", "c");
        Patch("""[{"op":"remove","path":"members[value eq \"a\"]"}]""")["members"]!.AsArray().Should().ContainSingle();
        Patch("""[{"op":"remove","path":"members","value":[{"value":"b"}]}]""")["members"]!.AsArray().Select(m => m!["value"]!.ToString()).Should().Equal("a");
        Patch("""[{"op":"replace","path":"members","value":[{"value":"z"}]}]""")["members"]!.AsArray().Select(m => m!["value"]!.ToString()).Should().Equal("z");
        Patch("""[{"op":"remove","path":"name.givenName"}]""")["name"]!.AsObject().ContainsKey("givenName").Should().BeFalse();

        foreach (var bad in new[] { """[{"op":"move","path":"active"}]""", """[{"op":"remove"}]""", """[{"op":"replace","value":"x"}]""", "{}" })
        {
            ((Action)(() => Patch(bad))).Should().Throw<ScimException>(bad);
        }
    }

    [Fact]
    public void Versions_are_weak_tags_and_preconditions_accept_lists_star_and_both_forms()
    {
        var at = new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
        var v = ScimVersions.Of("user", at, null, 0);
        v.Should().MatchRegex("^W/\"[0-9a-f]{20}\"$");
        ScimVersions.Of("user", at, null, 0).Should().Be(v);
        ScimVersions.Of("user", at.AddTicks(1), null, 0).Should().NotBe(v);
        ScimVersions.Of("user", at, null, 1).Should().NotBe(v);
        ScimVersions.Of("group", at, null, 0).Should().NotBe(v);

        ScimVersions.Matches(v, v).Should().BeTrue();
        ScimVersions.Matches(v[2..], v).Should().BeTrue();
        ScimVersions.Matches("*", v).Should().BeTrue();
        ScimVersions.Matches("W/\"a\", " + v, v).Should().BeTrue();
        ScimVersions.Matches("W/\"a\"", v).Should().BeFalse();
        ScimVersions.Matches("", v).Should().BeFalse();
    }
}
