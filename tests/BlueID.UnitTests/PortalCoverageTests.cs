using System.Text.Json;
using System.Text.RegularExpressions;

namespace BlueID.UnitTests;

/// <summary>
/// BUG-197, BUG-198: features the API had and the portal had no button for. Every admin and account path of docs/openapi is mentioned somewhere
/// in the portal (its last fixed segment), or stands here with the reason why not.
/// </summary>
public sealed class PortalCoverageTests
{
    private static readonly Dictionary<string, string> NotInThePortal = new(StringComparer.Ordinal)
    {
        ["/admin/v1/me/admin-access"] = "for the admin center; the portal reads the permissions in /me/v1",
    };

    private static readonly Dictionary<string, string> FieldsNotInThePortal = new(StringComparer.Ordinal)
    {
        ["signingCertificates"] = "the portal takes the identity provider's metadata, which holds them",
        ["adminPassword"] = "the wizard sends the first administrator a link instead",
        ["limits"] = "opaque numbers of the products (contract 1.20): set by the shop, not by hand",
        ["isEmpty"] = "computed, not an input",
    };

    /// <summary>What a person may send must have a field in some form: a whole form was missing once (creating a person, BUG-199).</summary>
    [Theory]
    [InlineData("admin-v1")]
    [InlineData("me-v1")]
    public void Every_field_the_api_takes_is_known_to_the_portal(string contract)
    {
        var words = Regex.Matches(PortalSource(), "\\w+", RegexOptions.CultureInvariant).Select(m => m.Value).ToHashSet(StringComparer.Ordinal);
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root(), "docs", "openapi", contract + ".json")));
        var schemas = json.RootElement.GetProperty("components").GetProperty("schemas");
        var fields = new SortedSet<string>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var operation in json.RootElement.GetProperty("paths").EnumerateObject().SelectMany(p => p.Value.EnumerateObject()))
        {
            if (operation.Value.TryGetProperty("requestBody", out var body) && body.GetProperty("content").TryGetProperty("application/json", out var content))
            {
                Collect(content.GetProperty("schema"));
            }
        }

        fields.Should().NotBeEmpty();
        fields.Where(f => !words.Contains(f) && !FieldsNotInThePortal.ContainsKey(f)).Should().BeEmpty("add it to a form of the portal, or above with its reason");

        void Collect(JsonElement schema)
        {
            if (schema.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            if (schema.TryGetProperty("$ref", out var reference))
            {
                var name = reference.GetString()!.Split('/')[^1];
                if (seen.Add(name))
                {
                    Collect(schemas.GetProperty(name));
                }
            }

            if (schema.TryGetProperty("properties", out var properties))
            {
                foreach (var p in properties.EnumerateObject())
                {
                    fields.Add(p.Name);
                    Collect(p.Value);
                }
            }

            if (schema.TryGetProperty("items", out var items))
            {
                Collect(items);
            }

            foreach (var many in new[] { "oneOf", "anyOf", "allOf" })
            {
                if (schema.TryGetProperty(many, out var options))
                {
                    foreach (var o in options.EnumerateArray())
                    {
                        Collect(o);
                    }
                }
            }
        }
    }

    [Theory]
    [InlineData("admin-v1")]
    [InlineData("me-v1")]
    public void Every_path_of_the_api_is_used_by_the_portal(string contract)
    {
        var root = Root();
        var source = PortalSource();
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "docs", "openapi", contract + ".json")));
        var paths = json.RootElement.GetProperty("paths").EnumerateObject().Select(p => p.Name).ToList();
        paths.Should().NotBeEmpty();
        paths.Where(p => !NotInThePortal.ContainsKey(p))
            .Where(p => !Regex.IsMatch(source, "[/\"`]" + Regex.Escape(LastFixedSegment(p)) + "(?![\\w-])", RegexOptions.CultureInvariant))
            .Should().BeEmpty("an administrator without the admin center needs a way to do it (or add the path above with its reason)");
    }

    [Fact]
    public void Both_languages_of_the_portal_have_the_same_texts()
    {
        var folder = Path.Combine(Root(), "web", "src", "i18n", "locales");
        var en = Keys(Path.Combine(folder, "en.json"));
        var vi = Keys(Path.Combine(folder, "vi.json"));
        // Plural forms differ by language: English "_one", Vietnamese only "_other".
        en.Except(vi).Where(k => !k.EndsWith("_one", StringComparison.Ordinal)).Should().BeEmpty();
        vi.Except(en).Should().BeEmpty();
    }

    private static HashSet<string> Keys(string file)
    {
        using var json = JsonDocument.Parse(File.ReadAllText(file));
        var keys = new HashSet<string>(StringComparer.Ordinal);
        Walk(json.RootElement, "");
        return keys;

        void Walk(JsonElement e, string path)
        {
            foreach (var p in e.EnumerateObject())
            {
                if (p.Value.ValueKind == JsonValueKind.Object)
                {
                    Walk(p.Value, path + p.Name + ".");
                }
                else
                {
                    keys.Add(path + p.Name);
                }
            }
        }
    }

    private static string PortalSource() =>
        string.Join('\n', Directory.EnumerateFiles(Path.Combine(Root(), "web", "src"), "*.ts*", SearchOption.AllDirectories).Select(File.ReadAllText));

    private static string LastFixedSegment(string path) => path.Split('/', StringSplitOptions.RemoveEmptyEntries).Last(s => !s.Contains('{', StringComparison.Ordinal));

    private static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CLAUDE.md")))
        {
            dir = dir.Parent;
        }

        return dir!.FullName;
    }
}
