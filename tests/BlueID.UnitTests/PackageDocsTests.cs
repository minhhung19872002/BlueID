using System.Reflection;
using System.Xml.Linq;
using BlueID.AspNetCore;

namespace BlueID.UnitTests;

/// <summary>
/// Contract 1.20: every public type and member of BlueID.AspNetCore is documented in the XML file that ships in the NuGet package
/// (IDE tooltips), and every public interface and entry point has its section in docs/11 "Tham chiếu gói".
/// </summary>
public sealed class PackageDocsTests
{
    private static readonly Assembly Package = typeof(BlueIdOptions).Assembly;

    private static XDocument Xml()
    {
        var path = Path.ChangeExtension(Package.Location, ".xml");
        File.Exists(path).Should().BeTrue("GenerateDocumentationFile must stay on for the package");
        return XDocument.Load(path);
    }

    private static Dictionary<string, XElement> Members() =>
        Xml().Descendants("member").ToDictionary(m => m.Attribute("name")!.Value, StringComparer.Ordinal);

    private static bool Documented(XElement m) =>
        m.Element("inheritdoc") is not null || !string.IsNullOrWhiteSpace(m.Element("summary")?.Value);

    [Fact]
    public void Every_public_type_has_a_summary()
    {
        var members = Members();
        var missing = Package.GetExportedTypes()
            .Where(t => !members.TryGetValue("T:" + t.FullName!.Replace('+', '.'), out var m) || !Documented(m))
            .Select(t => t.FullName).ToList();
        missing.Should().BeEmpty();
    }

    [Fact]
    public void Every_public_method_and_property_is_documented_or_is_a_documented_record_parameter()
    {
        var members = Members();
        var missing = new List<string>();
        foreach (var type in Package.GetExportedTypes())
        {
            var name = type.FullName!.Replace('+', '.');
            var typeDoc = members.GetValueOrDefault("T:" + name);
            foreach (var member in type.GetMembers(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                if (member is MethodBase { IsSpecialName: true } || member.Name.StartsWith('<') || member is Type or FieldInfo { IsSpecialName: true } ||
                    member is ConstructorInfo || member.Name is "Equals" or "GetHashCode" or "ToString" or "Deconstruct" or "PrintMembers" ||
                    member.Name.StartsWith("op_", StringComparison.Ordinal) || member is MethodInfo { IsVirtual: true, DeclaringType.IsInterface: false } m0 && m0.GetBaseDefinition() != m0)
                {
                    continue;
                }

                var prefix = member switch { PropertyInfo => "P:", FieldInfo => "F:", EventInfo => "E:", _ => "M:" } + name + "." + member.Name;
                var documented = members.Where(kv => kv.Key == prefix || kv.Key.StartsWith(prefix + "(", StringComparison.Ordinal) ||
                                                     kv.Key.StartsWith(prefix + "``", StringComparison.Ordinal)).Any(kv => Documented(kv.Value));
                // Positional record properties are documented by the record's <param> (that is what the IDE shows).
                var recordParam = member is PropertyInfo && typeDoc?.Elements("param").Any(p => p.Attribute("name")?.Value == member.Name && p.Value.Trim().Length > 0) == true;
                if (!documented && !recordParam)
                {
                    missing.Add(prefix);
                }
            }
        }

        missing.Should().BeEmpty();
    }

    [Theory]
    [InlineData(typeof(IBlueIdEventHandler))]
    [InlineData(typeof(IBlueIdEventStore))]
    [InlineData(typeof(IBlueIdRevocations))]
    [InlineData(typeof(IBlueIdDirectoryClient))]
    [InlineData(typeof(IBlueIdTenants))]
    [InlineData(typeof(IBlueIdTokenExchange))]
    [InlineData(typeof(IBlueIdAppPasswords))]
    [InlineData(typeof(IBlueIdTenantStatusProvider))]
    public void Every_public_interface_has_its_section_in_docs_11(Type type)
    {
        var docs = File.ReadAllText(Path.Combine(Root(), "docs", "11-huong-dan-tich-hop.md"));
        docs.Should().Contain("### `" + type.Name + "`", "docs/11 'Tham chiếu gói' documents every public interface");
    }

    [Fact]
    public void Every_public_interface_of_the_package_is_in_that_list()
    {
        // A new interface needs its docs/11 section and a line in the theory above.
        Package.GetExportedTypes().Where(t => t.IsInterface).Select(t => t.Name).Should().BeEquivalentTo(
            "IBlueIdEventHandler", "IBlueIdEventStore", "IBlueIdRevocations", "IBlueIdDirectoryClient", "IBlueIdTenants", "IBlueIdTokenExchange",
            "IBlueIdAppPasswords", "IBlueIdTenantStatusProvider");
    }

    [Fact]
    public void Package_versions_follow_the_contract_version_at_the_top_of_docs_05()
    {
        // The release workflow takes MAJOR.MINOR of the tag from this line (scripts/release/package-version.sh); a forgotten bump left
        // the v1.36.0 run without a version (BUG-132).
        var root = Root();
        var header = System.Text.RegularExpressions.Regex.Match(File.ReadAllText(Path.Combine(root, "docs", "05-hop-dong-tich-hop.md")),
            @"^\*\*Phiên bản hợp đồng: (\d+\.\d+)\*\*", System.Text.RegularExpressions.RegexOptions.Multiline);
        header.Success.Should().BeTrue("docs/05 starts with its contract version");
        var contract = header.Groups[1].Value + ".";
        var csproj = XDocument.Load(Path.Combine(root, "src", "BlueID.AspNetCore", "BlueID.AspNetCore.csproj")).Descendants("Version").Single().Value;
        csproj.Should().StartWith(contract, "the NuGet version follows the contract version of docs/05");
        var npm = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "clients", "js", "package.json")))
            .RootElement.GetProperty("version").GetString();
        npm.Should().StartWith(contract, "the npm version follows the contract version of docs/05");
    }

    private static string Root()
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "BlueID.slnx")) && !File.Exists(Path.Combine(dir, "BlueID.sln")))
        {
            dir = Path.GetDirectoryName(dir) ?? throw new InvalidOperationException("repository root not found");
        }

        return dir;
    }
}
