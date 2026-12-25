using System.Text.Json;
using BlueID.Application.Security;

namespace BlueID.UnitTests;

/// <summary>BUG-203: the portal shows roles and permissions by name in both languages; a new one needs its words.</summary>
public sealed class PortalWordsTests
{
    [Theory]
    [InlineData("en")]
    [InlineData("vi")]
    public void Every_admin_role_and_permission_has_a_name(string language)
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "BlueID.slnx")) && !Directory.Exists(Path.Combine(root.FullName, "web", "src")))
        {
            root = root.Parent;
        }

        using var words = JsonDocument.Parse(File.ReadAllText(Path.Combine(root!.FullName, "web", "src", "i18n", "locales", language + ".json")));
        string[] Known(string section) => [.. words.RootElement.GetProperty(section).EnumerateObject().Where(p => p.Value.GetString() is { Length: > 0 }).Select(p => p.Name)];
        AdminRoles.BuiltIn.Keys.Except(Known("role")).Should().BeEmpty("add role.<code>");
        AdminRoles.BuiltIn.Keys.Except(Known("role_about")).Should().BeEmpty("add role_about.<code>");
        Permissions.All.Select(p => p.Replace('.', '_')).Except(Known("permission")).Should().BeEmpty("add permission.<name with _>");
    }
}
