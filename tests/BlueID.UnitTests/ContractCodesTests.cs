using System.Text.Json;

namespace BlueID.UnitTests;

/// <summary>Contract 1.90 (BlueAdmin B-55): products read every error code and refusal code in docs/05 section 12, not in BlueID's source.</summary>
public sealed class ContractCodesTests
{
    private static string Root()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !Directory.Exists(Path.Combine(root.FullName, "web", "src")))
        {
            root = root.Parent;
        }

        return root!.FullName;
    }

    private static string Section(string from, string to)
    {
        var text = File.ReadAllText(Path.Combine(Root(), "docs", "05-hop-dong-tich-hop.md"));
        var start = text.IndexOf("\n" + from, StringComparison.Ordinal);
        return text[start..text.IndexOf("\n" + to, start, StringComparison.Ordinal)];
    }

    [Fact]
    public void Every_error_code_is_in_the_contract()
    {
        using var texts = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root(), "src", "BlueID.Infrastructure", "Localization", "Resources", "en.json")));
        var section = Section("## 12.", "## 13.");
        texts.RootElement.EnumerateObject().Where(p => p.Name.StartsWith("error.", StringComparison.Ordinal)).Select(p => p.Name["error.".Length..])
            .Where(code => !section.Contains($"`{code}`", StringComparison.Ordinal)).Should().BeEmpty("add the code to docs/05 section 12");
    }

    [Fact]
    public void Every_sign_in_refusal_the_portal_knows_is_in_the_contract()
    {
        using var words = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root(), "web", "src", "i18n", "locales", "en.json")));
        var section = Section("### 12.2.", "## 13.");
        words.RootElement.GetProperty("failure").EnumerateObject().Select(p => p.Name)
            .Where(code => !section.Contains($"| `{code}` |", StringComparison.Ordinal)).Should().BeEmpty("add the code to docs/05 section 12.2");
    }
}
