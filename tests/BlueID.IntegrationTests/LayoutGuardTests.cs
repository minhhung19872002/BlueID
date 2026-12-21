using System.Text.RegularExpressions;

namespace BlueID.IntegrationTests;

/// <summary>
/// Guards against pages that scroll sideways on a phone (owner's request 2026-12-14): every page fits the device width, and no rule of the
/// sign-in stylesheet or the portal's global stylesheet forces a box wider than a 320 px screen. The real-browser sweep of every page at
/// 375/768/1366/1920 px, light and dark, is scripts/dev-layout-check.py.
/// </summary>
[Collection(StackCollection.Name)]
public sealed partial class LayoutGuardTests(StackFixture stack)
{
    [Theory]
    [InlineData("/login")]
    [InlineData("/password/forgot")]
    [InlineData("/signup")]
    [InlineData("/device")]
    [InlineData("/oauth-error?error=invalid_request")]
    public async Task Pages_fit_the_device_width(string path)
    {
        using var c = stack.Web.CreateClient();
        // The error page answers 400; its body is still a page people read.
        var html = await (await c.GetAsync(path)).Content.ReadAsStringAsync();
        html.Should().Contain("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    }

    [Fact]
    public void The_portal_declares_the_device_width_too()
    {
        File.ReadAllText(Path.Combine(StackFixture.RepoRoot(), "web", "index.html"))
            .Should().Contain("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"");
    }

    [Theory]
    [InlineData("src/BlueID.Web/wwwroot/css/site.css")]
    [InlineData("web/src/portal.css")]
    public void No_rule_forces_a_box_wider_than_a_small_phone(string file)
    {
        var css = File.ReadAllText(Path.Combine(StackFixture.RepoRoot(), file));
        // Fixed or minimum sizes only: max-width / max-inline-size limit a box, they never widen the page.
        var wide = FixedWidth().Matches(css)
            .Where(m => !m.Groups["prop"].Value.StartsWith("max", StringComparison.Ordinal))
            .Where(m => Pixels(double.Parse(m.Groups["n"].Value, System.Globalization.CultureInfo.InvariantCulture), m.Groups["unit"].Value) > 320)
            .Select(m => m.Value).ToList();
        wide.Should().BeEmpty($"{file} must not force a box wider than 320 px");
    }

    private static double Pixels(double n, string unit) => unit == "px" ? n : n * 16;

    [GeneratedRegex(@"(?<![-\w])(?<prop>(?:max-|min-)?(?:width|inline-size))\s*:\s*(?<n>\d+(?:\.\d+)?)(?<unit>px|rem|em)\b")]
    private static partial Regex FixedWidth();
}
