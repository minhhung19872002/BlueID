using System.Text.RegularExpressions;

namespace BlueID.UnitTests;

/// <summary>
/// BUG-163: a setting the code reads must reach the process that reads it in the production compose. Code outside the Web and Api hosts runs in
/// both, so its settings belong to the common block (<c>appenv</c>); development and the test stack pass everything everywhere and hide a gap.
/// </summary>
public sealed partial class ComposeSettingsTests
{
    /// <summary>Settings that production does not pass, or passes to web and worker only, with the reason.</summary>
    private static readonly Dictionary<string, string> Exempt = new(StringComparer.Ordinal)
    {
        ["BID_DB_CONNECTION"] = "replaces BID_DB_* when PostgreSQL runs elsewhere (docs/04); this compose has its own PostgreSQL",
        ["BID_DEV_PG_PORT"] = "development",
        ["BID_DEV_HOSTS"] = "development",
        ["BID_SAMPLE_URL"] = "sample product",
        ["BID_SAMPLE_EVENT_TOKEN"] = "sample product",
        ["BID_SAMPLE_JWKS_FILE"] = "sample product",
        ["BID_ROLE"] = "set by the image's entrypoint from the command",
        ["BID_INTERNAL_TLS_CERT"] = "docker-compose.internal-tls.yml",
        ["BID_INTERNAL_TLS_KEY"] = "docker-compose.internal-tls.yml",
        ["BID_INTERNAL_TLS_CLIENT_CA"] = "docker-compose.internal-tls.yml",
        ["BID_INTERNAL_TLS_PORT"] = "docker-compose.internal-tls.yml (default 8443)",
        ["BID_SMTP_HOST"] = "mail is sent by web and worker only (docs/00 D17, D30)",
        ["BID_SMTP_PORT"] = "mail is sent by web and worker only",
        ["BID_SMTP_SECURITY"] = "mail is sent by web and worker only",
        ["BID_SMTP_USER"] = "mail is sent by web and worker only",
        ["BID_SMTP_PASSWORD"] = "mail is sent by web and worker only",
        ["BID_SMTP_FROM"] = "mail is sent by web and worker only",
        ["BID_SMTP_FROM_NAME"] = "mail is sent by web and worker only",
    };

    [GeneratedRegex("\"(BID_[A-Z0-9_]+)\"")]
    private static partial Regex Read();

    [GeneratedRegex("^\\s+(BID_[A-Z0-9_]+):", RegexOptions.Multiline)]
    private static partial Regex Passed();

    [Fact]
    public void Shared_code_gets_its_settings_in_every_production_service()
    {
        var read = Settings("BlueID.Domain", "BlueID.Infrastructure", "BlueID.Application", "BlueID.Api");
        read.Should().Contain("BID_PLATFORM_DOMAIN", "the scan must find the settings");

        // The conformance suite never runs against a production installation.
        read.Except(Common()).Except(Exempt.Keys).Where(n => !n.StartsWith("BID_CONFORMANCE_", StringComparison.Ordinal)).Should().BeEmpty("api, web and worker all run this code: pass the setting in appenv of deploy/docker-compose.yml, or say in Exempt why not");
    }

    [Fact]
    public void Every_setting_offered_to_the_operator_is_used_by_the_compose()
    {
        var compose = Compose();
        var offered = Regex.Matches(File.ReadAllText(Path.Combine(Root(), "deploy", ".env.example")), "^(?:# )?(BID_[A-Z0-9_]+)=", RegexOptions.Multiline)
            .Select(m => m.Groups[1].Value).Distinct();

        offered.Where(name => !compose.Contains("${" + name, StringComparison.Ordinal)).Should().BeEmpty("a value typed there would silently do nothing");
    }

    /// <summary>BUG-194: without a limit the logs fill the disk one day, and PostgreSQL stops.</summary>
    [Fact]
    public void Every_production_service_has_limited_logs()
    {
        var compose = Compose();
        var common = compose[..compose.IndexOf("\nservices:", StringComparison.Ordinal)];
        common.Should().Contain("max-size:").And.Contain("max-file:");
        common[common.IndexOf("x-app: &app", StringComparison.Ordinal)..].Should().Contain("  logging: *logging");

        var services = compose[compose.IndexOf("\nservices:", StringComparison.Ordinal)..compose.IndexOf("\nvolumes:", StringComparison.Ordinal)];
        var blocks = Regex.Split(services, "\n  (?=[a-z][a-z-]*:)").Skip(1).ToList();
        blocks.Should().HaveCountGreaterThanOrEqualTo(8, "the scan must find the services");
        // *web and *api are copies of services that take *app.
        blocks.Where(b => !b.Contains("logging: *logging", StringComparison.Ordinal) && !Regex.IsMatch(b, "\\*(app|web|api)\\b"))
            .Select(b => b.Split(':')[0]).Should().BeEmpty();
    }

    private static HashSet<string> Settings(params string[] projects) =>
        [.. projects.SelectMany(p => Directory.EnumerateFiles(Path.Combine(Root(), "src", p), "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            .SelectMany(f => Read().Matches(File.ReadAllText(f))).Select(m => m.Groups[1].Value)];

    private static IEnumerable<string> Common()
    {
        var compose = Compose();
        var start = compose.IndexOf("&appenv", StringComparison.Ordinal);
        return Passed().Matches(compose[start..compose.IndexOf("\nservices:", start, StringComparison.Ordinal)]).Select(m => m.Groups[1].Value);
    }

    private static string Compose() => File.ReadAllText(Path.Combine(Root(), "deploy", "docker-compose.yml")).ReplaceLineEndings("\n");

    private static string Root()
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "BlueID.slnx")))
        {
            dir = Path.GetDirectoryName(dir) ?? throw new InvalidOperationException("repository root not found");
        }

        return dir;
    }
}
