using BlueID.Connect;

namespace BlueID.UnitTests;

/// <summary>`blueid-connect install` (docs/00 D50): what it registers with the service manager.</summary>
public sealed class ConnectServiceTests
{
    [Fact]
    public void The_systemd_unit_runs_the_agent_sandboxed_as_its_own_user()
    {
        var unit = ServiceInstaller.SystemdUnit("blueid-connect", "blueid-connect", ["/opt/blueid connect/blueid-connect", "run"], "/opt/blueid connect");
        var lines = unit.Split('\n');
        Assert.Contains("Type=notify", lines);
        Assert.Contains("ExecStart=\"/opt/blueid connect/blueid-connect\" run", lines);
        Assert.Contains("WorkingDirectory=\"/opt/blueid connect\"", lines);
        Assert.Contains("User=blueid-connect", lines);
        Assert.Contains("StateDirectory=blueid-connect", lines);
        Assert.Contains("EnvironmentFile=-/etc/blueid-connect/blueid-connect.env", lines);
        Assert.Contains("Restart=on-failure", lines);
        Assert.Contains("NoNewPrivileges=true", lines);
        Assert.Contains("CapabilityBoundingSet=", lines);
        Assert.Contains("ProtectSystem=strict", lines);
        Assert.Contains("WantedBy=multi-user.target", lines);
        Assert.DoesNotContain("\r", unit, StringComparison.Ordinal);
    }

    [Fact]
    public void Systemd_specifiers_and_variables_in_paths_are_escaped()
    {
        var unit = ServiceInstaller.SystemdUnit("c", "c", ["/opt/a%b$c/blueid-connect", "run"], "/opt");
        Assert.Contains("ExecStart=\"/opt/a%%b$$c/blueid-connect\" run", unit.Split('\n'));
    }

    [Fact]
    public void The_windows_service_runs_as_its_virtual_account_and_restarts_on_failure()
    {
        var commands = ServiceInstaller.WindowsCreateCommands("blueid-connect", [@"C:\Program Files\BlueID Connect\blueid-connect.exe", "run"]);
        var create = commands[0];
        Assert.Equal(["create", "blueid-connect", "binPath=", @"""C:\Program Files\BlueID Connect\blueid-connect.exe"" run", "start=", "delayed-auto",
            "obj=", @"NT SERVICE\blueid-connect", "DisplayName=", "BlueID Connect (blueid-connect)"], create);
        Assert.Contains(commands, c => c[0] == "failure" && c.Contains("restart/60000/restart/60000/restart/300000"));
        Assert.Contains(commands, c => c[0] == "failureflag");
    }

    [Fact]
    public void The_service_command_names_the_assembly_and_the_service()
    {
        Assert.Equal(["/usr/bin/dotnet", Path.Combine("/opt/c", "blueid-connect.dll"), "run", "--name", "a"],
            ServiceInstaller.RunCommand("/usr/bin/dotnet", "/opt/c", "a"));
        // The name travels with the command: event source and state folder were set up for it (found by the real Windows check).
        Assert.Equal(["/opt/c/blueid-connect", "run", "--name", "agent-2"], ServiceInstaller.RunCommand("/opt/c/blueid-connect", "/opt/c", "agent-2"));
    }

    [Fact]
    public void State_goes_to_the_service_managers_folder()
    {
        Assert.Equal(Path.Combine("/var/lib/blueid-connect", "connect-state.json"),
            ServiceInstaller.DefaultStateFile("/opt/c", "/var/lib/blueid-connect:/var/lib/other", windowsService: false, "blueid-connect"));
        Assert.Equal(Path.Combine("/opt/c", "connect-state.json"), ServiceInstaller.DefaultStateFile("/opt/c", null, windowsService: false, "x"));
        var windows = ServiceInstaller.DefaultStateFile("/opt/c", null, windowsService: true, "agent-2");
        Assert.EndsWith(Path.Combine("BlueID Connect", "agent-2", "connect-state.json"), windows, StringComparison.Ordinal);
    }

    [Fact]
    public void A_relative_key_file_is_the_program_folders()
    {
        var baseDir = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "c"));
        Assert.Equal(Path.Combine(baseDir, "agent.pem"), ServiceInstaller.ResolveKeyFile("agent.pem", baseDir));
        var rooted = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "k.pem"));
        Assert.Equal(rooted, ServiceInstaller.ResolveKeyFile(rooted, baseDir));
    }

    [Theory]
    [InlineData("blueid-connect", true)]
    [InlineData("agent_2", true)]
    [InlineData("-x", false)]
    [InlineData("a b", false)]
    [InlineData("a;b", false)]
    [InlineData("../x", false)]
    [InlineData("", false)]
    public void Service_names_are_plain(string name, bool valid) => Assert.Equal(valid, ServiceInstaller.ValidName(name));
}
