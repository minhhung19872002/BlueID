using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;

namespace BlueID.Connect;

/// <summary>
/// `blueid-connect install | uninstall` (docs/00 D50): registers `blueid-connect run` as a Windows service (virtual account
/// NT SERVICE\&lt;name&gt;, delayed start, restart on failure) or a systemd unit (dedicated system user, Type=notify, state in
/// StateDirectory, a hardened sandbox). Nothing runs with more rights than reading its key and writing its state.
/// </summary>
internal static class ServiceInstaller
{
    public const string DefaultName = "blueid-connect";
    public const string DefaultUser = "blueid-connect";

    /// <summary>Service names are also file names, account names and systemd unit names: keep them plain.</summary>
    public static bool ValidName(string name) =>
        name.Length is > 0 and <= 64 && name.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_') && name[0] != '-';

    /// <summary>
    /// The command line the service manager starts: the apphost itself, or `dotnet blueid-connect.dll` when run through dotnet. It names the
    /// service: the event source and the state folder follow the name, and they were set up for this one.
    /// </summary>
    public static IReadOnlyList<string> RunCommand(string processPath, string baseDirectory, string name)
    {
        var file = Path.GetFileNameWithoutExtension(processPath);
        return string.Equals(file, "dotnet", StringComparison.OrdinalIgnoreCase)
            ? [processPath, Path.Combine(baseDirectory, "blueid-connect.dll"), "run", "--name", name]
            : [processPath, "run", "--name", name];
    }

    /// <summary>The key file the service will read: a relative path is taken from the program's folder (the service's working folder).</summary>
    public static string ResolveKeyFile(string keyFile, string baseDirectory) =>
        Path.IsPathRooted(keyFile) ? keyFile : Path.GetFullPath(Path.Combine(baseDirectory, keyFile));

    /// <summary>
    /// Where the delta state lives when no Sync:StateFile is set: the systemd StateDirectory, ProgramData for a Windows service,
    /// else next to the program (as before).
    /// </summary>
    public static string DefaultStateFile(string baseDirectory, string? systemdStateDirectory, bool windowsService, string serviceName)
    {
        if (!string.IsNullOrEmpty(systemdStateDirectory))
        {
            // STATE_DIRECTORY may list several (colon separated): the first is this unit's own.
            return Path.Combine(systemdStateDirectory.Split(':')[0], "connect-state.json");
        }

        return windowsService
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BlueID Connect", serviceName, "connect-state.json")
            : Path.Combine(baseDirectory, "connect-state.json");
    }

    /// <summary>The systemd unit text.</summary>
    public static string SystemdUnit(string name, string user, IReadOnlyList<string> command, string workingDirectory)
    {
        static string Quote(string s) => s.Any(c => char.IsWhiteSpace(c) || c is '"' or '\\' or '\'' or '$' or '%' or ';')
            ? "\"" + s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal)
                .Replace("$", "$$", StringComparison.Ordinal).Replace("%", "%%", StringComparison.Ordinal) + "\""
            : s;
        var sb = new StringBuilder();
        sb.Append("# Written by `blueid-connect install`. Settings: appsettings.json next to the program, secrets in the environment file.\n");
        sb.Append("[Unit]\n");
        sb.Append("Description=BlueID Connect (directory synchronisation and pass-through authentication)\n");
        sb.Append("Wants=network-online.target\n");
        sb.Append("After=network-online.target\n\n");
        sb.Append("[Service]\n");
        sb.Append("Type=notify\n");
        sb.Append("ExecStart=").Append(string.Join(' ', command.Select(Quote))).Append('\n');
        sb.Append("WorkingDirectory=").Append(Quote(workingDirectory)).Append('\n');
        sb.Append("User=").Append(user).Append('\n');
        sb.Append("Group=").Append(user).Append('\n');
        sb.Append("EnvironmentFile=-/etc/blueid-connect/").Append(name).Append(".env\n");
        sb.Append("StateDirectory=").Append(name).Append('\n');
        sb.Append("StateDirectoryMode=0700\n");
        sb.Append("Restart=on-failure\n");
        sb.Append("RestartSec=30\n");
        sb.Append("TimeoutStopSec=30\n");
        // Sandbox: read-only system, no new privileges, no capabilities, network families it needs only. The .NET JIT needs writable
        // executable memory, so MemoryDenyWriteExecute stays off.
        sb.Append("NoNewPrivileges=true\n");
        sb.Append("CapabilityBoundingSet=\n");
        sb.Append("ProtectSystem=strict\n");
        sb.Append("ProtectHome=read-only\n");
        sb.Append("PrivateTmp=true\n");
        sb.Append("PrivateDevices=true\n");
        sb.Append("ProtectKernelTunables=true\n");
        sb.Append("ProtectKernelModules=true\n");
        sb.Append("ProtectKernelLogs=true\n");
        sb.Append("ProtectControlGroups=true\n");
        sb.Append("ProtectClock=true\n");
        sb.Append("ProtectHostname=true\n");
        sb.Append("RestrictSUIDSGID=true\n");
        sb.Append("RestrictNamespaces=true\n");
        sb.Append("RestrictRealtime=true\n");
        sb.Append("LockPersonality=true\n");
        sb.Append("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n");
        sb.Append("UMask=0077\n\n");
        sb.Append("[Install]\n");
        sb.Append("WantedBy=multi-user.target\n");
        return sb.ToString();
    }

    /// <summary>The sc.exe calls that create and configure the Windows service (each an argument list).</summary>
    public static IReadOnlyList<string[]> WindowsCreateCommands(string name, IReadOnlyList<string> command)
    {
        // binPath is one argument: the program quoted (it usually sits under "Program Files"), then its arguments.
        var binPath = string.Join(' ', command.Select(a => a.Contains(' ', StringComparison.Ordinal) ? "\"" + a + "\"" : a));
        return
        [
            ["create", name, "binPath=", binPath, "start=", "delayed-auto", "obj=", @"NT SERVICE\" + name, "DisplayName=", "BlueID Connect (" + name + ")"],
            ["description", name, "BlueID Connect: synchronises the directory into BlueID and answers pass-through authentication."],
            // Restart after 1 minute, twice, then after 5 minutes; the failure count resets after a day.
            ["failure", name, "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/300000"],
            ["failureflag", name, "1"],
            ["sidtype", name, "unrestricted"],
        ];
    }

    public static int Install(string name, string user, string? keyFile, TextWriter output)
    {
        var baseDirectory = AppContext.BaseDirectory;
        var command = RunCommand(Environment.ProcessPath ?? throw new ConnectException("cannot tell where the program is"), baseDirectory, name);
        if (keyFile is null)
        {
            throw new ConnectException("BlueId:KeyFile is required (run `blueid-connect keygen` first)");
        }

        var key = ResolveKeyFile(keyFile, baseDirectory);
        if (!File.Exists(key))
        {
            // The service starts in the program's folder: a key found only from the current folder would be missing at start.
            throw new ConnectException($"key file {key} not found (a relative BlueId:KeyFile is read from the program's folder {baseDirectory})");
        }

        if (OperatingSystem.IsWindows())
        {
            InstallWindows(name, command, key, output);
        }
        else if (OperatingSystem.IsLinux())
        {
            InstallSystemd(name, user, command, baseDirectory, key, output);
        }
        else
        {
            throw new ConnectException("install supports Windows services and systemd only; run `blueid-connect run` under your own supervisor");
        }

        return 0;
    }

    public static int Uninstall(string name, TextWriter output)
    {
        if (OperatingSystem.IsWindows())
        {
            RequireAdministrator();
            // Stopping a stopped service fails: that is fine, delete is what counts.
            Run("sc.exe", ["stop", name], allowFailure: true);
            Run("sc.exe", ["delete", name]);
            if (System.Diagnostics.EventLog.SourceExists(name))
            {
                System.Diagnostics.EventLog.DeleteEventSource(name);
            }
            output.WriteLine($"Service {name} removed. The state folder under ProgramData and the key file were left in place.");
            return 0;
        }

        if (OperatingSystem.IsLinux())
        {
            RequireRoot();
            Run("systemctl", ["disable", "--now", name + ".service"], allowFailure: true);
            var unit = UnitPath(name);
            if (File.Exists(unit))
            {
                File.Delete(unit);
            }

            Run("systemctl", ["daemon-reload"]);
            output.WriteLine($"Unit {name}.service removed. The system user, /var/lib/{name} and the key file were left in place.");
            return 0;
        }

        throw new ConnectException("uninstall supports Windows services and systemd only");
    }

    [SupportedOSPlatform("windows")]
    private static void InstallWindows(string name, IReadOnlyList<string> command, string key, TextWriter output)
    {
        RequireAdministrator();
        foreach (var args in WindowsCreateCommands(name, command))
        {
            Run("sc.exe", args);
        }

        // The virtual account exists once the service does: it may read its key, and write its state folder — nothing else is granted.
        var account = new System.Security.Principal.NTAccount("NT SERVICE", name);
        var keyInfo = new FileInfo(key);
        var keyAcl = keyInfo.GetAccessControl();
        keyAcl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(account, System.Security.AccessControl.FileSystemRights.Read,
            System.Security.AccessControl.AccessControlType.Allow));
        keyInfo.SetAccessControl(keyAcl);

        var state = Path.GetDirectoryName(DefaultStateFile(AppContext.BaseDirectory, null, windowsService: true, name))!;
        var stateInfo = System.IO.Directory.CreateDirectory(state);
        var stateAcl = stateInfo.GetAccessControl();
        stateAcl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(account, System.Security.AccessControl.FileSystemRights.Modify,
            System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
            System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
        stateInfo.SetAccessControl(stateAcl);

        // The event source is registered now (it needs administrator rights; the service account has none to create it).
        if (!System.Diagnostics.EventLog.SourceExists(name))
        {
            System.Diagnostics.EventLog.CreateEventSource(name, "Application");
        }

        output.WriteLine($"Service {name} installed (account NT SERVICE\\{name}, delayed automatic start, restarts on failure).");
        output.WriteLine($"Granted: read {key}; modify {state}.");
        output.WriteLine("Secrets such as CONNECT_Ldap__BindPassword can go in the service's environment (registry value");
        output.WriteLine($"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\Environment) instead of appsettings.json.");
        output.WriteLine($"Start it: sc.exe start {name}   (logs: Event Viewer → Windows Logs → Application, source {name})");
    }

    [SupportedOSPlatform("linux")]
    private static void InstallSystemd(string name, string user, IReadOnlyList<string> command, string baseDirectory, string key, TextWriter output)
    {
        RequireRoot();
        if (!ValidName(user))
        {
            throw new ConnectException("--user must be a plain account name");
        }

        if (Run("id", ["-u", user], allowFailure: true) != 0)
        {
            Run("useradd", ["--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", user]);
            output.WriteLine($"System user {user} created.");
        }

        // The key stays owner-only (keygen made it 0600); its owner becomes the service user.
        Run("chown", [user + ":" + user, key]);
        File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var settings = Path.Combine(baseDirectory, "appsettings.json");
        if (File.Exists(settings))
        {
            // It may hold the bind password: readable by root and the service's group only.
            Run("chgrp", [user, settings]);
            File.SetUnixFileMode(settings, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        }

        File.WriteAllText(UnitPath(name), SystemdUnit(name, user, command, baseDirectory));
        Run("systemctl", ["daemon-reload"]);
        Run("systemctl", ["enable", name + ".service"]);
        output.WriteLine($"Unit {UnitPath(name)} installed and enabled (user {user}, state in /var/lib/{name}).");
        output.WriteLine($"Secrets such as CONNECT_Ldap__BindPassword=... can go in /etc/blueid-connect/{name}.env (mode 0600, read by systemd).");
        output.WriteLine($"Start it: systemctl start {name}   (logs: journalctl -u {name})");
    }

    private static string UnitPath(string name) => $"/etc/systemd/system/{name}.service";

    [SupportedOSPlatform("windows")]
    private static void RequireAdministrator()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
        {
            throw new ConnectException("run this from an elevated prompt (Run as administrator)");
        }
    }

    private static void RequireRoot()
    {
        if (!Environment.IsPrivilegedProcess)
        {
            throw new ConnectException("run this as root (sudo)");
        }
    }

    private static int Run(string file, IReadOnlyList<string> args, bool allowFailure = false)
    {
        var start = new ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var a in args)
        {
            start.ArgumentList.Add(a);
        }

        using var p = Process.Start(start) ?? throw new ConnectException($"cannot start {file}");
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        p.WaitForExit();
        if (p.ExitCode != 0 && !allowFailure)
        {
            throw new ConnectException($"{file} {args.FirstOrDefault()} failed ({p.ExitCode}): {(stderr.Result + stdout.Result).Trim()}");
        }

        return p.ExitCode;
    }
}

/// <summary>`run` as a hosted service: a loop that ends without a stop request stops the host and is reported (exit code 1).</summary>
internal sealed class ConnectService(Func<CancellationToken, Task> run) : Microsoft.Extensions.Hosting.BackgroundService
{
    public Microsoft.Extensions.Hosting.IHostApplicationLifetime? Lifetime { get; set; }

    public Exception? Failure { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await run(stoppingToken);
        }
        catch (Exception e) when (!stoppingToken.IsCancellationRequested)
        {
            Failure = e;
        }

        if (!stoppingToken.IsCancellationRequested)
        {
            Failure ??= new ConnectException("the agent's loops ended");
            Lifetime?.StopApplication();
        }
    }
}
