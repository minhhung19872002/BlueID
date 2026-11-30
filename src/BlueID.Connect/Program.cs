using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Connect;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;

// BlueID Connect (PROMPT 6.10). Commands:
//   keygen <key.pem>   new RSA key for the agent; prints the public JWK to register in BlueID (Administration → Provisioning)
//   sync [--delta]     one synchronisation (full, or changes since the last run of this machine)
//   run                full sync now, then changes every Sync:IntervalSeconds, a full sync every Sync:FullEveryHours, and pass-through
// Settings: appsettings.json next to the program, then environment variables CONNECT_<Section>__<Name> (e.g. CONNECT_Ldap__BindPassword).
var command = args.FirstOrDefault() ?? "help";
if (command == "keygen")
{
    if (args.Length < 2)
    {
        Console.Error.WriteLine("usage: blueid-connect keygen <key.pem>");
        return 2;
    }

    // BUG-111: the key is the agent's identity — created for the owner only, and an existing key is never overwritten.
    if (File.Exists(args[1]))
    {
        Console.Error.WriteLine($"{args[1]} exists: refusing to overwrite the agent key.");
        return 2;
    }

    using var rsa = RSA.Create(3072);
    var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
    if (!OperatingSystem.IsWindows())
    {
        options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    }

    await using (var file = new FileStream(args[1], options))
    await using (var writer = new StreamWriter(file))
    {
        await writer.WriteAsync(rsa.ExportPkcs8PrivateKeyPem());
    }

    if (OperatingSystem.IsWindows())
    {
        // Owner only: no inherited access for other local accounts.
        var info = new FileInfo(args[1]);
        var acl = new System.Security.AccessControl.FileSecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(System.Security.Principal.WindowsIdentity.GetCurrent().User!,
            System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        info.SetAccessControl(acl);
    }

    var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(rsa.ExportParameters(false)));
    Console.WriteLine(JsonSerializer.Serialize(new { kty = "RSA", n = jwk.N, e = jwk.E }));
    return 0;
}

if (command is not ("sync" or "run"))
{
    Console.WriteLine("usage: blueid-connect keygen <key.pem> | sync [--delta] | run");
    return command == "help" ? 0 : 2;
}

var config = new ConfigurationBuilder()
    .AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json"), optional: true)
    .AddJsonFile("appsettings.json", optional: true)
    .AddEnvironmentVariables("CONNECT_")
    .Build();
using var loggers = LoggerFactory.Create(b => b.AddSimpleConsole(o => o.SingleLine = true).SetMinimumLevel(LogLevel.Information));
var log = loggers.CreateLogger("connect");
var blueId = config.GetSection("BlueId");
var issuer = blueId["Issuer"] ?? throw new ConnectException("BlueId:Issuer is required");
var tenantId = Guid.Parse(blueId["TenantId"] ?? throw new ConnectException("BlueId:TenantId is required"));
var clientId = Guid.Parse(blueId["ClientId"] ?? throw new ConnectException("BlueId:ClientId is required"));
using var key = RSA.Create();
key.ImportFromPem(await File.ReadAllTextAsync(blueId["KeyFile"] ?? throw new ConnectException("BlueId:KeyFile is required")));
var ldapOptions = new LdapOptions();
config.GetSection("Ldap").Bind(ldapOptions);
var directory = new LdapDirectory(ldapOptions, loggers.CreateLogger<LdapDirectory>());

using var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5), MaxConnectionsPerServer = 16 };
if (blueId["ResolveTo"] is { Length: > 0 } resolveTo)
{
    // Like curl --resolve: connect to this address, keep the host name for TLS (test machines without a DNS entry).
    var address = System.Net.IPAddress.Parse(resolveTo);
    handler.ConnectCallback = async (context, ct) =>
    {
        var socket = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new System.Net.IPEndPoint(address, context.DnsEndPoint.Port), ct);
            return new System.Net.Sockets.NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    };
}

if (blueId["CaFile"] is { Length: > 0 } caFile)
{
    // A private CA (test environments): the chain and the host name are still checked, against that root only.
    var ca = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificateFromFile(caFile);
    var policy = new System.Security.Cryptography.X509Certificates.X509ChainPolicy
    {
        TrustMode = System.Security.Cryptography.X509Certificates.X509ChainTrustMode.CustomRootTrust,
        RevocationMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
    };
    policy.CustomTrustStore.Add(ca);
    handler.SslOptions.CertificateChainPolicy = policy;
}

using var http = new HttpClient(handler) { BaseAddress = new Uri(blueId["BaseUrl"] ?? issuer), Timeout = Timeout.InfiniteTimeSpan };
var client = new SignedClient(http, issuer, tenantId, clientId, key);
var engine = new SyncEngine(client, directory, loggers.CreateLogger<SyncEngine>(), config.GetValue("Sync:Parallelism", 8),
    config.GetValue("Sync:MaxDisablePercent", SyncEngine.DefaultMaxDisableShare * 100) / 100);
var statePath = config["Sync:StateFile"] ?? Path.Combine(AppContext.BaseDirectory, "connect-state.json");
using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};

async Task<SyncReport> SyncAsync(bool delta)
{
    DateTimeOffset? since = null;
    if (delta && File.Exists(statePath))
    {
        // A little overlap: the directory clock and this machine's may differ.
        since = JsonSerializer.Deserialize<DateTimeOffset>(await File.ReadAllTextAsync(statePath)) - TimeSpan.FromMinutes(5);
    }

    var started = DateTimeOffset.UtcNow;
    var report = await engine.RunAsync(since, stop.Token);
    if (report.UsersFailed == 0 && report.GroupsFailed == 0)
    {
        await File.WriteAllTextAsync(statePath, JsonSerializer.Serialize(started));
    }

    return report;
}

if (command == "sync")
{
    var report = await SyncAsync(args.Contains("--delta"));
    Console.WriteLine(report.ToJson().ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
    return report.UsersFailed + report.GroupsFailed == 0 ? 0 : 1;
}

// run
var tasks = new List<Task>();
if (config.GetValue("PassThrough:Enabled", false))
{
    var worker = new PassThroughWorker(client, directory, key, loggers.CreateLogger<PassThroughWorker>());
    tasks.Add(worker.RunAsync(stop.Token));
}

tasks.Add(Task.Run(async () =>
{
    var interval = TimeSpan.FromSeconds(config.GetValue("Sync:IntervalSeconds", 300));
    var fullEvery = TimeSpan.FromHours(config.GetValue("Sync:FullEveryHours", 24.0));
    var lastFull = DateTimeOffset.MinValue;
    while (!stop.IsCancellationRequested)
    {
        try
        {
            var full = DateTimeOffset.UtcNow - lastFull >= fullEvery;
            await SyncAsync(!full);
            if (full)
            {
                lastFull = DateTimeOffset.UtcNow;
            }
        }
        catch (Exception e) when (!stop.IsCancellationRequested)
        {
            // BUG-112: any failure ends this run, never the loop (a dead loop would leave the process up and syncing stopped, silently).
            log.LogError("Sync failed: {Error}", e.GetType().Name + ": " + e.Message);
        }

        try
        {
            await Task.Delay(interval, stop.Token);
        }
        catch (TaskCanceledException)
        {
            break;
        }
    }
}));
try
{
    await Task.WhenAll(tasks);
}
catch (OperationCanceledException)
{
    // Stopped.
}

return 0;
