using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Testcontainers.PostgreSql;

namespace BlueID.IntegrationTests;

/// <summary>
/// Real PostgreSQL 16 (Testcontainers), BlueID.Web (migrates, seeds) and BlueID.Api on test servers, sharing the
/// database and the Data Protection key ring exactly like the deployment.
/// </summary>
public sealed class StackFixture : IAsyncLifetime
{
    public const string PlatformAdmin = "admin@platform.test";
    public const string PlatformAdminPassword = "Stack-Fixture-Root-2026!";
    public const string UserPassword = "Sample-User-Pass-2026";

    private readonly PostgreSqlContainer _pg = new PostgreSqlBuilder("postgres:16.16-alpine")
        .WithDatabase("blueid").WithUsername("blueid").WithPassword("blueid-test").Build();

    public WebApplicationFactory<BlueID.Web.PendingPasswordChange> Web { get; private set; } = null!;
    public WebApplicationFactory<BlueID.Api.UserCultureProvider> Api { get; private set; } = null!;
    public WebApplicationFactory<SampleProduct.RevokedSessions> Sample { get; private set; } = null!;
    public const string Issuer = "http://id.test/";
    public const string SampleUrl = "http://sample.test";
    public const string SampleApi = SampleUrl + "/api";
    /// <summary>The sample product's private_key_jwt key (generated per run; its public half is registered in BlueID).</summary>
    public System.Security.Cryptography.RSA SampleKey { get; } = System.Security.Cryptography.RSA.Create(2048);

    /// <summary>Key of the BlueDrive application registered through BID_PRODUCT_CLIENTS_FILE (Phase12ProductsTests).</summary>
    public System.Security.Cryptography.RSA DriveKey { get; } = System.Security.Cryptography.RSA.Create(2048);

    /// <summary>Key of the admin center's application "blueadmin" (BID_RESOURCE_ADMIN, contract 1.23 tests).</summary>
    public System.Security.Cryptography.RSA AdminKey { get; } = System.Security.Cryptography.RSA.Create(2048);

    public const string AdminCenterResource = "https://api.admin.test";
    public string ConnectionString { get; private set; } = "";

    /// <summary>TXT records the dev DNS server answers for (zone dns.test), for domain verification tests.</summary>
    public const string DnsToken = "blueid-verify=0123456789abcdef0123456789abcdef";

    private DotNet.Testcontainers.Containers.IContainer? _dns;

    public async Task InitializeAsync()
    {
        // A real DNS server (CoreDNS) for domain ownership checks: BlueID asks it over the network like any resolver.
        var dnsDir = Path.Combine(Path.GetTempPath(), "blueid-dns-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dnsDir);
        await File.WriteAllLinesAsync(Path.Combine(dnsDir, "Corefile"), ["dns.test:53 {", "    file /etc/coredns/db.dns.test", "}"]);
        await File.WriteAllLinesAsync(Path.Combine(dnsDir, "db.dns.test"),
        [
            "$ORIGIN dns.test.",
            "@ 3600 IN SOA ns.dns.test. admin.dns.test. 1 7200 3600 1209600 60",
            "@ 3600 IN NS ns.dns.test.",
            "ns 60 IN A 127.0.0.1",
            "ok 60 IN TXT \"v=spf1 -all\"",
            $"ok 60 IN TXT \"{DnsToken}\"",
            "other 60 IN TXT \"blueid-verify=ffffffffffffffffffffffffffffffff\"",
        ]);
        _dns = new DotNet.Testcontainers.Builders.ContainerBuilder("coredns/coredns:1.12.1")
            .WithBindMount(dnsDir, "/etc/coredns")
            .WithCommand("-conf", "/etc/coredns/Corefile")
            .WithPortBinding("53/udp", true)
            .Build();
        await _dns.StartAsync();
        Environment.SetEnvironmentVariable("BID_DNS_SERVERS", "127.0.0.1:" + _dns.GetMappedPublicPort("53/udp"));
        await _pg.StartAsync();
        ConnectionString = _pg.GetConnectionString() + ";Include Error Detail=true";
        await using (var conn = new NpgsqlConnection(ConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand(await File.ReadAllTextAsync(Path.Combine(RepoRoot(), "deploy", "postgres", "init", "01-extensions.sql")), conn);
            await cmd.ExecuteNonQueryAsync();
        }

        var env = new Dictionary<string, string>
        {
            ["ASPNETCORE_ENVIRONMENT"] = "Testing",
            ["BID_DB_CONNECTION"] = ConnectionString,
            ["BID_ISSUER"] = Issuer.TrimEnd('/'),
            ["BID_SHUTDOWN_DRAIN_SECONDS"] = "0",
            ["BID_MASTER_KEY"] = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
            ["BID_PLATFORM_DOMAIN"] = "platform.test",
            ["BID_PLATFORM_ADMIN_UPN"] = PlatformAdmin,
            ["BID_PLATFORM_ADMIN_PASSWORD"] = PlatformAdminPassword,
            ["BID_SEED_SAMPLE_DATA"] = "true",
            ["BID_SEED_USER_PASSWORD"] = UserPassword,
            ["BID_RESOURCE_MAIL"] = "https://api.mail.test",
            ["BID_RESOURCE_DRIVE"] = "https://api.drive.test",
            ["BID_RESOURCE_OFFICE"] = "https://api.office.test",
            ["BID_RESOURCE_ADMIN"] = AdminCenterResource,
            ["BID_PRODUCT_CLIENTS_FILE"] = WriteProductClients(),
            ["BID_SAMPLE_URL"] = SampleUrl,
            ["BID_SAMPLE_JWKS_FILE"] = WriteSampleKeys(),
            ["SAMPLE_AUTHORITY"] = Issuer,
            ["SAMPLE_API"] = SampleApi,
            ["SAMPLE_CLIENT_ID"] = "sample-product",
            ["SAMPLE_KEY_ID"] = "sample-test",
            ["BID_SAMPLE_EVENT_TOKEN"] = SampleEventToken,
            ["SAMPLE_EVENT_TOKEN"] = SampleEventToken,
            ["BID_SMTP_HOST"] = "localhost",
            ["BID_SMTP_FROM"] = "no-reply@platform.test",
            ["BID_SMTP_SECURITY"] = "none",
            // Conditional access on every portal request (production: every 5 minutes per cookie, SessionAccessCheck).
            ["BID_ACCESS_RECHECK_SECONDS"] = "0",
            // Certificate sign-in (docs/00 D117): the proxy's certauth site is simulated by requests with this host and secret.
            ["BID_CERTAUTH_HOST"] = CertAuthHost,
            ["BID_CERTAUTH_PROXY_SECRET"] = CertAuthSecret,
        };
        foreach (var (k, v) in env)
        {
            Environment.SetEnvironmentVariable(k, v);
        }

        // BlueID delivers back-channel logout tokens to the sample product's test server.
        // System mail is recorded instead of sent (the SMTP path itself is exercised against Mailpit in dev).
        Web = new WebApplicationFactory<BlueID.Web.PendingPasswordChange>().WithWebHostBuilder(b => b.UseEnvironment("Testing")
            .ConfigureServices(s =>
            {
                s.AddHttpClient(BlueID.Application.OAuth.BackchannelLogoutSender.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new SwitchHandler(() => LogoutTarget ?? (_sampleHandler ??= Sample.Server.CreateHandler())));
                // Security events are pushed to the sample's test server; anything else is unreachable.
                s.AddHttpClient(BlueID.Application.Events.EventPusher.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new SwitchHandler(() => EventTarget ?? (_sampleHandler ??= Sample.Server.CreateHandler())));
                // Customers' identity providers are fakes the tests put here (Phase 9).
                s.AddHttpClient(BlueID.Application.Federation.OidcFederation.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new SwitchHandler(() => FederationTarget ?? throw new InvalidOperationException("no federation target")));
                // Third-party applications' SCIM endpoints are fakes too (Phase 11).
                s.AddHttpClient(BlueID.Application.Apps.OutboundScim.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new SwitchHandler(() => OutboundTarget ?? throw new InvalidOperationException("no outbound target")));
                // Organisations' SIEM collectors (docs/00 D101).
                s.AddHttpClient(BlueID.Application.Monitoring.LogStreamPusher.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new SwitchHandler(() => LogStreamTarget ?? throw new InvalidOperationException("no log stream target")));
                s.AddSingleton<BlueID.Infrastructure.Mail.IMailTransport>(Mail);
            }));
        // The tenant status question (docs/05 7.7) reaches the sample product, as security events do.
        Api = new WebApplicationFactory<BlueID.Api.UserCultureProvider>().WithWebHostBuilder(b => b.UseEnvironment("Testing")
            .ConfigureServices(s => s.AddHttpClient(BlueID.Application.Features.Tenants.GetTenantProductStatusHandler.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => new ForwardingHandler(() => Sample.Server.CreateHandler()))));
        _ = Web.Server; // start: migrate + seed
        _ = Api.Server;
        Sample = new WebApplicationFactory<SampleProduct.RevokedSessions>().WithWebHostBuilder(b => b.UseEnvironment("Testing")
            .ConfigureServices(s => s.AddSingleton(new SampleProduct.BackchannelHandlerHolder(new SplitHandler(Web.Server.CreateHandler(), Api.Server.CreateHandler())))));
        _ = Sample.Server;
    }

    public const string SampleEventToken = "test-event-bearer-0123456789abcdef";
    public const string CertAuthHost = "certauth.id.test";
    public const string CertAuthSecret = "test-certauth-proxy-secret-0123456789abcdef";

    /// <summary>Tests that need a failing or slow receiver put their handler here (null = the sample product).</summary>
    public HttpMessageHandler? EventTarget { get; set; }

    /// <summary>The fake SCIM application that outbound provisioning reaches (Phase 11 tests).</summary>
    public HttpMessageHandler? OutboundTarget { get; set; }
    /// <summary>Where back-channel logout tokens go; null = the sample product.</summary>
    public HttpMessageHandler? LogoutTarget { get; set; }
    public HttpMessageHandler? LogStreamTarget { get; set; }

    /// <summary>The fake IdP that federation HTTP calls reach (Phase 9 tests).</summary>
    public HttpMessageHandler? FederationTarget { get; set; }

    private HttpMessageHandler? _sampleHandler;

    /// <summary>Sends each request to the handler chosen at that moment (the handler itself is never disposed here).</summary>
    private sealed class SwitchHandler(Func<HttpMessageHandler> target) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            new HttpMessageInvoker(target(), disposeHandler: false).SendAsync(request, cancellationToken);
    }

    /// <summary>A handler that reaches this BlueID the way a product does through Caddy (for package instances built by tests).</summary>
    public HttpMessageHandler BlueIdHandler() => new SplitHandler(Web.Server.CreateHandler(), Api.Server.CreateHandler());

    /// <summary>Caddy's routing (deploy/caddy/Caddyfile): directory, admin, me, internal and SCIM go to BlueID.Api, the rest to BlueID.Web.</summary>
    private sealed class SplitHandler(HttpMessageHandler web, HttpMessageHandler api) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker _web = new(web);
        private readonly HttpMessageInvoker _api = new(api);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            var toApi = path == "/directory" || new[] { "/directory/", "/admin/v1", "/me/v1", "/internal/v1/", "/scim/", "/agent/v1/" }.Any(p => path.StartsWith(p, StringComparison.Ordinal));
            return (toApi ? _api : _web).SendAsync(request, cancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _web.Dispose();
                _api.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    public async Task DisposeAsync()
    {
        await Sample.DisposeAsync();
        await Api.DisposeAsync();
        await Web.DisposeAsync();
        await _pg.DisposeAsync();
        if (_dns is not null)
        {
            await _dns.DisposeAsync();
        }
    }

    public AsyncServiceScope WebScope() => Web.Services.CreateAsyncScope();

    public RecordingMailTransport Mail { get; } = new();

    /// <summary>Delivers what is queued now and returns every message recorded for the address, oldest first.</summary>
    public async Task<IReadOnlyList<BlueID.Infrastructure.Mail.OutgoingMail>> MailToAsync(string address)
    {
        // The host's own sender runs too: a message it holds at this moment is skipped here (SKIP LOCKED) and recorded a little later.
        var until = DateTimeOffset.UtcNow.AddSeconds(15);
        while (true)
        {
            await Web.Services.GetRequiredService<BlueID.Application.Mail.MailSender>().RunOnceAsync(default);
            await using var scope = WebScope();
            var now = DateTimeOffset.UtcNow;
            var waiting = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().MailMessages.AsNoTracking()
                .AnyAsync(m => m.ToAddress == address && m.Status == MailStatus.Pending && m.NextAttemptAt <= now);
            if (!waiting || now > until)
            {
                return Mail.To(address);
            }

            await Task.Delay(100);
        }
    }

    private string WriteProductClients()
    {
        var dir = Path.Combine(Path.GetTempPath(), "blueid-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var p = DriveKey.ExportParameters(false);
        File.WriteAllText(Path.Combine(dir, "bluedrive.jwks.json"), JsonSerializer.Serialize(new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256",
            kid = "drive-test", n = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(p.Modulus), e = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(p.Exponent) } } }));
        var a = AdminKey.ExportParameters(false);
        File.WriteAllText(Path.Combine(dir, "blueadmin.jwks.json"), JsonSerializer.Serialize(new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256",
            kid = "admin-test", n = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(a.Modulus), e = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(a.Exponent) } } }));
        var path = Path.Combine(dir, "product-clients.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new[]
        {
            new { clientId = "bluedrive", name = "BlueDrive", resource = "https://api.drive.test", redirectUris = new[] { "https://drive.test/signin-oidc" },
                postLogoutRedirectUris = new[] { "https://drive.test/signout-callback-oidc" }, jwksFile = "bluedrive.jwks.json",
                publicClientRefreshTokenDays = (int?)45,
                // Contract 1.20: named limits of the product's SKUs (Contract120Tests).
                skuLimits = new Dictionary<string, Dictionary<string, long>> { ["drive.standard"] = new() { ["storageBytesPerSeat"] = 1_000, ["sitesPerTenant"] = 7 } },
                // Contract 1.54: the apps inside a SKU (Contract154Tests).
                servicePlans = new Dictionary<string, object[]> { ["drive.standard"] = [new { id = "drive.sync", name = "Sync" }, new { id = "drive.sites", name = "Sites" }] },
                // Contract 1.80: a launcher tile at the organisation's own address (Contract180Tests).
                launchTiles = new[] { new { name = "BlueSite", sku = "site.standard", url = "https://{slug}.site.test/" } } },
        }).TrimEnd(']') + "," + JsonSerializer.Serialize(new object[]
        {
            // Contract 1.19: the product's desktop (loopback, any port) and mobile (private-use scheme, https) applications.
            new { type = "public", clientId = "bluedrive-desktop", name = "BlueDrive for desktop", resource = "https://api.drive.test",
                redirectUris = new[] { "http://127.0.0.1/oauth/callback" } },
            new { type = "public", clientId = "bluedrive-mobile", name = "BlueDrive for mobile", resource = "https://api.drive.test",
                redirectUris = new[] { "vn.bluestar.bluedrive:/oauth", "https://drive.test/app/oauth" } },
            // Contract 1.22/1.23: the admin center (Contract123Tests).
            new { clientId = "blueadmin", name = "BlueAdmin", resource = AdminCenterResource, redirectUris = new[] { "https://admin.test/signin-oidc" },
                jwksFile = "blueadmin.jwks.json" },
            // Contract 1.31 (B-26): the admin center's command-line tool, device grant only (Contract131Tests).
            new { type = "public", clientId = "blueadmin-cli", name = "BlueAdmin CLI", resource = AdminCenterResource, deviceCode = true },
        }).TrimStart('['));
        return path;
    }

    private string WriteSampleKeys()
    {
        var dir = Path.Combine(Path.GetTempPath(), "blueid-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "sample.key.pem"), SampleKey.ExportPkcs8PrivateKeyPem());
        Environment.SetEnvironmentVariable("SAMPLE_KEY_FILE", Path.Combine(dir, "sample.key.pem"));
        var p = SampleKey.ExportParameters(false);
        var jwks = JsonSerializer.Serialize(new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = "sample-test",
            n = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(p.Modulus), e = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(p.Exponent) } } });
        var path = Path.Combine(dir, "sample.jwks.json");
        File.WriteAllText(path, jwks);
        return path;
    }

    /// <summary>Forwards to a handler created on first use (the target test server starts later).</summary>
    private sealed class ForwardingHandler(Func<HttpMessageHandler> target) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            InnerHandler ??= target();
            return base.SendAsync(request, cancellationToken);
        }
    }

    /// <summary>Signs in through the Razor pages (anti-forgery and two steps) and returns the session cookie header.</summary>
    public async Task<(HttpStatusCode Status, string? Location, string? Cookie, string Body)> SignInAsync(string user, string password)
    {
        using var c = Web.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        var page = await c.GetStringAsync("/login?ui_locales=en");
        var step2 = await c.PostAsync("/login?handler=Name&ui_locales=en", Form(("UserName", user), ("__RequestVerificationToken", Token(page))));
        var html = await step2.Content.ReadAsStringAsync();
        var res = await c.PostAsync("/login?handler=Password&ui_locales=en",
            Form(("UserName", user), ("Password", password), ("__RequestVerificationToken", Token(html))));
        var cookie = res.Headers.TryGetValues("Set-Cookie", out var sc) ? sc.Select(v => v.Split(';')[0]).FirstOrDefault(v => v.StartsWith("bid_session=", StringComparison.Ordinal)) : null;
        return (res.StatusCode, res.Headers.Location?.ToString(), cookie, await res.Content.ReadAsStringAsync());
    }

    public async Task<string> CookieOfAsync(string user, string password = UserPassword)
    {
        var r = await SignInAsync(user, password);
        return r.Cookie ?? throw new InvalidOperationException($"sign-in of {user} failed: {r.Status}");
    }

    /// <summary>Calls the API as the browser would (session cookie + CSRF header for writes).</summary>
    public async Task<(HttpStatusCode Status, JsonElement Body)> ApiAsync(string cookie, HttpMethod method, string path, object? body = null, bool csrf = true)
    {
        using var c = Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Add("Cookie", cookie);
        if (csrf)
        {
            req.Headers.Add("X-BlueID-CSRF", "1");
        }

        if (body is not null)
        {
            req.Content = JsonContent.Create(body);
        }

        var res = await c.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
    }

    private static FormUrlEncodedContent Form(params (string, string)[] fields) => new(fields.Select(f => new KeyValuePair<string, string>(f.Item1, f.Item2)));

    private static string Token(string html) => Regex.Match(html, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value;

    public static string RepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "BlueID.slnx")))
        {
            d = d.Parent;
        }

        return d?.FullName ?? throw new InvalidOperationException("repo root not found");
    }
}

/// <summary>Test stand-in for SMTP: keeps every message in memory.</summary>
public sealed class RecordingMailTransport : BlueID.Infrastructure.Mail.IMailTransport
{
    private readonly System.Collections.Concurrent.ConcurrentQueue<BlueID.Infrastructure.Mail.OutgoingMail> _sent = new();

    public Task SendAsync(BlueID.Infrastructure.Mail.OutgoingMail mail, CancellationToken ct)
    {
        _sent.Enqueue(mail);
        return Task.CompletedTask;
    }

    public IReadOnlyList<BlueID.Infrastructure.Mail.OutgoingMail> To(string address) =>
        _sent.Where(m => string.Equals(m.To, address, StringComparison.OrdinalIgnoreCase)).ToList();
}

[CollectionDefinition(Name)]
public sealed class StackCollection : ICollectionFixture<StackFixture>
{
    public const string Name = "stack";
}
