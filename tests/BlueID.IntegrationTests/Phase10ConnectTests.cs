using System.Security.Cryptography;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Features.Provisioning;
using BlueID.Connect;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Phase 10 (docs/06 P10): the real BlueID Connect sync engine and pass-through worker against BlueID, with an in-memory directory.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase10ConnectTests(StackFixture stack)
{
    private const string Domain = "sync.test";

    private sealed class FakeDirectory : IDirectorySource
    {
        public List<DirectoryUser> Users { get; } = [];
        public List<DirectoryGroup> Groups { get; } = [];
        public Dictionary<string, string> Passwords { get; } = new(StringComparer.Ordinal);

        public Exception? Unreachable { get; set; }
        /// <summary>A person whose password check the directory never answers.</summary>
        public string? Hangs { get; set; }
        public string? Breaks { get; set; }

        public Task<IReadOnlyList<DirectoryUser>> UsersAsync(DateTimeOffset? changedSince, CancellationToken ct) =>
            Unreachable is { } e ? throw e : Task.FromResult<IReadOnlyList<DirectoryUser>>([.. Users]);

        public Task<IReadOnlyList<DirectoryGroup>> GroupsAsync(DateTimeOffset? changedSince, CancellationToken ct) => Task.FromResult<IReadOnlyList<DirectoryGroup>>([.. Groups]);

        public async Task<PasswordCheck> CheckPasswordAsync(string userName, string? externalId, string password, CancellationToken ct)
        {
            if (userName == Breaks)
            {
                throw new ConnectException("LDAP search ended with Busy");
            }

            if (userName == Hangs)
            {
                await Task.Delay(Timeout.Infinite, ct);
            }

            return Users.FirstOrDefault(u => u.UserName == userName && u.ExternalId == externalId) is { } u &&
                            Passwords.TryGetValue(u.ExternalId, out var p) && p == password && password.Length > 0
                ? PasswordCheck.Valid
                : PasswordCheck.Invalid;
        }
    }

    /// <summary>Loses the connection on every PATCH for one resource, like a proxy that restarts at the wrong moment.</summary>
    private sealed class Flaky(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public string? FailsFor { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            request.Method == HttpMethod.Patch && FailsFor is { } id && request.RequestUri!.AbsolutePath.EndsWith(id, StringComparison.Ordinal)
                ? throw new HttpRequestException("connection reset")
                : base.SendAsync(request, cancellationToken);
    }

    private async Task<(Guid Tenant, SignedClient Client, RSA Key)> AgentAsync(string slug, string domain)
    {
        var key = RSA.Create(2048);
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(key.ExportParameters(false)));
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
        var t = await w.CreateTenantAsync("Sync Test " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default);
        await w.AddDomainAsync(t.Id, domain, true, true, Actor.System, default);
        var publicJwk = ProvisioningHandlers.PublicKey(JsonDocument.Parse(JsonSerializer.Serialize(new { kty = "RSA", n = jwk.N, e = jwk.E })).RootElement, true);
        var agent = await w.CreateProvisioningClientAsync(t.Id, "Connect", ProvisioningKind.Agent, null, publicJwk, true, Actor.System, default);
        var http = stack.Api.CreateClient();
        return (t.Id, new SignedClient(http, StackFixture.Issuer, t.Id, agent.Id, key), key);
    }

    private static DirectoryUser Person(int i, string? title = "Staff", string domain = Domain) =>
        new($"uuid-{i:0000}", $"uid=p{i},ou=people,dc=sync,dc=test", $"p{i}@{domain}", $"Person Nr{i}", "Person", $"Nr{i}", title, "Sales", $"E{i:0000}", true);

    [Fact]
    public async Task A_rerun_creates_nothing_twice_and_only_writes_what_changed()
    {
        var (tenant, client, _) = await AgentAsync("sync-rerun", Domain);
        var dir = new FakeDirectory();
        for (var i = 0; i < 30; i++)
        {
            dir.Users.Add(Person(i));
        }

        dir.Groups.Add(new DirectoryGroup("g-sales", "cn=sales,ou=groups,dc=sync,dc=test", "dept-sales", [.. dir.Users.Take(20).Select(u => u.Dn.ToUpperInvariant())]));
        dir.Groups.Add(new DirectoryGroup("g-all", "cn=all,ou=groups,dc=sync,dc=test", "everyone", [.. dir.Users.Select(u => u.Dn)]));
        var engine = new SyncEngine(client, dir, NullLogger<SyncEngine>.Instance);

        var first = await engine.RunAsync(null, default);
        first.UsersCreated.Should().Be(30, string.Join(" | ", first.Errors));
        first.GroupsCreated.Should().Be(2);

        var second = await engine.RunAsync(null, default);
        (second.UsersCreated, second.UsersUpdated, second.UsersUnchanged, second.UsersDisabled).Should().Be((0, 0, 30, 0));
        (second.GroupsCreated, second.GroupsUpdated, second.GroupsUnchanged).Should().Be((0, 0, 2));

        // One person changes title, one leaves, the sales group loses a member.
        dir.Users[3] = Person(3, "Lead");
        var leaver = dir.Users[29];
        dir.Users.RemoveAt(29);
        dir.Groups[0] = dir.Groups[0] with { MemberDns = [.. dir.Groups[0].MemberDns.Skip(1)] };
        dir.Groups[1] = dir.Groups[1] with { MemberDns = [.. dir.Users.Select(u => u.Dn)] };
        var third = await engine.RunAsync(null, default);
        (third.UsersCreated, third.UsersUpdated, third.UsersDisabled, third.UsersFailed).Should().Be((0, 1, 1, 0), string.Join(" | ", third.Errors));
        third.GroupsUpdated.Should().Be(2);

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var users = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.TenantId == tenant && u.DeletedAt == null).ToListAsync();
        users.Should().HaveCount(30).And.OnlyContain(u => u.Source == UserSource.LdapSync);
        users.Single(u => u.ExternalId == "uuid-0003").JobTitle.Should().Be("Lead");
        users.Single(u => u.ExternalId == leaver.ExternalId).Status.Should().Be(UserStatus.Disabled);
        var sales = await db.Groups.IgnoreQueryFilters().AsNoTracking().SingleAsync(g => g.TenantId == tenant && g.ExternalId == "g-sales");
        (await db.GroupMembers.IgnoreQueryFilters().CountAsync(m => m.GroupId == sales.Id && m.DeletedAt == null)).Should().Be(19);
        var agent = await db.ProvisioningClients.IgnoreQueryFilters().AsNoTracking().SingleAsync(c => c.TenantId == tenant);
        JsonDocument.Parse(agent.LastSyncReport!).RootElement.GetProperty("users").GetProperty("disabled").GetInt32().Should().Be(1);
    }

    [Fact]
    public async Task A_short_directory_read_switches_nobody_off()
    {
        const string domain = "sync-short.test";
        var (tenant, client, _) = await AgentAsync("sync-short", domain);
        var dir = new FakeDirectory();
        for (var i = 0; i < 30; i++)
        {
            dir.Users.Add(Person(i, domain: domain));
        }

        var engine = new SyncEngine(client, dir, NullLogger<SyncEngine>.Instance);
        (await engine.RunAsync(null, default)).UsersCreated.Should().Be(30);

        // BUG-110: two thirds missing (lost read rights, an attribute no longer visible), then nothing at all: nobody is switched off.
        var all = dir.Users.ToList();
        dir.Users.RemoveRange(10, 20);
        var shortRead = await engine.RunAsync(null, default);
        shortRead.UsersDisabled.Should().Be(0);
        shortRead.Errors.Should().Contain(e => e.Contains("looks incomplete", StringComparison.Ordinal));
        dir.Users.Clear();
        (await engine.RunAsync(null, default)).UsersDisabled.Should().Be(0);

        await using var scope = stack.WebScope();
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters()
            .CountAsync(u => u.TenantId == tenant && u.Status == UserStatus.Disabled)).Should().Be(0);
        _ = all;
    }

    [Fact]
    public async Task One_lost_call_does_not_keep_other_leavers_on_and_a_stopped_run_is_reported()
    {
        const string domain = "sync-lost.test";
        var (tenant, good, key) = await AgentAsync("sync-lost", domain);
        var agentId = await AgentIdAsync(tenant);
        var flaky = new Flaky(stack.Api.Server.CreateHandler());
        var client = new SignedClient(new HttpClient(flaky) { BaseAddress = stack.Api.Server.BaseAddress }, StackFixture.Issuer, tenant, agentId, key);
        var dir = new FakeDirectory();
        for (var i = 0; i < 6; i++)
        {
            dir.Users.Add(Person(i, domain: domain));
        }

        dir.Groups.Add(new DirectoryGroup("g-1", "cn=g1,dc=sync,dc=test", "Lost calls", [dir.Users[0].Dn]));
        var engine = new SyncEngine(client, dir, NullLogger<SyncEngine>.Instance);
        (await engine.RunAsync(null, default)).UsersCreated.Should().Be(6);

        flaky.FailsFor = (await good.ListAllAsync("Users", "", default)).Single(u => u["externalId"]!.ToString() == "uuid-0004")["id"]!.ToString();
        dir.Users.RemoveRange(3, 3);
        dir.Groups[0] = dir.Groups[0] with { MemberDns = [dir.Users[0].Dn, dir.Users[1].Dn] };
        var run = await engine.RunAsync(null, default);
        (run.UsersDisabled, run.UsersFailed, run.GroupsUpdated).Should().Be((2, 1, 1));
        run.Errors.Should().ContainSingle(e => e.Contains("connection reset", StringComparison.Ordinal));
        flaky.FailsFor = null;
        (await engine.RunAsync(null, default)).UsersDisabled.Should().Be(1);

        // The directory does not answer: the run fails, and BlueID knows.
        dir.Unreachable = new ConnectException("The LDAP server is unavailable. " + new string('ệ', 5000));
        await FluentActions.Awaiting(() => engine.RunAsync(DateTimeOffset.UtcNow, default)).Should().ThrowAsync<ConnectException>();
        await using var scope = stack.WebScope();
        var stored = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ProvisioningClients.IgnoreQueryFilters().Where(c => c.Id == agentId)
            .Select(c => c.LastSyncReport).SingleAsync();
        using var report = JsonDocument.Parse(stored!);
        report.RootElement.GetProperty("mode").GetString().Should().Be("delta");
        report.RootElement.GetProperty("errors")[0].GetString().Should().StartWith("the run stopped: ConnectException: The LDAP server is unavailable");
    }

    [Fact]
    public void A_report_full_of_errors_still_fits()
    {
        var report = new SyncReport();
        for (var i = 0; i < 200; i++)
        {
            report.Error($"user {i}: " + new string('ệ', 400));
        }

        report.Errors.Should().NotBeEmpty();
        report.ToJson().ToJsonString().Length.Should().BeLessThan(16 * 1024);
    }

    [Fact]
    public async Task A_password_check_that_hangs_holds_up_nobody_else()
    {
        const string domain = "sync-hang.test";
        var (_, client, key) = await AgentAsync("sync-hang", domain);
        var dir = new FakeDirectory { Hangs = $"p1@{domain}", Breaks = $"p3@{domain}" };
        for (var i = 1; i <= 3; i++)
        {
            dir.Users.Add(Person(i, domain: domain));
            dir.Passwords[$"uuid-000{i}"] = "Ad-Side-Password-42";
        }

        await new SyncEngine(client, dir, NullLogger<SyncEngine>.Instance).RunAsync(null, default);
        var worker = new PassThroughWorker(client, dir, key, NullLogger<PassThroughWorker>.Instance);
        await worker.OnceAsync(0, default); // the agent is online now
        using var stop = new CancellationTokenSource();
        var loop = worker.RunAsync(stop.Token);
        try
        {
            var stuck = stack.SignInAsync($"p1@{domain}", "Ad-Side-Password-42");
            await Task.Delay(1000);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            (await stack.SignInAsync($"p2@{domain}", "Ad-Side-Password-42")).Cookie.Should().NotBeNull();
            (await stack.SignInAsync($"p3@{domain}", "Ad-Side-Password-42")).Cookie.Should().BeNull();
            clock.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(8), "neither waits for the check that hangs, and a broken search is answered at once");
            (await stuck).Cookie.Should().BeNull();
        }
        finally
        {
            await stop.CancelAsync();
            await FluentActions.Awaiting(() => loop.WaitAsync(TimeSpan.FromSeconds(10))).Should().ThrowAsync<OperationCanceledException>("it stops at once, checks under way included");
        }
    }

    private async Task<Guid> AgentIdAsync(Guid tenant)
    {
        await using var scope = stack.WebScope();
        return await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().ProvisioningClients.IgnoreQueryFilters().Where(c => c.TenantId == tenant).Select(c => c.Id).SingleAsync();
    }

    [Fact]
    public async Task The_worker_answers_pass_through_checks_from_the_directory()
    {
        const string domain = "sync-pt.test";
        var (tenant, client, key) = await AgentAsync("sync-pt", domain);
        var dir = new FakeDirectory();
        dir.Users.Add(Person(1, domain: domain));
        dir.Passwords["uuid-0001"] = "Ad-Side-Password-42";
        await new SyncEngine(client, dir, NullLogger<SyncEngine>.Instance).RunAsync(null, default);
        var worker = new PassThroughWorker(client, dir, key, NullLogger<PassThroughWorker>.Instance);
        await worker.OnceAsync(0, default); // the agent is online now

        using var stop = new CancellationTokenSource();
        var loop = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await worker.OnceAsync(1, default);
            }
        });
        try
        {
            (await stack.SignInAsync($"p1@{domain}", "Ad-Side-Password-42")).Cookie.Should().NotBeNull();
            (await stack.SignInAsync($"p1@{domain}", "Wrong-Password-42x")).Cookie.Should().BeNull();

            // BUG-118: a name that never reaches the agent is answered after about as long as the agent usually takes.
            var typical = BlueID.Application.Provisioning.PassThrough.TypicalAnswer(tenant);
            typical.Should().NotBeNull("the agent answered twice");
            var clock = System.Diagnostics.Stopwatch.StartNew();
            (await stack.SignInAsync($"nobody@{domain}", "Wrong-Password-42x")).Cookie.Should().BeNull();
            clock.Elapsed.Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(Math.Max(400, typical!.Value.TotalMilliseconds * 0.85)));
        }
        finally
        {
            await stop.CancelAsync();
            await loop;
        }

        await using var scope = stack.WebScope();
        (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().PassThroughRequests.IgnoreQueryFilters()
            .CountAsync(r => r.TenantId == tenant && r.Ciphertext != null)).Should().Be(0);
    }
}
