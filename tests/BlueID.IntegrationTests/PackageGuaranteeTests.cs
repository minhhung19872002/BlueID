using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Events;
using BlueID.AspNetCore;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>
/// Every guarantee docs/11 "Tham chiếu gói" gives for BlueID.AspNetCore, against real SETs signed by this BlueID: a package instance
/// of its own per test (handlers of the test), reaching BlueID like a product does.
/// </summary>
[Collection(StackCollection.Name)]
public sealed class PackageGuaranteeTests(StackFixture stack)
{
    // ---- Events ------------------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Handlers_see_verified_events_once_in_subject_order_and_an_older_one_is_dropped()
    {
        var seen = new ConcurrentQueue<BlueIdEvent>();
        await using var host = await HostAsync(s => s.AddSingleton<IBlueIdEventHandler>(new Recording(seen)));
        var processor = host.Services.GetRequiredService<BlueIdEventProcessor>();
        var subject = Guid.NewGuid();
        var first = Set(subject, 1);
        (await processor.ProcessAsync(first, default)).Should().BeNull();
        (await processor.ProcessAsync(Set(subject, 2), default)).Should().BeNull();
        (await processor.ProcessAsync(first, default)).Should().BeNull("a duplicate (same jti) is accepted, not handled again");
        (await processor.ProcessAsync(Set(subject, 1), default)).Should().BeNull("an event older than one handled is accepted and dropped");
        seen.Select(e => e.Seq).Should().Equal(1, 2);

        // Not verified → refused, never handled: another resource's SET, a SET signed by someone else.
        (await processor.ProcessAsync(Set(subject, 3, audience: "https://api.other.test"), default))!.Err.Should().Be("invalid_audience");
        (await processor.ProcessAsync(Forged(Set(subject, 4)), default))!.Err.Should().Be("invalid_key");
        seen.Should().HaveCount(2);
    }

    [Fact]
    public async Task The_revocation_is_recorded_before_the_handlers_run()
    {
        Revocation? seenByHandler = null;
        var subject = Guid.NewGuid();
        await using var host = await HostAsync(s => s.AddScoped<IBlueIdEventHandler>(sp => new Callback(async e =>
            seenByHandler = await sp.GetRequiredService<IBlueIdRevocations>().CheckAsync(Token(e.SubjectId, e.TenantId, e.Toe.AddSeconds(-1)), default))));
        await host.Services.GetRequiredService<BlueIdEventProcessor>().ProcessAsync(Set(subject, 1, "user.disabled"), default);
        seenByHandler.Should().NotBeNull("the handler already finds the user's earlier tokens refused");
        seenByHandler!.Reason.Should().Be("user_disabled");
    }

    [Fact]
    public async Task A_failing_handler_leaves_the_event_unhandled_and_every_handler_runs_again()
    {
        var calls = new ConcurrentQueue<string>();
        var failOnce = new FailOnce();
        await using var host = await HostAsync(s =>
        {
            s.AddSingleton<IBlueIdEventHandler>(new Callback(_ => { calls.Enqueue("first"); return Task.CompletedTask; }));
            s.AddSingleton<IBlueIdEventHandler>(failOnce);
        });
        var processor = host.Services.GetRequiredService<BlueIdEventProcessor>();
        var store = host.Services.GetRequiredService<IBlueIdEventStore>();
        var subject = Guid.NewGuid();
        var set = Set(subject, 1);
        await FluentActions.Awaiting(() => processor.ProcessAsync(set, default)).Should().ThrowAsync<InvalidOperationException>();
        (await store.LastSeqAsync("user", subject.ToString("D"), default)).Should().Be(0, "not marked: BlueID delivers it again");

        (await processor.ProcessAsync(set, default)).Should().BeNull();
        calls.Should().HaveCount(2, "the handler that had succeeded runs again: handlers are idempotent");
        (await store.LastSeqAsync("user", subject.ToString("D"), default)).Should().Be(1);
    }

    [Fact]
    public async Task The_push_endpoint_answers_202_400_and_500_as_documented()
    {
        await using var host = await HostAsync(s => s.AddSingleton<IBlueIdEventHandler>(new Callback(e =>
            e.Type == "user.updated" && e.Payload.TryGetProperty("fail", out _) ? throw new InvalidOperationException("handler failed") : Task.CompletedTask)),
            bearer: "push-bearer-0123456789");
        var client = host.GetTestClient();
        Task<HttpResponseMessage> Push(string set, string? bearer = "push-bearer-0123456789", string type = "application/secevent+jwt")
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "/blueid/events") { Content = new StringContent(set, Encoding.UTF8) };
            req.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(type);
            if (bearer is not null)
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            }

            return client.SendAsync(req);
        }

        var subject = Guid.NewGuid();
        (await Push(Set(subject, 1))).StatusCode.Should().Be(HttpStatusCode.Accepted);
        (await Push(Set(subject, 2), bearer: null)).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Push(Set(subject, 2), bearer: "wrong")).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Push(Set(subject, 2), type: "application/json")).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Push(Forged(Set(subject, 2)))).StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await Push(Set(subject, 3, payload: """{"fail":true}"""))).StatusCode.Should().Be(HttpStatusCode.InternalServerError, "BlueID retries");
    }

    [Fact]
    public async Task A_failing_handler_holds_back_only_its_subject_when_polling()
    {
        var (bad, good) = (Guid.NewGuid(), Guid.NewGuid());
        var broken = true;
        var seen = new ConcurrentQueue<(string Subject, long Seq)>();
        var sets = new Dictionary<string, string> { ["a"] = Set(bad, 1), ["b"] = Set(bad, 2, "user.disabled"), ["c"] = Set(good, 1, "user.disabled") };
        var polls = new ConcurrentQueue<string>();
        using var key = RSA.Create(2048);
        await using var host = await HostAsync(s => s.AddSingleton<IBlueIdEventHandler>(new Callback(e =>
        {
            // A handler's own timeout is an OperationCanceledException: a failure like any other.
            if (broken && e.SubjectId == bad.ToString("D"))
            {
                throw new TaskCanceledException("the product's own call timed out");
            }

            seen.Enqueue((e.SubjectId, e.Seq));
            return Task.CompletedTask;
        })), clientId: "sample-product", key: key, kid: "k", handler: new PollServer(stack.BlueIdHandler(), (body, _) =>
        {
            polls.Enqueue(body);
            return Task.FromResult(System.Text.Json.JsonSerializer.Serialize(new { sets, moreAvailable = false }));
        }));
        var poller = host.Services.GetRequiredService<BlueIdEventPoller>();
        var (ack, errs) = await poller.PollOnceAsync([], [], true, default);
        ack.Should().Equal("c");
        errs.Should().BeEmpty("a handler's failure is no refusal: the event comes again");
        seen.Should().Equal((good.ToString("D"), 1L));

        broken = false;
        (ack, _) = await poller.PollOnceAsync(ack, errs, true, default);
        ack.Should().Equal("a", "b", "c");
        seen.Skip(1).Should().Equal([(bad.ToString("D"), 1L), (bad.ToString("D"), 2L)], "nothing of the subject was lost or handled out of order");
        polls.Last().Should().Contain("\"maxEvents\":102", "events that wait never crowd out newer ones");
    }

    [Fact]
    public async Task A_poll_that_times_out_never_ends_the_host()
    {
        var polls = 0;
        var again = new TaskCompletionSource();
        using var key = RSA.Create(2048);
        await using var host = await HostAsync(s => s.Configure<BlueIdOptions>(o => o.PollEvents = true), clientId: "sample-product", key: key, kid: "k",
            handler: new PollServer(stack.BlueIdHandler(), async (_, ct) =>
            {
                if (Interlocked.Increment(ref polls) == 1)
                {
                    throw new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout");
                }

                again.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
                return "";
            }));
        await again.Task.WaitAsync(TimeSpan.FromSeconds(20));
        host.Services.GetRequiredService<Microsoft.Extensions.Hosting.IHostApplicationLifetime>().ApplicationStopping.IsCancellationRequested.Should().BeFalse();
    }

    [Fact]
    public async Task One_event_at_a_time_per_process_each_in_a_scope_of_its_own()
    {
        var running = 0;
        var most = 0;
        var scopes = new ConcurrentBag<Guid>();
        await using var host = await HostAsync(s =>
        {
            s.AddScoped<ScopeMarker>();
            s.AddScoped<IBlueIdEventHandler>(sp => new Callback(async _ =>
            {
                scopes.Add(sp.GetRequiredService<ScopeMarker>().Id);
                var now = Interlocked.Increment(ref running);
                InterlockedMax(ref most, now);
                await Task.Delay(30);
                Interlocked.Decrement(ref running);
            }));
        });
        var processor = host.Services.GetRequiredService<BlueIdEventProcessor>();
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => processor.ProcessAsync(Set(Guid.NewGuid(), 1), default)));
        most.Should().Be(1);
        scopes.Distinct().Should().HaveCount(8);
    }

    [Theory]
    // R11 of BlueDrive (docs/11 7): exactly these events record a revocation before the handlers; others record none.
    [InlineData("user.disabled", "{}", "user", "user_disabled")]
    [InlineData("user.deleted", "{}", "user", "user_deleted")]
    [InlineData("user.credentials_changed", """{"kind":"password"}""", "user", "password_changed")]
    [InlineData("user.credentials_changed", """{"kind":"mfa_added"}""", null, null)]
    [InlineData("user.sessions_revoked", "{}", "user", "sessions_revoked")]
    [InlineData("user.sessions_revoked", """{"sessionIds":["SID"]}""", "session", "sessions_revoked")]
    [InlineData("tenant.suspended", "{}", "tenant", "tenant_suspended")]
    [InlineData("tenant.deleted", "{}", "tenant", "tenant_suspended")]
    [InlineData("app.consent_revoked", "{}", null, null)]
    [InlineData("user.license_changed", "{}", null, null)]
    public async Task Exactly_the_listed_events_record_a_revocation(string type, string payload, string? scope, string? reason)
    {
        await using var host = await HostAsync();
        var subject = Guid.NewGuid();
        var sid = Guid.NewGuid().ToString("D");
        var tenantEvent = type.StartsWith("tenant.", StringComparison.Ordinal);
        var set = tenantEvent ? TenantSet(subject, type) : Set(subject, 1, type, payload.Replace("SID", sid, StringComparison.Ordinal));
        (await host.Services.GetRequiredService<BlueIdEventProcessor>().ProcessAsync(set, default)).Should().BeNull();
        var revocations = host.Services.GetRequiredService<IBlueIdRevocations>();
        var tid = tenantEvent ? subject.ToString("D") : new JsonWebToken(set).GetClaim("tid").Value;
        var earlier = DateTimeOffset.UtcNow.AddMinutes(-1);
        var byUser = await revocations.CheckAsync(Token(subject.ToString("D"), Guid.NewGuid().ToString("D"), earlier), default);
        var bySession = await revocations.CheckAsync(new ClaimsPrincipal(new ClaimsIdentity([new Claim("sid", sid)], "test")), default);
        var byTenant = await revocations.CheckAsync(Token(Guid.NewGuid().ToString("D"), tid, DateTimeOffset.UtcNow.AddHours(1)), default);
        var found = scope switch { "user" => byUser, "session" => bySession, "tenant" => byTenant, _ => null };
        if (scope is null)
        {
            (byUser ?? bySession ?? byTenant).Should().BeNull(type + " records no revocation");
        }
        else
        {
            found.Should().NotBeNull();
            found!.Reason.Should().Be(reason);
            if (scope == "session")
            {
                byUser.Should().BeNull("sessionIds revoke those sessions only, not the person");
            }
        }
    }

    // ---- Guards and revocations ------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task Guards_answer_401_without_a_token_403_without_the_value_and_insufficient_claims_once_revoked()
    {
        await using var host = await HostAsync();
        var client = host.GetTestClient();
        var token = await SampleAppTokenAsync();
        async Task<HttpResponseMessage> Get(string path, string? bearer)
        {
            var req = new HttpRequestMessage(HttpMethod.Get, path);
            if (bearer is not null)
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            }

            return await client.SendAsync(req);
        }

        var none = await Get("/guarded", null);
        none.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        none.Headers.WwwAuthenticate.ToString().Should().Be("Bearer");
        (await Get("/guarded", token)).StatusCode.Should().Be(HttpStatusCode.OK, "one of the listed scopes is enough");
        (await Get("/guarded-and-role", token)).StatusCode.Should().Be(HttpStatusCode.Forbidden, "every given list must be satisfied");

        var tid = new JsonWebToken(token).GetClaim("tid").Value;
        await host.Services.GetRequiredService<IBlueIdRevocations>().SuspendTenantAsync(tid, DateTimeOffset.UtcNow, default);
        var revoked = await Get("/guarded", token);
        revoked.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        revoked.Headers.WwwAuthenticate.ToString().Should().Contain("insufficient_claims");
        await host.Services.GetRequiredService<IBlueIdRevocations>().ResumeTenantAsync(tid, default);
        (await Get("/guarded", token)).StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ---- Directory, served tenants -----------------------------------------------------------------------------------------------------

    [Fact]
    public async Task The_directory_client_reads_a_served_tenant_and_says_when_a_round_is_a_full_sync()
    {
        var (tenant, upn) = await ServedTenantAsync();
        var expire = new ExpireDeltaTokens(stack.BlueIdHandler());
        await using var host = await HostAsync(resource: "https://api.drive.test", clientId: "bluedrive", key: stack.DriveKey, kid: "drive-test", handler: expire);
        var tenants = host.Services.GetRequiredService<IBlueIdTenants>();
        var page = await tenants.ListAsync(null, default);
        while (page.Items.All(t => t.Id != tenant.ToString("D")) && page.NextCursor is { } c)
        {
            page = await tenants.ListAsync(c, default);
        }

        page.Items.Should().Contain(t => t.Id == tenant.ToString("D") && t.Subscriptions.Any(s => s.Sku == "drive.standard") &&
            upn.EndsWith("@" + t.Slug + ".test") && t.FormerSlugs.Count == 0);
        var directory = tenants.Directory(tenant.ToString("D"));
        (await directory.GetUserAsync(upn, default)).Should().NotBeNull();

        var first = await directory.DeltaAsync("users", null, default);
        first.IsFullSync.Should().BeTrue();
        first.Items.Should().Contain(i => i.GetProperty("userPrincipalName").GetString() == upn);
        var next = await directory.DeltaAsync("users", first.DeltaToken, default);
        next.IsFullSync.Should().BeFalse();

        // An expired token (410) restarts a full sync by itself — and says so.
        expire.Expire = true;
        var restarted = await directory.DeltaAsync("users", first.DeltaToken, default);
        restarted.IsFullSync.Should().BeTrue();
        restarted.Items.Should().Contain(i => i.GetProperty("userPrincipalName").GetString() == upn);
        expire.Expire = false;
        (await directory.DeltaAsync("orgUnits", null, default)).IsFullSync.Should().BeTrue("contract 1.20: org units too");
        await FluentActions.Awaiting(() => directory.DeltaAsync("people", null, default)).Should().ThrowAsync<ArgumentOutOfRangeException>();

        // The application's own directory client still reads the application's own tenant (no tenant parameter).
        (await host.Services.GetRequiredService<IBlueIdDirectoryClient>().GetUserAsync(upn, default)).Should().BeNull();
    }

    /// <summary>Contract 1.70: a product that missed events finds suspended tenants when it asks for them, and only its own.</summary>
    [Fact]
    public async Task Suspended_tenants_are_listed_only_when_asked_for_and_only_with_a_subscription_of_the_product()
    {
        var (tenant, _) = await ServedTenantAsync();
        var (active, _) = await ServedTenantAsync();
        Guid stranger;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
            var slug = "pkg" + Guid.NewGuid().ToString("N")[..8];
            stranger = (await w.CreateTenantAsync("S " + slug, slug, TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default)).Id;
            await w.SetTenantSuspendedAsync(stranger, true, "unpaid", BlueID.Application.Directory.Actor.System, default);
            await w.SetTenantSuspendedAsync(tenant, true, "unpaid", BlueID.Application.Directory.Actor.System, default);
        }

        await using var host = await HostAsync(resource: "https://api.drive.test", clientId: "bluedrive", key: stack.DriveKey, kid: "drive-test");
        var tenants = host.Services.GetRequiredService<IBlueIdTenants>();
        async Task<List<BlueIdServedTenant>> All(bool suspended)
        {
            var all = new List<BlueIdServedTenant>();
            string? cursor = null;
            do
            {
                var page = await tenants.ListAsync(cursor, suspended, default);
                all.AddRange(page.Items);
                cursor = page.NextCursor;
            }
            while (cursor is not null);
            return all;
        }

        (await All(false)).Should().Contain(t => t.Id == active.ToString("D")).And.NotContain(t => t.Id == tenant.ToString("D")).And.OnlyContain(t => t.Status == "ACTIVE" || t.Status == "TRIAL");
        var with = await All(true);
        with.Single(t => t.Id == active.ToString("D")).Status.Should().Be("ACTIVE");
        with.Single(t => t.Id == tenant.ToString("D")).Status.Should().Be("SUSPENDED");
        with.Should().NotContain(t => t.Id == stranger.ToString("D"), "never a customer of this product");
        with.Select(t => t.Id).Should().OnlyHaveUniqueItems();
        await FluentActions.Awaiting(() => tenants.Directory(tenant.ToString("D")).GetUserAsync("x", default)).Should().ThrowAsync<BlueIdException>("still not served");
    }

    /// <summary>BUG-182: compose passes an unset variable as an empty string; that must not refuse every event.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task An_empty_event_bearer_means_none_is_required(string? bearer)
    {
        await using var app = await HostAsync(bearer: bearer);
        using var client = app.GetTestClient();
        async Task<HttpStatusCode> Push(string set)
        {
            using var content = new StringContent(set, Encoding.UTF8, "application/secevent+jwt");
            return (await client.PostAsync("/blueid/events", content)).StatusCode;
        }

        (await Push(Set(Guid.NewGuid(), 1))).Should().Be(HttpStatusCode.Accepted);
        (await Push("not-a-set")).Should().Be(HttpStatusCode.BadRequest, "the signature is what counts");
    }

    // ---- helpers -------------------------------------------------------------------------------------------------------------------

    private async Task<WebApplication> HostAsync(Action<IServiceCollection>? services = null, string? bearer = null, string resource = StackFixture.SampleApi,
        string? clientId = null, RSA? key = null, string? kid = null, HttpMessageHandler? handler = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        services?.Invoke(builder.Services);
        builder.Services.AddBlueId(o =>
        {
            o.Issuer = StackFixture.Issuer;
            o.Resource = resource;
            o.EventBearerToken = bearer;
            o.ClientId = clientId;
            o.PrivateKeyPem = key?.ExportPkcs8PrivateKeyPem();
            o.KeyId = kid;
            o.BackchannelHandler = handler ?? stack.BlueIdHandler();
        });
        var app = builder.Build();
        app.MapBlueIdEvents();
        app.MapGet("/guarded", () => "ok").RequireBlueId(scopes: ["sample.read", "sample.other"]);
        app.MapGet("/guarded-and-role", () => "ok").RequireBlueId(scopes: ["sample.read"], roles: ["Sample.NotGiven"]);
        await app.StartAsync();
        return app;
    }

    private string Set(Guid subject, long seq, string type = "user.updated", string payload = "{}", string audience = StackFixture.SampleApi)
    {
        var tenant = Guid.NewGuid();
        var outbox = new OutboxEvent { Id = 1, TenantId = tenant, SubjectType = "user", SubjectId = subject, EventType = type, Payload = payload,
            SubjectSeq = seq, CreatedAt = DateTimeOffset.UtcNow };
        var delivery = new EventDelivery { OutboxId = 1, TenantId = tenant, SubjectType = "user", SubjectId = subject, SubjectSeq = seq, Jti = Guid.NewGuid(),
            CreatedAt = DateTimeOffset.UtcNow };
        return stack.Web.Services.GetRequiredService<SetFactory>().Create(delivery, outbox, audience);
    }

    private string TenantSet(Guid tenant, string type)
    {
        var outbox = new OutboxEvent { Id = 1, TenantId = tenant, SubjectType = "tenant", SubjectId = tenant, EventType = type, Payload = "{}",
            SubjectSeq = 1, CreatedAt = DateTimeOffset.UtcNow };
        var delivery = new EventDelivery { OutboxId = 1, TenantId = tenant, SubjectType = "tenant", SubjectId = tenant, SubjectSeq = 1, Jti = Guid.NewGuid(),
            CreatedAt = DateTimeOffset.UtcNow };
        return stack.Web.Services.GetRequiredService<SetFactory>().Create(delivery, outbox, StackFixture.SampleApi);
    }

    /// <summary>The same claims signed by a key BlueID never published.</summary>
    private static string Forged(string set)
    {
        var claims = new JsonWebToken(set).Claims.GroupBy(c => c.Type).ToDictionary(g => g.Key, g => (object)g.First().Value);
        using var rsa = RSA.Create(2048);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims, TokenType = "secevent+jwt",
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = "forged" }, SecurityAlgorithms.RsaSha256),
        });
    }

    private static ClaimsPrincipal Token(string sub, string tid, DateTimeOffset iat) => new(new ClaimsIdentity(
        [new Claim("sub", sub), new Claim("tid", tid), new Claim("iat", iat.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture))], "test"));

    private async Task<string> SampleAppTokenAsync()
    {
        var assertion = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "sample-product", Audience = StackFixture.Issuer, Expires = DateTime.UtcNow.AddMinutes(2), TokenType = "client-authentication+jwt",
            Claims = new Dictionary<string, object> { ["sub"] = "sample-product", ["jti"] = Guid.NewGuid().ToString("N") },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(stack.SampleKey) { KeyId = "sample-test" }, SecurityAlgorithms.RsaSha256),
        });
        var t = await new OAuthHelper(stack).TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials", ["client_id"] = "sample-product", ["scope"] = "sample.read", ["resource"] = StackFixture.SampleApi,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = assertion,
        });
        t.Status.Should().Be(HttpStatusCode.OK, t.Body.ToString());
        return t.AccessToken!;
    }

    private async Task<(Guid Tenant, string Upn)> ServedTenantAsync()
    {
        var slug = "pkg" + Guid.NewGuid().ToString("N")[..8];
        await using var scope = stack.WebScope();
        var w = scope.ServiceProvider.GetRequiredService<BlueID.Application.Directory.IDirectoryWriter>();
        var t = await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", BlueID.Application.Directory.Actor.System, default);
        await w.AddDomainAsync(t.Id, slug + ".test", true, true, BlueID.Application.Directory.Actor.System, default);
        await w.CreateUserAsync(t.Id, new BlueID.Application.Directory.NewUser("first@" + slug + ".test", "First"), BlueID.Application.Directory.Actor.System, default);
        await w.SetSubscriptionAsync(t.Id, "drive.standard", 5, null, BlueID.Application.Directory.Actor.System, default);
        return (t.Id, "first@" + slug + ".test");
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int current;
        while (value > (current = Volatile.Read(ref target)) && Interlocked.CompareExchange(ref target, value, current) != current)
        {
        }
    }

    private sealed class Recording(ConcurrentQueue<BlueIdEvent> seen) : IBlueIdEventHandler
    {
        public Task HandleAsync(BlueIdEvent e, CancellationToken ct)
        {
            seen.Enqueue(e);
            return Task.CompletedTask;
        }
    }

    private sealed class Callback(Func<BlueIdEvent, Task> act) : IBlueIdEventHandler
    {
        public Task HandleAsync(BlueIdEvent e, CancellationToken ct) => act(e);
    }

    private sealed class FailOnce : IBlueIdEventHandler
    {
        private int _calls;

        public Task HandleAsync(BlueIdEvent e, CancellationToken ct) =>
            Interlocked.Increment(ref _calls) == 1 ? throw new InvalidOperationException("first delivery fails") : Task.CompletedTask;
    }

    /// <summary>BlueID with a poll endpoint of the test's own (and a token endpoint that always answers).</summary>
    private sealed class PollServer(HttpMessageHandler inner, Func<string, CancellationToken, Task<string>> poll) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            var json = path == "/connect/token" ? """{"access_token":"t","expires_in":3600}"""
                : path == "/events/v1/poll" ? await poll(await request.Content!.ReadAsStringAsync(cancellationToken), cancellationToken) : null;
            return json is null ? await base.SendAsync(request, cancellationToken)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        }
    }

    private sealed class ScopeMarker
    {
        public Guid Id { get; } = Guid.NewGuid();
    }

    /// <summary>Answers 410 to delta requests with a token while <see cref="Expire"/> is set (an expired delta token, docs/05 8.5).</summary>
    private sealed class ExpireDeltaTokens(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public bool Expire { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Expire && request.RequestUri!.Query.Contains("deltaToken=", StringComparison.Ordinal)
                ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.Gone) { Content = new StringContent("""{"success":false}""") })
                : base.SendAsync(request, cancellationToken);
    }
}
