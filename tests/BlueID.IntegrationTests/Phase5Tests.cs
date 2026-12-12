using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using BlueID.Application.Auth;
using BlueID.Application.Directory;
using BlueID.Application.Events;
using BlueID.AspNetCore;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Phase 5 (docs/06 P5): security events (push + poll), re-challenge, app passwords, /internal/v1, the integration package.</summary>
[Collection(StackCollection.Name)]
public sealed partial class Phase5Tests(StackFixture stack)
{
    private readonly DirectoryWorld world = new(stack);

    private SampleProduct.ReceivedEvents Received => stack.Sample.Services.GetRequiredService<SampleProduct.ReceivedEvents>();

    private async Task<BlueIdEvent> WaitForEventAsync(Guid subject, string type, TimeSpan within, Func<BlueIdEvent, bool>? also = null)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < within)
        {
            if (Received.All.FirstOrDefault(e => e.SubjectId == subject.ToString("D") && e.Type == type && (also?.Invoke(e) ?? true)) is { } found)
            {
                return found;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"{type} for {subject} did not reach the sample product within {within}");
    }

    private async Task<(HttpStatusCode Status, string? Challenge)> WhoAmIAsync(string token)
    {
        using var c = stack.Sample.CreateClient();
        c.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        var res = await c.GetAsync("/api/whoami");
        return (res.StatusCode, res.Headers.WwwAuthenticate.ToString());
    }

    private Task<Guid> SampleResourceAsync() =>
        world.DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).SingleAsync());

    private Task<string> ProductTokenAsync(string scope) =>
        stack.Sample.Services.GetRequiredService<BlueIdTokenClient>().GetAsync(DirectoryWorld.DirectoryResource, scope, default);

    [Fact]
    public async Task Disabling_a_user_reaches_the_product_in_seconds_and_its_tokens_get_insufficient_claims()
    {
        var user = await world.UserAsync("ev.disable");
        var token = (await world.UserTokenAsync(await stack.CookieOfAsync(user.UserPrincipalName), "openid sample.read", StackFixture.SampleApi)).AccessToken!;
        (await WhoAmIAsync(token)).Status.Should().Be(HttpStatusCode.OK);

        var sw = Stopwatch.StartNew();
        await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, user.Id, false, "test", Actor.System, default));
        var e = await WaitForEventAsync(user.Id, "user.disabled", TimeSpan.FromSeconds(5));
        sw.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5), "docs/05 7.3: p95 below 5 seconds");
        e.SubjectType.Should().Be("user");
        e.TenantId.Should().Be((await world.TenantAsync()).ToString("D"));

        // docs/05 7.6: the token issued before the event is refused with a re-challenge naming the event's time.
        var (status, challenge) = await WhoAmIAsync(token);
        status.Should().Be(HttpStatusCode.Unauthorized);
        challenge.Should().Contain("error=\"insufficient_claims\"").And.Contain("claims=\"");
        var claims = Base64UrlEncoder.Decode(challenge!.Split("claims=\"")[1].TrimEnd('"'));
        using var doc = JsonDocument.Parse(claims);
        doc.RootElement.GetProperty("access_token").GetProperty("nbf").GetProperty("value").GetString().Should().Be(e.Toe.ToUnixTimeSeconds().ToString());
    }

    [Fact]
    public async Task Events_of_one_subject_arrive_in_order_and_none_is_lost()
    {
        var user = await world.UserAsync("ev.order");
        for (var i = 0; i < 3; i++)
        {
            await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, user.Id, false, "test", Actor.System, default));
            await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, user.Id, true, "test", Actor.System, default));
        }

        await WaitForEventAsync(user.Id, "user.enabled", TimeSpan.FromSeconds(10), e => Received.All.Count(x => x.SubjectId == user.Id.ToString("D") && x.Type == "user.enabled") == 3);
        var mine = Received.All.Where(x => x.SubjectId == user.Id.ToString("D")).ToList();
        mine.Select(x => x.Seq).Should().BeInAscendingOrder().And.OnlyHaveUniqueItems();
        mine.Where(x => x.Type is "user.disabled" or "user.enabled").Select(x => x.Type).Should()
            .Equal("user.disabled", "user.enabled", "user.disabled", "user.enabled", "user.disabled", "user.enabled");
    }

    [Fact]
    public async Task A_worker_dying_half_way_loses_no_event_and_keeps_their_order()
    {
        // PROMPT 10 "sập Worker giữa chừng": the push of this person's first event hangs inside a delivery batch; the batch's
        // database session is then killed, exactly what PostgreSQL sees when the worker process dies.
        var sample = stack.Sample.Server.CreateHandler();
        var hung = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        stack.EventTarget = new LambdaHandler(async (req, ct) =>
        {
            var set = await req.Content!.ReadAsStringAsync(ct);
            var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(set.Split('.')[1]));
            if (payload.Contains("ev.crash@", StringComparison.Ordinal) && hung.TrySetResult())
            {
                await release.Task.WaitAsync(ct);
            }

            var copy = new HttpRequestMessage(req.Method, req.RequestUri) { Content = new StringContent(set) };
            copy.Content.Headers.ContentType = req.Content.Headers.ContentType;
            copy.Headers.Authorization = req.Headers.Authorization;
            return await new HttpMessageInvoker(sample, false).SendAsync(copy, ct);
        });
        try
        {
            var user = await world.UserAsync("ev.crash");
            for (var i = 0; i < 2; i++)
            {
                await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, user.Id, false, "test", Actor.System, default));
                await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, user.Id, true, "test", Actor.System, default));
            }

            await hung.Task.WaitAsync(TimeSpan.FromSeconds(10));
            // Exactly the session holding this person's delivery: a second session asks for the same row and waits on it,
            // pg_blocking_pids names the holder. Other work on the queue is left alone.
            await using (var waiter = new Npgsql.NpgsqlConnection(stack.ConnectionString))
            await using (var admin = new Npgsql.NpgsqlConnection(stack.ConnectionString))
            {
                await waiter.OpenAsync();
                await admin.OpenAsync();
                await using var tx = await waiter.BeginTransactionAsync();
                var waiting = new Npgsql.NpgsqlCommand($"SELECT 1 FROM events.deliveries WHERE subject_id = '{user.Id}' FOR UPDATE", waiter, tx).ExecuteScalarAsync();
                long killed = 0;
                for (var i = 0; i < 50 && killed == 0; i++)
                {
                    await Task.Delay(100);
                    await using var kill = new Npgsql.NpgsqlCommand($"""
                        SELECT count(pg_terminate_backend(b)) FROM pg_stat_activity a, unnest(pg_blocking_pids(a.pid)) b
                        WHERE a.query LIKE '%{user.Id}%FOR UPDATE%' AND a.pid <> pg_backend_pid()
                        """, admin);
                    killed = Convert.ToInt64(await kill.ExecuteScalarAsync());
                }

                killed.Should().BeGreaterThan(0, "the delivery batch holding the event was found and killed");
                await waiting;
                await tx.RollbackAsync();
            }

            release.TrySetResult();
            await WaitForEventAsync(user.Id, "user.enabled", TimeSpan.FromSeconds(30),
                _ => Received.All.Count(x => x.SubjectId == user.Id.ToString("D") && x.Type == "user.enabled") >= 2);
            var mine = Received.All.Where(x => x.SubjectId == user.Id.ToString("D")).GroupBy(x => x.Seq).Select(g => g.First()).OrderBy(x => x.Seq).ToList();
            mine.Select(x => x.Type).Should().Equal(["user.created", "user.disabled", "user.enabled", "user.disabled", "user.enabled"],
                "nothing lost (a repeat of the interrupted push is allowed, jti tells the receiver)");
            Received.All.Where(x => x.SubjectId == user.Id.ToString("D")).Select(x => x.Seq).Should().BeInAscendingOrder("never out of order within the subject");
            // The receiver has the events before BlueID records the delivery (OBS-002): wait for the rows to settle, then expect none left.
            var left = -1;
            for (var i = 0; i < 100 && left != 0; i++)
            {
                left = await world.DbAsync(db => db.EventDeliveries.AsNoTracking().CountAsync(d => d.SubjectId == user.Id && d.Status != DeliveryStatus.Delivered &&
                    d.ResourceId == db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == StackFixture.SampleApi).Select(r => r.Id).First()));
                if (left != 0)
                {
                    await Task.Delay(100);
                }
            }

            left.Should().Be(0);
        }
        finally
        {
            release.TrySetResult();
            stack.EventTarget = null;
        }
    }

    [Fact]
    public async Task A_failed_push_is_retried_and_a_refused_one_is_not()
    {
        var resource = await SampleResourceAsync();
        var sample = stack.Sample.Server.CreateHandler();
        var calls = 0;
        stack.EventTarget = new LambdaHandler(async (req, ct) =>
        {
            // Only the first push of this test's own event fails: other tests' events may be on their way too.
            var set = await req.Content!.ReadAsStringAsync(ct);
            var payload = System.Text.Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(set.Split('.')[1]));
            if (payload.Contains("ev.retry@", StringComparison.Ordinal) && Interlocked.Increment(ref calls) == 1)
            {
                var busy = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                busy.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(1));
                return busy;
            }

            var copy = new HttpRequestMessage(req.Method, req.RequestUri) { Content = new StringContent(set) };
            copy.Content.Headers.ContentType = req.Content.Headers.ContentType;
            copy.Headers.Authorization = req.Headers.Authorization;
            return await new HttpMessageInvoker(sample, false).SendAsync(copy, ct);
        });
        try
        {
            var user = await world.UserAsync("ev.retry");
            await WaitForEventAsync(user.Id, "user.created", TimeSpan.FromSeconds(10));
            // The sample has the event before the pusher records the answer (OBS-002): wait for the delivery row to settle.
            EventDelivery d;
            var settle = Stopwatch.StartNew();
            do
            {
                d = await world.DbAsync(db => db.EventDeliveries.AsNoTracking().Where(x => x.ResourceId == resource && x.SubjectId == user.Id).OrderBy(x => x.Id).FirstAsync());
                if (d.Status == DeliveryStatus.Delivered)
                {
                    break;
                }

                await Task.Delay(50);
            }
            while (settle.Elapsed < TimeSpan.FromSeconds(5));

            d.Status.Should().Be(DeliveryStatus.Delivered);
            d.Attempts.Should().Be(2);

            // 400 (RFC 8935 2.3): the receiver refused this SET; it is not sent again, and platform admins hear about it.
            await world.DbAsync(db => db.ApiResources.IgnoreQueryFilters().Where(r => r.Id == resource)
                .ExecuteUpdateAsync(r => r.SetProperty(x => x.LastFailureNoticeAt, (DateTimeOffset?)null)));
            stack.EventTarget = new LambdaHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest)
            {
                Content = new StringContent("""{"err":"invalid_request","description":"test"}""", Encoding.UTF8, "application/json"),
            }));
            var refused = await world.UserAsync("ev.refused");
            var sw = Stopwatch.StartNew();
            EventDelivery? row = null;
            while (sw.Elapsed < TimeSpan.FromSeconds(10))
            {
                row = await world.DbAsync(db => db.EventDeliveries.AsNoTracking().FirstOrDefaultAsync(x => x.ResourceId == resource && x.SubjectId == refused.Id));
                if (row?.Status == DeliveryStatus.Failed)
                {
                    break;
                }

                await Task.Delay(100);
            }

            row!.Status.Should().Be(DeliveryStatus.Failed);
            row.Attempts.Should().Be(1);
            row.LastError.Should().StartWith("HTTP 400");
            // The notice is queued right after the FAILED row commits: give it a moment.
            var noticed = false;
            for (var i = 0; i < 50 && !noticed; i++)
            {
                noticed = (await stack.MailToAsync(StackFixture.PlatformAdmin)).Any(m => m.Subject.Contains("Sample product", StringComparison.Ordinal));
                if (!noticed)
                {
                    await Task.Delay(100);
                }
            }

            noticed.Should().BeTrue("platform administrators hear about failing deliveries");
        }
        finally
        {
            stack.EventTarget = null;
        }
    }

    [Fact]
    public async Task A_receiver_that_does_not_answer_delays_no_other_product()
    {
        // BUG-130 (BlueDrive R15): one batch carried every resource's deliveries, so a product that never answers (10 s timeout)
        // held the next events of every other product. docs/05 7.3: p95 below 5 seconds for each resource, whatever the others do.
        var tenant = await world.TenantAsync();
        var slowHost = $"slow-{Guid.NewGuid():N}.events.test";
        var slow = new ApiResource
        {
            TenantId = tenant, Identifier = $"https://{slowHost}", Name = "Slow receiver", EventsEnabled = true,
            EventEndpoint = $"https://{slowHost}/blueid/events", CreatedAt = DateTimeOffset.UtcNow, UpdatedAt = DateTimeOffset.UtcNow,
        };
        await world.DbAsync(async db =>
        {
            db.ApiResources.Add(slow);
            return await db.SaveChangesAsync();
        });
        var sample = stack.Sample.Server.CreateHandler();
        var slowCalls = 0;
        stack.EventTarget = new LambdaHandler(async (req, ct) =>
        {
            if (req.RequestUri!.Host == slowHost)
            {
                Interlocked.Increment(ref slowCalls);
                await Task.Delay(Timeout.Infinite, ct);
            }

            var copy = new HttpRequestMessage(req.Method, req.RequestUri) { Content = new StringContent(await req.Content!.ReadAsStringAsync(ct)) };
            copy.Content.Headers.ContentType = req.Content.Headers.ContentType;
            copy.Headers.Authorization = req.Headers.Authorization;
            return await new HttpMessageInvoker(sample, false).SendAsync(copy, ct);
        });
        try
        {
            var user = await world.UserAsync("ev.isolated");
            await WaitForEventAsync(user.Id, "user.created", TimeSpan.FromSeconds(5));
            var hanging = Stopwatch.StartNew();
            while (Volatile.Read(ref slowCalls) == 0 && hanging.Elapsed < TimeSpan.FromSeconds(5))
            {
                await Task.Delay(20);
            }

            slowCalls.Should().BeGreaterThan(0, "the slow receiver is being pushed to (and does not answer)");
            var sw = Stopwatch.StartNew();
            await world.WriterAsync((w, t) => w.SetUserEnabledAsync(t, user.Id, false, "test", Actor.System, default));
            await WaitForEventAsync(user.Id, "user.disabled", TimeSpan.FromSeconds(8));
            sw.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5), "a receiver that does not answer delays only its own events");
        }
        finally
        {
            stack.EventTarget = null;
            await world.DbAsync(async db =>
            {
                await db.EventDeliveries.Where(d => d.ResourceId == slow.Id && d.Status == DeliveryStatus.Pending)
                    .ExecuteUpdateAsync(d => d.SetProperty(x => x.Status, DeliveryStatus.Failed));
                return await db.ApiResources.IgnoreQueryFilters().Where(r => r.Id == slow.Id)
                    .ExecuteUpdateAsync(r => r.SetProperty(x => x.EventsEnabled, false).SetProperty(x => x.EventEndpoint, (string?)null)
                        .SetProperty(x => x.DeletedAt, DateTimeOffset.UtcNow));
            });
        }
    }

    [Fact]
    public async Task Polling_returns_pending_events_and_acknowledgements_close_them()
    {
        var resource = await SampleResourceAsync();
        stack.EventTarget = new LambdaHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        try
        {
            var user = await world.UserAsync("ev.poll");
            var poller = stack.Sample.Services.GetRequiredService<BlueIdEventPoller>();
            var (ack, errs) = await poller.PollOnceAsync([], [], true, default);
            var e = await WaitForEventAsync(user.Id, "user.created", TimeSpan.FromSeconds(1));
            ack.Should().Contain(e.Jti);
            errs.Should().BeEmpty();

            await poller.PollOnceAsync(ack, errs, true, default);
            var d = await world.DbAsync(db => db.EventDeliveries.AsNoTracking().FirstAsync(x => x.ResourceId == resource && x.SubjectId == user.Id));
            d.Status.Should().Be(DeliveryStatus.Delivered, "the acknowledgement of RFC 8936 closes the delivery");
        }
        finally
        {
            stack.EventTarget = null;
        }

        // The poll endpoint needs a product client with events.poll; a directory token without it is refused.
        using var c = stack.Web.CreateClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, "/events/v1/poll") { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", await world.AppTokenAsync("directory.read.all"));
        ((int)(await c.SendAsync(req)).StatusCode).Should().BeOneOf(401, 403);
    }

    [Fact]
    public async Task The_receiver_refuses_sets_that_are_not_from_blueid()
    {
        using var c = stack.Sample.CreateClient();
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var forged = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = StackFixture.Issuer, Audience = StackFixture.SampleApi, TokenType = "secevent+jwt",
            Claims = new Dictionary<string, object> { ["jti"] = Guid.NewGuid().ToString(), ["events"] = new Dictionary<string, object> { ["urn:blueid:event:user.disabled:v1"] = new Dictionary<string, object>() } },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = "forged" }, SecurityAlgorithms.RsaSha256),
        });
        using var req = new HttpRequestMessage(HttpMethod.Post, "/blueid/events") { Content = new StringContent(forged, Encoding.UTF8) };
        req.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/secevent+jwt");
        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", StackFixture.SampleEventToken);
        var res = await c.SendAsync(req);
        res.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        (await res.Content.ReadAsStringAsync()).Should().Contain("\"err\":\"invalid_key\"");

        // Without the configured bearer token nothing is even parsed.
        using var anon = new HttpRequestMessage(HttpMethod.Post, "/blueid/events") { Content = new StringContent(forged, Encoding.UTF8) };
        anon.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/secevent+jwt");
        (await (await c.SendAsync(anon)).Content.ReadAsStringAsync()).Should().Contain("authentication_failed");
    }

    [Fact]
    public async Task App_passwords_work_for_their_product_only_and_follow_policy_password_changes_and_limits()
    {
        var resource = await SampleResourceAsync();
        var user = await world.UserAsync("apw.thunder");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/app-passwords", new { resourceId = resource, name = "Thunderbird" });
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var password = body.GetProperty("data").GetProperty("password").GetString()!;
        password.Should().MatchRegex("^[a-z]{4} [a-z]{4} [a-z]{4} [a-z]{4}$");

        var check = stack.Sample.Services.GetRequiredService<IBlueIdAppPasswords>();
        var ok = await check.VerifyAsync(user.UserPrincipalName, password.Replace(" ", "").ToUpperInvariant(), "203.0.113.5", "imap", default);
        ok.Valid.Should().BeTrue();
        ok.Sub.Should().Be(user.Id.ToString("D"));
        (await check.VerifyAsync(user.UserPrincipalName, "aaaa bbbb cccc dddd", "203.0.113.5", "imap", default)).Reason.Should().Be("invalid");
        var listed = await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/app-passwords");
        listed.Body.GetProperty("data")[0].GetProperty("lastUsedIp").GetString().Should().Be("203.0.113.5");

        // The tenant turns app passwords off: the right password is refused with a reason the product can show.
        var tenant = await world.TenantAsync();
        MfaPolicy before = null!;
        await using (var scope = stack.WebScope())
        {
            before = await scope.ServiceProvider.GetRequiredService<PolicyReader>().MfaAsync(tenant, default);
        }

        MfaPolicy With(bool allowed) => new()
        {
            Required = before.Required, EmailOtpAllowed = before.EmailOtpAllowed, RememberDeviceDays = before.RememberDeviceDays,
            PasskeyAttestation = before.PasskeyAttestation, AppPasswordsAllowed = allowed,
        };
        await world.WriterAsync((w, t) => w.SetMfaPolicyAsync(t, With(false), Actor.System, default));
        try
        {
            (await check.VerifyAsync(user.UserPrincipalName, password, "203.0.113.5", "imap", default)).Reason.Should().Be("disabled_by_policy");
            (await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/app-passwords", new { resourceId = resource, name = "x" })).Body
                .GetProperty("errors")[0].GetProperty("code").GetString().Should().Be("app_passwords_disabled");
        }
        finally
        {
            await world.WriterAsync((w, t) => w.SetMfaPolicyAsync(t, With(true), Actor.System, default));
        }

        // Guessing from one address locks that address out; the person's own client elsewhere keeps working.
        for (var i = 0; i < 6; i++)
        {
            await check.VerifyAsync(user.UserPrincipalName, "wrong wrong wrong wron", "198.51.100.9", "imap", default);
        }

        (await check.VerifyAsync(user.UserPrincipalName, password, "198.51.100.9", "imap", default)).Reason.Should().Be("locked");
        (await check.VerifyAsync(user.UserPrincipalName, password, "203.0.113.5", "imap", default)).Valid.Should().BeTrue();

        // Revoking one tells the products (credentials_changed) and stops it at once.
        var second = (await stack.ApiAsync(cookie, HttpMethod.Post, "/me/v1/app-passwords", new { resourceId = resource, name = "Phone" })).Body.GetProperty("data");
        var secondId = second.GetProperty("appPassword").GetProperty("id").GetString()!;
        (await stack.ApiAsync(cookie, HttpMethod.Delete, $"/me/v1/app-passwords/{secondId}")).Status.Should().Be(HttpStatusCode.OK);
        (await check.VerifyAsync(user.UserPrincipalName, second.GetProperty("password").GetString()!, "203.0.113.5", "imap", default)).Valid.Should().BeFalse();
        await WaitForEventAsync(user.Id, "user.credentials_changed", TimeSpan.FromSeconds(5),
            e => e.Payload.GetProperty("kind").GetString() == "app_password_revoked" && e.Payload.GetProperty("appPasswordId").GetString() == secondId);

        // A password change revokes every app password (docs/05 10).
        await world.WriterAsync((w, t) => w.ChangePasswordAsync(t, user.Id, "Kx9#mPq2vLw7!Rzt", false, "test", Actor.System, default));
        (await check.VerifyAsync(user.UserPrincipalName, password, "203.0.113.5", "imap", default)).Valid.Should().BeFalse();
        (await stack.ApiAsync(await stack.CookieOfAsync(user.UserPrincipalName, "Kx9#mPq2vLw7!Rzt"), HttpMethod.Get, "/me/v1/app-passwords")).Body
            .GetProperty("data").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task Internal_api_answers_products_only()
    {
        var user = await world.UserAsync("int.lookup");
        var lookup = await ProductTokenAsync("internal.users.lookup");
        var found = await world.CallAsync(lookup, HttpMethod.Get, "/internal/v1/users/by-address?address=" + Uri.EscapeDataString(user.UserPrincipalName.ToUpperInvariant()));
        found.Status.Should().Be(HttpStatusCode.OK, found.Body.ToString());
        found.Body.GetProperty("data").GetProperty("sub").GetString().Should().Be(user.Id.ToString("D"));
        (await world.CallAsync(lookup, HttpMethod.Get, "/internal/v1/users/by-address?address=nobody%40dir.test")).Status.Should().Be(HttpStatusCode.NotFound);

        // A directory application of a tenant is not a product: no internal scopes, no answer.
        var app = await world.AppTokenAsync("directory.read.all");
        ((int)(await world.CallAsync(app, HttpMethod.Get, "/internal/v1/users/by-address?address=" + Uri.EscapeDataString(user.UserPrincipalName))).Status).Should().BeOneOf(401, 403);

        // Session state: active until it is revoked.
        await stack.CookieOfAsync(user.UserPrincipalName);
        var sid = await world.DbAsync(db => db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == user.Id).Select(s => s.Id).FirstAsync());
        var sessions = await ProductTokenAsync("internal.sessions.read");
        (await world.CallAsync(sessions, HttpMethod.Get, $"/internal/v1/sessions/{sid}")).Body.GetProperty("data").GetProperty("active").GetBoolean().Should().BeTrue();
        await world.WriterAsync((w, t) => w.RevokeSessionsAsync(t, user.Id, [sid], "admin_action", Actor.System, default));
        (await world.CallAsync(sessions, HttpMethod.Get, $"/internal/v1/sessions/{sid}")).Body.GetProperty("data").GetProperty("active").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task A_legal_hold_keeps_a_minimal_record_when_the_user_is_purged()
    {
        var user = await world.UserAsync("int.hold");
        var hold = await ProductTokenAsync("internal.users.legal_hold");
        (await world.CallAsync(hold, HttpMethod.Put, $"/internal/v1/users/{user.Id}/legal-hold", new { until = DateTimeOffset.UtcNow.AddYears(1) })).Status
            .Should().Be(HttpStatusCode.NoContent);

        await world.WriterAsync((w, t) => w.DeleteUserAsync(t, user.Id, Actor.System, default));
        await world.WriterAsync((w, t) => w.PurgeUserAsync(t, user.Id, Actor.System, default));
        var row = await world.DbAsync(db => db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(u => u.Id == user.Id));
        row.Should().NotBeNull("the product's legal hold keeps the record");
        row!.DeletedAt.Should().NotBeNull();
        row.DeletedRestoreUntil.Should().BeNull("a held record cannot be restored");
        (await world.DbAsync(db => db.Passwords.IgnoreQueryFilters().CountAsync(c => c.UserId == user.Id))).Should().Be(0);

        // Without a hold, a purge removes the person entirely.
        var free = await world.UserAsync("int.nohold");
        await world.WriterAsync((w, t) => w.DeleteUserAsync(t, free.Id, Actor.System, default));
        await world.WriterAsync((w, t) => w.PurgeUserAsync(t, free.Id, Actor.System, default));
        (await world.DbAsync(db => db.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == free.Id))).Should().BeFalse();
    }

    [Fact]
    public async Task A_reused_refresh_token_ends_the_session_and_tells_the_products()
    {
        var user = await world.UserAsync("ev.reuse");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var first = await world.UserTokenAsync(cookie, "openid offline_access sample.read", StackFixture.SampleApi);
        var oauth = new OAuthHelper(stack);
        (await oauth.RefreshAsync(first.RefreshToken!, DirectoryWorld.SpaClient)).Status.Should().Be(HttpStatusCode.OK);
        (await oauth.RefreshAsync(first.RefreshToken!, DirectoryWorld.SpaClient)).Error.Should().Be("invalid_grant");

        var e = await WaitForEventAsync(user.Id, "user.sessions_revoked", TimeSpan.FromSeconds(5));
        e.Payload.GetProperty("reason").GetString().Should().Be("refresh_token_reuse");
        (await WhoAmIAsync(first.AccessToken!)).Status.Should().Be(HttpStatusCode.Unauthorized, "the session behind the stolen chain is gone");
    }

    [Fact]
    public async Task The_claims_parameter_forces_a_new_sign_in_after_a_revocation_and_marks_capable_clients()
    {
        var user = await world.UserAsync("ev.rechallenge");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var oauth = new OAuthHelper(stack);
        await world.TenantAsync();
        string Claims(long nbf) => JsonSerializer.Serialize(new { access_token = new { nbf = new { essential = true, value = nbf.ToString() }, xms_cc = new { values = new[] { "cp1" } } } });

        // The session started before the revocation time: sign in again.
        var (_, challenge) = OAuthHelper.Pkce();
        var q = OAuthHelper.CodeRequest(DirectoryWorld.SpaClient, "openid sample.read", StackFixture.SampleApi, challenge);
        q["claims"] = Claims(DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds());
        var a = await oauth.AuthorizeAsync(cookie, q);
        a.Location.Should().Contain("/login", "a session older than the revocation cannot satisfy the claims request");

        // A revocation before the session: a code at once, and the access token says the client handles re-challenges.
        var (verifier, challenge2) = OAuthHelper.Pkce();
        var q2 = OAuthHelper.CodeRequest(DirectoryWorld.SpaClient, "openid sample.read", StackFixture.SampleApi, challenge2);
        q2["claims"] = Claims(DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeSeconds());
        var b = await oauth.AuthorizeAsync(cookie, q2);
        var code = OAuthHelper.QueryOf(b.Location!)["code"];
        var tokens = await oauth.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = OAuthHelper.Redirect, ["client_id"] = DirectoryWorld.SpaClient,
            ["code_verifier"] = verifier, ["resource"] = StackFixture.SampleApi,
        });
        OAuthHelper.Read(tokens.AccessToken!).GetClaim("xms_cc").Value.Should().Contain("cp1");
    }

    [Fact]
    public async Task The_package_directory_client_reads_and_syncs_with_delta()
    {
        // The sample product belongs to the platform tenant: its application token reads that tenant's directory.
        var directory = stack.Sample.Services.GetRequiredService<IBlueIdDirectoryClient>();
        var first = await directory.DeltaAsync("users", null, default);
        first.Items.Select(u => u.GetProperty("userPrincipalName").GetString()).Should().Contain(StackFixture.PlatformAdmin);
        var admin = await directory.GetUserAsync(StackFixture.PlatformAdmin, default);
        admin!.Value.GetProperty("userPrincipalName").GetString().Should().Be(StackFixture.PlatformAdmin);
        (await directory.GetUserAsync("nobody@platform.test", default)).Should().BeNull();

        // Nothing changed since: the next round is empty but gives a new token.
        var second = await directory.DeltaAsync("users", first.DeltaToken, default);
        second.Items.Should().BeEmpty();
        second.DeltaToken.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task The_form_post_response_page_works_under_the_strict_csp()
    {
        // BUG-024: a real browser never left OpenIddict's form_post page (inline script and form-action 'self' blocked).
        var user = await world.UserAsync("ev.formpost");
        var cookie = await stack.CookieOfAsync(user.UserPrincipalName);
        var (_, challenge) = OAuthHelper.Pkce();
        var q = OAuthHelper.CodeRequest(DirectoryWorld.SpaClient, "openid", null, challenge);
        q["response_mode"] = "form_post";
        using var c = stack.Web.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var req = new HttpRequestMessage(HttpMethod.Get, Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString("/connect/authorize", q));
        req.Headers.Add("Cookie", cookie);
        var res = await c.SendAsync(req);
        var html = await res.Content.ReadAsStringAsync();
        res.StatusCode.Should().Be(HttpStatusCode.OK);
        html.Should().Contain("action=\"http://app.test/cb\"").And.Contain("name=\"code\"").And.Contain("<script src=\"/js/form-post.js\"");
        html.Should().NotMatchRegex("<script>[^<]", "inline scripts are blocked by script-src 'self'");
        var csp = res.Headers.GetValues("Content-Security-Policy").Single();
        csp.Should().Contain("form-action 'self' http://app.test").And.Contain("script-src 'self';");
    }

    private sealed class LambdaHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
}
