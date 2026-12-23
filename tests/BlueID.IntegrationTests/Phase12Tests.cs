using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using BlueID.Application.Apps;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.IntegrationTests;

/// <summary>Phase 12 (docs/06 P12): erasure leaves no trace of the person, export covers later phases, workers are safe on several nodes.</summary>
[Collection(StackCollection.Name)]
public sealed class Phase12Tests(StackFixture stack)
{
    private const string Domain = "erase12.test";

    [Fact]
    public async Task A_purged_person_leaves_no_row_pointing_at_them_anywhere_but_the_audit_chain()
    {
        Guid tenant, userId, managerId;
        Session supportSessionOfManager;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("Erase Test", "erase12-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
            tenant = t.Id;
            var user = await w.CreateUserAsync(t.Id, new NewUser("gone@" + Domain, "Gone Person", "Gone", "Person", Password: StackFixture.UserPassword), Actor.System, default);
            userId = user.Id;
            var manager = await w.CreateUserAsync(t.Id, new NewUser("boss@" + Domain, "Boss Person", Password: StackFixture.UserPassword), Actor.System, default);
            await w.SetManagerAsync(t.Id, manager.Id, userId, Actor.System, default);
            var group = await w.CreateGroupAsync(t.Id, new NewGroup("Erase group"), Actor.System, default);
            await w.AddMemberAsync(t.Id, group.Id, userId, null, Actor.System, default);
            var provider = await w.SaveIdentityProviderAsync(t.Id, null, "Erase IdP", IdentityProviderType.Saml, "{}", "{}", false, false, true, Actor.System, default);
            await w.LinkFederatedIdentityAsync(t.Id, provider.Id, "subject-of-gone", userId, Actor.System, default);
            var app = await w.SaveSamlApplicationAsync(t.Id, null, "Erase app", "https://erase.example", "https://erase.example/acs", SamlNameIdFormat.Email, "[]", true,
                true, Actor.System, default);
            await w.AssignAppAsync(t.Id, app.Id, userId, null, Actor.System, default);
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            db.PassThroughRequests.Add(new PassThroughRequest { TenantId = t.Id, UserId = userId, ExpiresAt = DateTimeOffset.UtcNow, State = PassThroughState.Invalid });
            // Support grants with the person on both sides (supported, and as the operator named in another grant) and a session of that grant.
            db.SupportGrants.Add(new SupportGrant
            {
                TenantId = t.Id, UserId = userId, OperatorId = manager.Id, OperatorName = "boss@" + Domain, Reason = "erasure test, supported side",
                EndsAt = DateTimeOffset.UtcNow.AddMinutes(30), TicketHash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), TicketExpiresAt = DateTimeOffset.UtcNow,
            });
            var asOperator = new SupportGrant
            {
                TenantId = t.Id, UserId = manager.Id, OperatorId = userId, OperatorName = "gone@" + Domain, Reason = "erasure test, operator side",
                EndsAt = DateTimeOffset.UtcNow.AddMinutes(30), TicketHash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), TicketExpiresAt = DateTimeOffset.UtcNow,
            };
            db.SupportGrants.Add(asOperator);
            // Contract 1.47: requests about the person, by them, and decided by them.
            foreach (var (about, by, decided) in new[] { (userId, manager.Id, (Guid?)null), (manager.Id, userId, null), (manager.Id, manager.Id, userId) })
            {
                db.SupportRequests.Add(new SupportRequest
                {
                    TenantId = t.Id, UserId = about, OperatorId = by, OperatorName = by == userId ? "gone@" + Domain : "boss@" + Domain, Reason = "erasure test", Minutes = 5,
                    RequestedAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow, DecidedBy = decided, CreatedBy = decided, UpdatedBy = decided,
                });
            }
            supportSessionOfManager = new Session { TenantId = t.Id, UserId = manager.Id, LastSeenAt = DateTimeOffset.UtcNow, ExpiresAt = asOperator.EndsAt,
                SupportGrantId = asOperator.Id, Amr = "[\"support\"]" };
            db.Sessions.Add(supportSessionOfManager);
            managerId = manager.Id;
            await db.SaveChangesAsync();
        }

        (await stack.SignInAsync("gone@" + Domain, StackFixture.UserPassword)).Cookie.Should().NotBeNull();
        (await stack.SignInAsync("gone@" + Domain, "Wrong-Password-999x")).Cookie.Should().BeNull();

        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            await w.DeleteUserAsync(tenant, userId, Actor.System, default);
            await w.PurgeUserAsync(tenant, userId, Actor.System, default);
        }

        await using var check = stack.WebScope();
        var data = check.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        // The support session whose grant went with the purged operator is simply no longer valid (BUG-069), never an error.
        var managerStamp = await data.Users.IgnoreQueryFilters().Where(u => u.Id == managerId).Select(u => u.SecurityStamp).SingleAsync();
        (await check.ServiceProvider.GetRequiredService<BlueID.Application.Auth.SessionService>()
            .ValidateAsync(managerId, supportSessionOfManager.Id, managerStamp, default)).IsValid.Should().BeFalse();
        // Every uuid column of every BlueID table (new tables are covered without changing this test).
        var columns = await data.Database.SqlQuery<ColumnRef>($"""
            SELECT table_schema AS "Schema", table_name AS "Table", column_name AS "Column" FROM information_schema.columns
            WHERE data_type = 'uuid' AND table_schema NOT IN ('pg_catalog', 'information_schema', 'public')
            """).ToListAsync();
        columns.Should().NotBeEmpty();
        var left = new List<string>();
        // Allowed: the audit chain (append-only, hash-linked), and the event stream's subject id (the final "deleted" event must
        // reach products; its earlier events are emptied below).
        foreach (var c in columns.Where(c => !(c.Schema == "audit" || c.Table.StartsWith("audit", StringComparison.Ordinal)) &&
                                             !(c.Schema == "events" && c.Column == "subject_id") &&
                                             // The directory delta feed: same reason (its entries name changed fields, never values).
                                             !(c.Schema == "directory" && c.Table == "change_log" && c.Column == "object_id")))
        {
            var sql = $"SELECT count(*)::int AS \"Value\" FROM \"{c.Schema}\".\"{c.Table}\" WHERE \"{c.Column}\" = @id";
            var n = await data.Database.SqlQueryRaw<int>(sql, new Npgsql.NpgsqlParameter("id", userId)).SingleAsync();
            if (n > 0)
            {
                left.Add($"{c.Schema}.{c.Table}.{c.Column} ({n})");
            }
        }

        // And no text anywhere (jsonb payloads, change log, mail…) still carries the sign-in name.
        var texts = await data.Database.SqlQuery<ColumnRef>($"""
            SELECT table_schema AS "Schema", table_name AS "Table", column_name AS "Column" FROM information_schema.columns
            WHERE data_type IN ('text', 'character varying', 'jsonb', 'USER-DEFINED') AND table_schema NOT IN ('pg_catalog', 'information_schema', 'public')
              AND table_schema <> 'audit'
            """).ToListAsync();
        foreach (var c in texts)
        {
            var sql = $"SELECT count(*)::int AS \"Value\" FROM \"{c.Schema}\".\"{c.Table}\" WHERE \"{c.Column}\"::text ILIKE @name";
            var n = await data.Database.SqlQueryRaw<int>(sql, new Npgsql.NpgsqlParameter("name", "%gone@" + Domain + "%")).SingleAsync();
            if (n > 0)
            {
                left.Add($"{c.Schema}.{c.Table}.{c.Column} holds the name ({n})");
            }
        }

        left.Should().BeEmpty("a purged person leaves no row pointing at them (docs/00 D27)");
        (await data.Outbox.IgnoreQueryFilters().Where(o => o.SubjectId == userId).Select(o => o.EventType).ToListAsync()).Should().Contain("user.deleted");
        var logs = await data.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.TenantId == tenant && l.UserId == null).ToListAsync();
        logs.Should().HaveCountGreaterThanOrEqualTo(2, "sign-in statistics stay");
        logs.Should().OnlyContain(l => l.Ip == null && l.UserAgent == null && l.UpnAttemptedHash.Length == 0 || l.UserId == null);
        (await data.Users.IgnoreQueryFilters().AnyAsync(u => u.UserPrincipalName == "gone@" + Domain)).Should().BeFalse();
    }

    private sealed record ColumnRef(string Schema, string Table, string Column);

    [Fact]
    public async Task Export_covers_identity_provider_links_and_assigned_applications()
    {
        const string domain = "export12.test";
        Guid tenant;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("Export Test", "export12-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, domain, true, true, Actor.System, default);
            tenant = t.Id;
            var user = await w.CreateUserAsync(t.Id, new NewUser("me@" + domain, "Export Me", Password: StackFixture.UserPassword), Actor.System, default);
            var provider = await w.SaveIdentityProviderAsync(t.Id, null, "Export IdP", IdentityProviderType.Saml, "{}", "{}", false, false, true, Actor.System, default);
            await w.LinkFederatedIdentityAsync(t.Id, provider.Id, "subject-export", user.Id, Actor.System, default);
            var app = await w.SaveSamlApplicationAsync(t.Id, null, "Export app", "https://export.example", "https://export.example/acs", SamlNameIdFormat.Email, "[]",
                true, true, Actor.System, default);
            await w.AssignAppAsync(t.Id, app.Id, user.Id, null, Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync("me@" + domain);
        var (status, body) = await stack.ApiAsync(cookie, HttpMethod.Get, "/me/v1/export");
        status.Should().Be(HttpStatusCode.OK, body.ToString());
        var data = body;
        data.GetProperty("identityProviderLinks")[0].GetProperty("subject").GetString().Should().Be("subject-export");
        data.GetProperty("assignedApplications")[0].GetProperty("application").GetString().Should().Be("Export app");
        _ = tenant;
    }

    /// <summary>Counts creations; slow enough that two runs overlap.</summary>
    private sealed class SlowScimApp : HttpMessageHandler
    {
        public ConcurrentBag<string> Created { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(300, cancellationToken);
            if (request.Method == HttpMethod.Get)
            {
                return Json(HttpStatusCode.OK, new JsonObject { ["totalResults"] = 0, ["Resources"] = new JsonArray() });
            }

            var id = Guid.NewGuid().ToString("N");
            Created.Add(id);
            return Json(HttpStatusCode.Created, new JsonObject { ["id"] = id });
        }

        private static HttpResponseMessage Json(HttpStatusCode s, JsonNode b) => new(s) { Content = new StringContent(b.ToJsonString(), Encoding.UTF8, "application/scim+json") };
    }

    [Fact]
    public async Task Two_nodes_pushing_the_same_application_at_once_create_each_person_once()
    {
        const string domain = "push12.test";
        Guid provisioning;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            var t = await w.CreateTenantAsync("Push Test", "push12-test", TenantType.Customer, "en", "UTC", Actor.System, default);
            await w.AddDomainAsync(t.Id, domain, true, true, Actor.System, default);
            var user = await w.CreateUserAsync(t.Id, new NewUser("one@" + domain, "One Person", Password: StackFixture.UserPassword), Actor.System, default);
            var app = await w.SaveSamlApplicationAsync(t.Id, null, "Push app", "https://push.example", "https://push.example/acs", SamlNameIdFormat.Email, "[]", true,
                true, Actor.System, default);
            await w.AssignAppAsync(t.Id, app.Id, user.Id, null, Actor.System, default);
            var token = scope.ServiceProvider.GetRequiredService<MasterKey>().Encrypt(OutboundScim.Purpose, Encoding.UTF8.GetBytes("push-token"));
            provisioning = (await w.SaveOutboundProvisioningAsync(t.Id, app.Id, "https://push.example/scim", token, true, Actor.System, default)).Id;
        }

        var target = new SlowScimApp();
        stack.OutboundTarget = target;
        try
        {
            var push = stack.Web.Services.GetRequiredService<OutboundScim>();
            using var gate = new Barrier(2);
            var runs = Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
            {
                gate.SignalAndWait();
                return await push.RunAsync(provisioning, default);
            })).ToArray();
            var reports = await Task.WhenAll(runs);
            target.Created.Should().ContainSingle("one run at a time per application, whatever the number of nodes");
            reports.Sum(r => r.Created).Should().Be(1);
        }
        finally
        {
            stack.OutboundTarget = null;
        }
    }
}
