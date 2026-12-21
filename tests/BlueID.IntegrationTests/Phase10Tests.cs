using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.IntegrationTests;

/// <summary>Phase 10 (docs/06 P10): SCIM 2.0 server, Connect agent requests, pass-through authentication.</summary>
[Collection(StackCollection.Name)]
public sealed partial class Phase10Tests(StackFixture stack)
{
    private const string Domain = "scim.test";
    private const string Admin = "owner@scim.test";
    private static readonly SemaphoreSlim Lock = new(1, 1);
    private static readonly RSA AgentKey = RSA.Create(2048);
    private static Guid _tenant;
    private static string _token = "";
    private static Guid _agent;

    private async Task<Guid> TenantAsync()
    {
        await Lock.WaitAsync();
        try
        {
            if (_tenant != Guid.Empty)
            {
                return _tenant;
            }

            await using (var scope = stack.WebScope())
            {
                var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                var t = await w.CreateTenantAsync("SCIM Test", "scim-test", TenantType.Customer, "en", "UTC", Actor.System, default);
                await w.AddDomainAsync(t.Id, Domain, true, true, Actor.System, default);
                var admin = await w.CreateUserAsync(t.Id, new NewUser(Admin, "Tenant Owner", Password: StackFixture.UserPassword), Actor.System, default);
                await w.AssignAdminRoleAsync(t.Id, admin.Id, AdminRoles.GlobalAdmin, Actor.System, default);
                await w.CreateUserAsync(t.Id, new NewUser("local.person@" + Domain, "Local Person", Password: StackFixture.UserPassword), Actor.System, default);
                _tenant = t.Id;
            }

            var cookie = await stack.CookieOfAsync(Admin);
            var (s1, token) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/provisioning/clients", new { name = "Entra ID", kind = "token" });
            s1.Should().Be(HttpStatusCode.OK, token.ToString());
            _token = token.GetProperty("data").GetProperty("token").GetString()!;
            _token.Should().StartWith("bidp_");
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(AgentKey.ExportParameters(false)));
            var (s2, agent) = await stack.ApiAsync(cookie, HttpMethod.Post, "/admin/v1/provisioning/clients",
                new { name = "Connect HQ", kind = "agent", passThrough = true, publicKeyJwk = new { kty = "RSA", n = jwk.N, e = jwk.E } });
            s2.Should().Be(HttpStatusCode.OK, agent.ToString());
            _agent = agent.GetProperty("data").GetProperty("client").GetProperty("id").GetGuid();
            return _tenant;
        }
        finally
        {
            Lock.Release();
        }
    }

    private static string Base => $"/scim/v2/{_tenant}";

    private async Task<(HttpStatusCode Status, JsonElement Body, HttpResponseMessage Raw)> ScimAsync(HttpMethod method, string path, object? body = null,
        string? token = null, (string Name, string Value)[]? headers = null)
    {
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token ?? _token);
        foreach (var (name, value) in headers ?? [])
        {
            req.Headers.TryAddWithoutValidation(name, value);
        }
        if (body is not null)
        {
            req.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/scim+json");
        }

        var res = await c.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        return (res.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone(), res);
    }

    /// <summary>A Connect agent request: JWT signed by the agent key, bound to method, path and body.</summary>
    private async Task<(HttpStatusCode Status, string Body)> AgentAsync(HttpMethod method, string path, string? body = null, Func<Dictionary<string, object>, string>? tamper = null,
        string area = "scim/v2", string? reuseJwt = null, Guid? tenant = null)
    {
        var t = tenant ?? _tenant;
        var bytes = Encoding.UTF8.GetBytes(body ?? "");
        var claims = new Dictionary<string, object>
        {
            ["iss"] = _agent.ToString(), ["sub"] = _agent.ToString(), ["aud"] = $"http://id.test/{area}/{t}", ["htm"] = method.Method, ["htu"] = path,
            ["bh"] = Base64UrlEncoder.Encode(SHA256.HashData(bytes)), ["jti"] = Guid.NewGuid().ToString(),
        };
        var jwt = reuseJwt ?? (tamper is not null ? tamper(claims) : Sign(claims));
        using var c = stack.Api.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
        if (body is not null)
        {
            req.Content = new ByteArrayContent(bytes);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/scim+json");
        }

        var res = await c.SendAsync(req);
        LastJwt = jwt;
        return (res.StatusCode, await res.Content.ReadAsStringAsync());
    }

    private string LastJwt { get; set; } = "";

    private List<string> LoopErrors { get; } = [];

    private static string Sign(Dictionary<string, object> claims, RSA? key = null) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
    {
        Claims = claims,
        Expires = DateTime.UtcNow.AddMinutes(2),
        IssuedAt = DateTime.UtcNow,
        SigningCredentials = new SigningCredentials(new RsaSecurityKey(key ?? AgentKey) { KeyId = claims["iss"].ToString() }, SecurityAlgorithms.RsaSha256),
    });

    private static object NewUser(string userName, string externalId, bool active = true) => new Dictionary<string, object>
    {
        ["schemas"] = new[] { "urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User" },
        ["userName"] = userName,
        ["externalId"] = externalId,
        ["active"] = active,
        ["name"] = new { givenName = "Linh", familyName = "Vo" },
        ["displayName"] = "Linh Vo",
        ["title"] = "Engineer",
        ["emails"] = new[] { new { value = userName, type = "work", primary = true } },
        ["phoneNumbers"] = new[] { new { value = "+84 90 000 0000", type = "mobile" } },
        ["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"] = new { employeeNumber = "E-77", department = "R&D" },
    };

    [Fact]
    public async Task Discovery_endpoints_answer_only_a_provisioning_client_of_the_tenant()
    {
        await TenantAsync();
        var (ok, cfg, _) = await ScimAsync(HttpMethod.Get, Base + "/ServiceProviderConfig");
        ok.Should().Be(HttpStatusCode.OK);
        cfg.GetProperty("patch").GetProperty("supported").GetBoolean().Should().BeTrue();
        (await ScimAsync(HttpMethod.Get, Base + "/Schemas")).Body.GetProperty("totalResults").GetInt32().Should().Be(4, "core User, enterprise, HR (1.42), Group");
        (await ScimAsync(HttpMethod.Get, Base + "/ResourceTypes/User")).Body.GetProperty("endpoint").GetString().Should().Be("/Users");

        (await ScimAsync(HttpMethod.Get, Base + "/Users", token: "bidp_wrong")).Status.Should().Be(HttpStatusCode.Unauthorized);
        var (other, err, raw) = await ScimAsync(HttpMethod.Get, $"/scim/v2/{Guid.NewGuid()}/Users");
        other.Should().Be(HttpStatusCode.Unauthorized, "a token works for its own tenant only");
        raw.Content.Headers.ContentType!.MediaType.Should().Be("application/scim+json");
        err.GetProperty("schemas")[0].GetString().Should().Be("urn:ietf:params:scim:api:messages:2.0:Error");
        // A token is no agent signature.
        (await AgentAsync(HttpMethod.Get, $"/agent/v1/{_tenant}/pass-through/next?wait=0", tamper: _ => _token, area: "agent/v1")).Status
            .Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task An_idp_creates_finds_patches_replaces_and_deletes_a_user_the_way_entra_does()
    {
        await TenantAsync();
        var upn = "linh.vo@" + Domain;
        (await ScimAsync(HttpMethod.Get, Base + "/Users?filter=" + Uri.EscapeDataString($"userName eq \"{upn}\""))).Body.GetProperty("totalResults").GetInt32()
            .Should().Be(0);
        var (created, user, raw) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser(upn, "aad-0001"));
        created.Should().Be(HttpStatusCode.Created, user.ToString());
        var id = user.GetProperty("id").GetString()!;
        raw.Headers.Location!.ToString().Should().EndWith($"/Users/{id}");
        user.GetProperty("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User").GetProperty("department").GetString().Should().Be("R&D");
        user.GetProperty("phoneNumbers")[0].GetProperty("value").GetString().Should().Be("+84 90 000 0000");
        (await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser(upn, "aad-0002"))).Status.Should().Be(HttpStatusCode.Conflict);

        var found = (await ScimAsync(HttpMethod.Get, Base + "/Users?filter=" + Uri.EscapeDataString("externalId eq \"aad-0001\" and active eq true"))).Body;
        found.GetProperty("Resources")[0].GetProperty("id").GetString().Should().Be(id);

        // Entra's PATCH: capitalised op names, booleans as strings, value paths, the enterprise URN as a path.
        var patch = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new object[]
            {
                new { op = "Replace", path = "active", value = "False" },
                new { op = "Replace", path = "name.givenName", value = "Thùy Linh" },
                new { op = "Add", path = "phoneNumbers[type eq \"work\"].value", value = "+84 28 1234 5678" },
                new { op = "Replace", path = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", value = "Platform" },
                new { op = "Replace", value = new Dictionary<string, object> { ["displayName"] = "Võ Thùy Linh", ["title"] = "Lead" } },
            },
        };
        var (patched, after, _) = await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}", patch);
        patched.Should().Be(HttpStatusCode.OK, after.ToString());
        after.GetProperty("active").GetBoolean().Should().BeFalse();
        after.GetProperty("name").GetProperty("givenName").GetString().Should().Be("Thùy Linh");
        after.GetProperty("displayName").GetString().Should().Be("Võ Thùy Linh");
        after.GetProperty("title").GetString().Should().Be("Lead");
        after.GetProperty("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User").GetProperty("department").GetString().Should().Be("Platform");
        after.GetProperty("phoneNumbers").EnumerateArray().Select(p => p.GetProperty("value").GetString()).Should().Contain("+84 28 1234 5678");

        await using (var scope = stack.WebScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
            var row = await db.Users.IgnoreQueryFilters().AsNoTracking().SingleAsync(u => u.Id == Guid.Parse(id));
            row.Source.Should().Be(UserSource.Scim);
            row.Status.Should().Be(UserStatus.Disabled);
            row.ExternalId.Should().Be("aad-0001");
            // docs/05 7.2: a person disabled by a provisioning source is user.disabled with reason "sync".
            var disabled = await db.Outbox.IgnoreQueryFilters().AsNoTracking().Where(o => o.SubjectId == row.Id && o.EventType == "user.disabled").SingleAsync();
            System.Text.Json.JsonDocument.Parse(disabled.Payload).RootElement.GetProperty("reason").GetString().Should().Be("sync");
        }

        // PUT replaces: what is left out is cleared; renaming follows userName.
        var renamed = "linh.vo2@" + Domain;
        var (replaced, put, _) = await ScimAsync(HttpMethod.Put, $"{Base}/Users/{id}", new { schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" },
            userName = renamed, externalId = "aad-0001", active = true, displayName = "Linh Vo" });
        replaced.Should().Be(HttpStatusCode.OK, put.ToString());
        put.GetProperty("userName").GetString().Should().Be(renamed);
        put.GetProperty("active").GetBoolean().Should().BeTrue();
        put.TryGetProperty("title", out _).Should().BeFalse();

        (await ScimAsync(HttpMethod.Delete, $"{Base}/Users/{id}")).Status.Should().Be(HttpStatusCode.NoContent);
        (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}")).Status.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task A_client_sees_only_what_it_provisioned_and_bad_requests_get_scim_errors()
    {
        var tenant = await TenantAsync();
        Guid local;
        await using (var scope = stack.WebScope())
        {
            local = (await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters()
                .SingleAsync(u => u.TenantId == tenant && u.UserPrincipalName == "local.person@" + Domain)).Id;
        }

        (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{local}")).Status.Should().Be(HttpStatusCode.NotFound);
        (await ScimAsync(HttpMethod.Get, Base + "/Users?filter=" + Uri.EscapeDataString("userName sw \"local\""))).Body.GetProperty("totalResults").GetInt32().Should().Be(0);
        var (taken, error, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser("local.person@" + Domain, "aad-local"));
        taken.Should().Be(HttpStatusCode.Conflict);
        error.GetProperty("scimType").GetString().Should().Be("uniqueness");
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{local}", new { Operations = new[] { new { op = "replace", path = "active", value = false } } })).Status
            .Should().Be(HttpStatusCode.NotFound, "a local person cannot be switched off by an IdP");

        var (bad, badFilter, _) = await ScimAsync(HttpMethod.Get, Base + "/Users?filter=" + Uri.EscapeDataString("userName eq"));
        bad.Should().Be(HttpStatusCode.BadRequest);
        badFilter.GetProperty("scimType").GetString().Should().Be("invalidFilter");
        (await ScimAsync(HttpMethod.Get, Base + "/Users?filter=" + Uri.EscapeDataString("password eq \"x\""))).Body.GetProperty("scimType").GetString()
            .Should().Be("invalidFilter");
        (await ScimAsync(HttpMethod.Post, Base + "/Users", "{not json")).Body.GetProperty("scimType").GetString().Should().Be("invalidSyntax");
        (await ScimAsync(HttpMethod.Post, Base + "/Users", new { userName = "x@unverified.example" })).Status.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Groups_with_members_are_created_patched_filtered_and_listed_without_members()
    {
        await TenantAsync();
        var ids = new List<string>();
        for (var i = 0; i < 3; i++)
        {
            var (s, u, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser($"member{i}@{Domain}", $"aad-m{i}"));
            s.Should().Be(HttpStatusCode.Created, u.ToString());
            ids.Add(u.GetProperty("id").GetString()!);
        }

        var (created, group, _) = await ScimAsync(HttpMethod.Post, Base + "/Groups", new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }, displayName = "Platform team", externalId = "aad-g1",
            members = new[] { new { value = ids[0] }, new { value = ids[1] } },
        });
        created.Should().Be(HttpStatusCode.Created, group.ToString());
        var gid = group.GetProperty("id").GetString()!;
        group.GetProperty("members").GetArrayLength().Should().Be(2);

        var patch = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new object[]
            {
                new { op = "Add", path = "members", value = new[] { new { value = ids[2] }, new { value = ids[0] } } },
                new { op = "Remove", path = $"members[value eq \"{ids[1]}\"]" },
                new { op = "Replace", path = "displayName", value = "Platform squad" },
            },
        };
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Groups/{gid}", patch)).Status.Should().Be(HttpStatusCode.NoContent);
        var (_, now, _) = await ScimAsync(HttpMethod.Get, $"{Base}/Groups/{gid}");
        now.GetProperty("displayName").GetString().Should().Be("Platform squad");
        now.GetProperty("members").EnumerateArray().Select(m => m.GetProperty("value").GetString()).Should().BeEquivalentTo([ids[0], ids[2]]);

        var byMember = (await ScimAsync(HttpMethod.Get, Base + "/Groups?excludedAttributes=members&filter=" +
            Uri.EscapeDataString($"displayName eq \"Platform squad\" and members[value eq \"{ids[2]}\"]"))).Body;
        byMember.GetProperty("totalResults").GetInt32().Should().Be(1);
        byMember.GetProperty("Resources")[0].TryGetProperty("members", out _).Should().BeFalse();
        (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{ids[2]}")).Body.GetProperty("groups")[0].GetProperty("display").GetString().Should().Be("Platform squad");

        // Entra removes members with a value list; an unknown member is an error, not silently dropped.
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Groups/{gid}", new { Operations = new object[] { new { op = "Remove", path = "members", value = new[] { new { value = ids[0] } } } } }))
            .Status.Should().Be(HttpStatusCode.NoContent);
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Groups/{gid}", new { Operations = new object[] { new { op = "Add", path = "members", value = new[] { new { value = Guid.NewGuid().ToString() } } } } }))
            .Status.Should().Be(HttpStatusCode.BadRequest);
        (await ScimAsync(HttpMethod.Get, $"{Base}/Groups/{gid}")).Body.GetProperty("members").GetArrayLength().Should().Be(1);
        (await ScimAsync(HttpMethod.Delete, $"{Base}/Groups/{gid}")).Status.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task What_the_independent_scim_client_found_stays_fixed()
    {
        await TenantAsync();
        var (_, user, _) = await ScimAsync(HttpMethod.Post, Base + "/Users", NewUser("found.by.tester@" + Domain, "aad-tester"));
        var id = user.GetProperty("id").GetString()!;
        const string ext = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

        // BUG-034: the extension URN itself as a PATCH path.
        var (s1, patched, _) = await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}", new
        {
            Operations = new object[] { new { op = "replace", path = ext, value = new { department = "Ops", employeeNumber = "E-9" } } },
        });
        s1.Should().Be(HttpStatusCode.OK, patched.ToString());
        patched.GetProperty(ext).GetProperty("department").GetString().Should().Be("Ops");

        // BUG-035: a value BlueID cannot keep is refused, not silently dropped.
        var (s2, bad, _) = await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}", new { Operations = new object[] { new { op = "replace", path = "timezone", value = "Mars/Olympus" } } });
        s2.Should().Be(HttpStatusCode.BadRequest);
        bad.GetProperty("scimType").GetString().Should().Be("invalidValue");
        (await ScimAsync(HttpMethod.Patch, $"{Base}/Users/{id}", new { Operations = new object[] { new { op = "remove", path = "userName" } } })).Body
            .GetProperty("scimType").GetString().Should().Be("mutability");

        // Sub-attribute projection, POST .search, read-only discovery, unknown paths.
        var only = (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}?attributes={Uri.EscapeDataString(ext + ":department")}")).Body;
        only.GetProperty(ext).EnumerateObject().Select(p => p.Name).Should().Equal("department");
        only.TryGetProperty("userName", out _).Should().BeFalse();
        var without = (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{id}?excludedAttributes={Uri.EscapeDataString(ext + ":department")}")).Body;
        without.GetProperty(ext).TryGetProperty("department", out _).Should().BeFalse();
        without.GetProperty(ext).GetProperty("employeeNumber").GetString().Should().Be("E-9");
        var (s3, found, _) = await ScimAsync(HttpMethod.Post, Base + "/Users/.search", new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:SearchRequest" }, filter = "externalId eq \"aad-tester\"", attributes = new[] { "userName" },
        });
        s3.Should().Be(HttpStatusCode.OK);
        found.GetProperty("Resources")[0].GetProperty("userName").GetString().Should().Be("found.by.tester@" + Domain);
        (await ScimAsync(HttpMethod.Post, Base + "/.search", new { filter = "externalId eq \"aad-tester\"" })).Body.GetProperty("totalResults").GetInt32().Should().Be(1);
        var (s4, _, raw) = await ScimAsync(HttpMethod.Delete, Base + "/Schemas");
        s4.Should().Be(HttpStatusCode.MethodNotAllowed);
        raw.Content.Headers.ContentType!.MediaType.Should().Be("application/scim+json");
        (await ScimAsync(HttpMethod.Get, Base + "/Nothing/Here")).Body.GetProperty("status").GetString().Should().Be("404");
    }

    [Fact]
    public async Task Agent_requests_are_signed_bound_to_their_body_and_used_once()
    {
        await TenantAsync();
        var body = JsonSerializer.Serialize(NewUser("agent.user@" + Domain, "entryUUID-1"));
        var (created, text) = await AgentAsync(HttpMethod.Post, Base + "/Users", body);
        created.Should().Be(HttpStatusCode.Created, text);
        var first = LastJwt;
        (await AgentAsync(HttpMethod.Post, Base + "/Users", body, reuseJwt: first)).Status.Should().Be(HttpStatusCode.Unauthorized, "jti is used once");

        // The same signature over another body, path or method is refused.
        var other = JsonSerializer.Serialize(NewUser("evil@" + Domain, "x"));
        (await AgentAsync(HttpMethod.Post, Base + "/Users", other, tamper: c =>
        {
            c["bh"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(body)));
            return Sign(c);
        })).Status.Should().Be(HttpStatusCode.Unauthorized);
        (await AgentAsync(HttpMethod.Get, Base + "/Users", tamper: c =>
        {
            c["htu"] = Base + "/Groups";
            return Sign(c);
        })).Status.Should().Be(HttpStatusCode.Unauthorized);
        using var stranger = RSA.Create(2048);
        (await AgentAsync(HttpMethod.Get, Base + "/Users", tamper: c => Sign(c, stranger))).Status.Should().Be(HttpStatusCode.Unauthorized);

        await using var scope = stack.WebScope();
        var row = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().Users.IgnoreQueryFilters().AsNoTracking()
            .SingleAsync(u => u.UserPrincipalName == "agent.user@" + Domain);
        row.Source.Should().Be(UserSource.LdapSync, "an agent provisions LDAP_SYNC people");
        (await ScimAsync(HttpMethod.Get, $"{Base}/Users/{row.Id}")).Status.Should().Be(HttpStatusCode.NotFound, "the IdP token does not see the agent's people");
    }

    /// <summary>The test plays the agent: long-polls, decrypts the JWE with its key, checks the password, answers.</summary>
    private async Task AgentLoopAsync(string correctPassword, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            var (status, text) = await AgentAsync(HttpMethod.Get, $"/agent/v1/{_tenant}/pass-through/next?wait=1", area: "agent/v1");
            if (status != HttpStatusCode.OK)
            {
                if (status != HttpStatusCode.NoContent)
                {
                    LoopErrors.Add($"{(int)status} {text}");
                }

                continue;
            }

            using var task = JsonDocument.Parse(text);
            var id = task.RootElement.GetProperty("id").GetString()!;
            var jwe = task.RootElement.GetProperty("jwe").GetString()!;
            var plain = new JsonWebTokenHandler().DecryptToken(new JsonWebToken(jwe), new TokenValidationParameters { TokenDecryptionKey = new RsaSecurityKey(AgentKey) });
            using var payload = JsonDocument.Parse(plain);
            payload.RootElement.GetProperty("rid").GetString().Should().Be(id);
            var answer = payload.RootElement.GetProperty("pwd").GetString() == correctPassword ? "valid" : "invalid";
            (await AgentAsync(HttpMethod.Post, $"/agent/v1/{_tenant}/pass-through/{id}", JsonSerializer.Serialize(new { result = answer }), area: "agent/v1"))
                .Status.Should().Be(HttpStatusCode.NoContent);
        }
    }

    [Fact]
    public async Task Pass_through_asks_the_agent_and_never_keeps_the_password()
    {
        await TenantAsync();
        var upn = "ldap.person@" + Domain;
        (await AgentAsync(HttpMethod.Post, Base + "/Users", JsonSerializer.Serialize(NewUser(upn, "entryUUID-pt")))).Status.Should().Be(HttpStatusCode.Created);
        const string adPassword = "Directory-Side-Pass-9";
        using var stop = new CancellationTokenSource();
        // One poll first so the agent counts as online.
        await AgentAsync(HttpMethod.Get, $"/agent/v1/{_tenant}/pass-through/next?wait=0", area: "agent/v1");
        var loop = Task.Run(() => AgentLoopAsync(adPassword, stop.Token));
        try
        {
            (await stack.SignInAsync(upn, adPassword)).Cookie.Should().NotBeNull("the agent said valid; agent errors: " + string.Join(" | ", LoopErrors.Take(3)));
            (await stack.SignInAsync(upn, "Not-The-Right-One-7")).Cookie.Should().BeNull("the agent said invalid");
        }
        finally
        {
            await stop.CancelAsync();
            await loop;
        }

        await using var scope = stack.WebScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        var rows = await db.PassThroughRequests.IgnoreQueryFilters().AsNoTracking().Where(r => r.TenantId == _tenant).ToListAsync();
        rows.Should().Contain(r => r.State == PassThroughState.Valid).And.Contain(r => r.State == PassThroughState.Invalid);
        rows.Should().OnlyContain(r => r.Ciphertext == null, "the ciphertext is erased when the agent claims it");

        // Agent offline (silent for longer than the online window): the sign-in fails, there is no stored password to fall back on.
        await db.ProvisioningClients.IgnoreQueryFilters().Where(c => c.Id == _agent)
            .ExecuteUpdateAsync(c => c.SetProperty(x => x.LastUsedAt, DateTimeOffset.UtcNow.AddMinutes(-10)));
        (await stack.SignInAsync(upn, adPassword)).Cookie.Should().BeNull();
        var log = await db.SignInLogs.IgnoreQueryFilters().AsNoTracking().Where(l => l.TenantId == _tenant).OrderByDescending(l => l.Id).FirstAsync();
        log.FailureCode.Should().Be("pass_through_unavailable", "without an agent the password cannot be checked");
    }
}
