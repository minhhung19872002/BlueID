using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Application.Directory;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using AdminRoles = BlueID.Application.Security.AdminRoles;

namespace BlueID.IntegrationTests;

/// <summary>
/// docs/00 D143: two organisations with one object of every kind each. The administrator of one calls every operation of the published admin API that
/// takes an id with the ids of the other one, in the path and in the body. Afterwards the other organisation's rows are what they were, no answer
/// showed them, and no row of the caller's organisation points at them. New endpoints are covered by themselves (the list is docs/openapi).
/// </summary>
[Collection(StackCollection.Name)]
public sealed class TenantIsolationSweepTests(StackFixture stack)
{
    /// <summary>Written by the server on its own, for either organisation, at any moment.</summary>
    private static readonly string[] Moving = ["events.", "auth.sessions", "auth.session_clients", "auth.logout_deliveries", "audit.", "directory.change_log", "mail_", "sign_in_logs", "log_stream"];

    /// <summary>What the id in the path names: the longest prefix counts. An operation without an entry fails the test, so a new kind of object is added here (and to Seeds).</summary>
    private static readonly Dictionary<string, string> Kinds = new()
    {
        ["access-packages"] = "policy.access_packages", ["access-packages/assignments"] = "policy.access_package_assignments", ["access-reviews"] = "policy.access_reviews",
        ["access/authentication-strengths"] = "policy.authentication_strengths", ["access/locations"] = "policy.named_locations", ["access/policies"] = "policy.access_policies",
        ["access/risky-users"] = "directory.users", ["access/terms"] = "policy.terms_of_use", ["admin-role-assignments"] = "policy.admin_role_assignments",
        ["admin-role-eligibilities"] = "policy.admin_role_eligibilities", ["app-collections"] = "apps.app_collections", ["applications"] = "apps.applications",
        ["applications/blocked"] = "apps.blocked_applications", ["branding/themes"] = "tenant.themes", ["certificate-authorities"] = "directory.certificate_authorities",
        ["consent-requests"] = "apps.consent_requests", ["consents"] = "apps.consents", ["domains"] = "tenant.domains", ["enterprise-apps"] = "apps.saml_applications",
        ["enterprise-apps/assignments"] = "apps.assignments", ["enterprise-apps/oidc"] = "apps.applications", ["extension-attributes"] = "directory.extension_attributes",
        ["federation/domains"] = "tenant.domains", ["federation/providers"] = "federation.identity_providers", ["groups"] = "directory.groups", ["guests"] = "directory.users",
        ["license-requests"] = "tenant.license_requests", ["lifecycle-workflows"] = "directory.lifecycle_workflows", ["log-streams"] = "policy.log_streams",
        ["customers"] = "tenant.partner_relationships", ["customers/invitations"] = "tenant.partner_relationships", ["partners"] = "tenant.partner_relationships",
        ["org-units"] = "directory.org_units", ["platform"] = "", ["policies/cross-tenant"] = "", ["policies/support-access"] = "auth.support_requests",
        ["provisioning/clients"] = "provisioning.clients", ["role-activation-requests"] = "policy.role_activation_requests",
        ["security-attributes"] = "directory.extension_attributes", ["users"] = "directory.users",
    };

    private sealed record Org(Guid Id, string Domain, string Cookie, Dictionary<string, Guid> Refs);

    private sealed record Operation(HttpMethod Method, string Path, string[] IdParameters, JsonNode? Body);

    [Fact]
    public async Task No_admin_operation_reaches_another_organisation()
    {
        var (mine, other) = (await OrgAsync("mine"), await OrgAsync("other"));
        var (theirs, ours) = (await IdsAsync(other.Id), await IdsAsync(mine.Id));
        var before = await FingerprintAsync(other.Id);
        var operations = Operations();
        operations.Count.Should().BeGreaterThan(150);

        var found = new List<string>();
        var sent = new List<string>();
        async Task CallAsync(Operation op, string path, JsonNode? body, bool foreignPath)
        {
            var (status, answer) = await stack.ApiAsync(mine.Cookie, op.Method, path, body);
            lock (sent)
            {
                if (foreignPath)
                {
                    sent.Add($"{(int)status} {op.Method} {op.Path}");
                }

                if ((int)status >= 500 || status == HttpStatusCode.Unauthorized)
                {
                    found.Add($"{(int)status} {op.Method} {path}: {answer}");
                }

                // The caller sent the ids; what it could not know are the names and addresses of the other side.
                if (answer.ValueKind != JsonValueKind.Undefined && answer.ToString().Contains(other.Domain, StringComparison.OrdinalIgnoreCase))
                {
                    found.Add($"{(int)status} {op.Method} {path} shows the other organisation: {answer}");
                }

                if (foreignPath && (int)status < 300 && op.Method == HttpMethod.Get && HasContent(answer))
                {
                    found.Add($"{(int)status} {op.Method} {path} answers: {answer}");
                }
            }
        }

        // 0. Lists without an id: a query that lost its tenant filter shows everybody's rows (BUG-217).
        var foreign = theirs.Values.SelectMany(x => x).Append(other.Id).Select(x => x.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        await Parallel.ForEachAsync(operations.Where(o => o.Method == HttpMethod.Get && o.IdParameters.Length == 0), new ParallelOptions { MaxDegreeOfParallelism = 6 }, async (op, _) =>
        {
            // Read as text: some of them are files (CSV).
            using var http = stack.Api.CreateClient(new() { AllowAutoRedirect = false, HandleCookies = false });
            using var request = new HttpRequestMessage(HttpMethod.Get, op.Path);
            request.Headers.Add("Cookie", mine.Cookie);
            using var response = await http.SendAsync(request, CancellationToken.None);
            var shown = await response.Content.ReadAsStringAsync(CancellationToken.None);
            lock (sent)
            {
                found.AddRange(foreign.Where(id => shown.Contains(id, StringComparison.OrdinalIgnoreCase)).Take(3).Select(id => $"GET {op.Path} shows {id} of the other organisation"));
                if ((int)response.StatusCode is >= 500 or 401 || shown.Contains(other.Domain, StringComparison.OrdinalIgnoreCase))
                {
                    found.Add($"{(int)response.StatusCode} GET {op.Path}: {shown}");
                }
            }
        });

        // 1. Their id in the path (a second id is theirs too). 2. Our object in the path, theirs in the body or as the second id.
        await Parallel.ForEachAsync(operations.Where(o => o.IdParameters.Length > 0), new ParallelOptions { MaxDegreeOfParallelism = 6 }, async (op, _) =>
        {
            var kind = KindOf(op.Path);
            // Only the id in the path is theirs, everything else would be accepted: the answer is about that id.
            var valid = ValidBody(op, mine) ?? Body(op, mine);
            foreach (var id in kind.Length == 0 ? [other.Id] : theirs[kind])
            {
                await CallAsync(op, Fill(op, id, other), valid, true);
            }

            if (kind.Length > 0 && (op.IdParameters.Length > 1 || HasIds(op.Body)))
            {
                await CallAsync(op, Fill(op, ours[kind][0], other), ValidBody(op, other) ?? Body(op, other), false);
            }
        });

        // 3. Creating: with their objects in the body, and "saving" over each of their ids.
        foreach (var (method, path, body) in Seeds(other.Refs, "Copy " + Guid.NewGuid().ToString("N")[..6], mine.Domain))
        {
            var op = new Operation(method, path, [], null);
            var json = JsonSerializer.SerializeToNode(body)!;
            await CallAsync(op, path, json, false);
            foreach (var id in theirs.GetValueOrDefault(Kinds.GetValueOrDefault(path["/admin/v1/".Length..], ""), []))
            {
                var over = json.DeepClone();
                over["id"] = id;
                await CallAsync(op, path, over, false);
            }
        }

        using var together = new FluentAssertions.Execution.AssertionScope();
        string.Join('\n', found.Select(f => f.Length > 500 ? f[..500] : f)).Should().BeEmpty();
        var after = await FingerprintAsync(other.Id);
        after.Where(t => before.GetValueOrDefault(t.Key) != t.Value).Select(t => t.Key).Concat(before.Keys.Except(after.Keys))
            .Should().BeEmpty("no row of the other organisation may change");
        (await PointingAtAsync(mine.Id, theirs.Values.SelectMany(x => x).ToList())).Should().BeEmpty("no row of the caller's organisation may point at the other one");
        (await stack.ApiAsync(mine.Cookie, HttpMethod.Get, "/admin/v1/users?top=1")).Status.Should().Be(HttpStatusCode.OK, "the caller stayed an administrator throughout");

        // An operation that stopped at the body proves nothing.
        var shallow = sent.Select(s => s.Split(' ', 2)).GroupBy(s => s[1]).Where(g => g.All(s => s[0] == "400")).Select(g => g.Key).Order().ToList();
        string.Join('\n', shallow).Should().BeEmpty("a body the sweep cannot build hides whether the id was looked up");
    }

    /// <summary>
    /// The same inside one organisation: a colleague without any role calls every account operation that takes an id with the ids of somebody else's
    /// sessions, devices, sign-in methods, requests, groups and applications.
    /// </summary>
    [Fact]
    public async Task No_account_operation_reaches_a_colleague()
    {
        var org = await OrgAsync("staff");
        var person = org.Refs["userId"];
        var (theirCookie, theirSession) = (await stack.CookieOfAsync("person@" + org.Domain), Guid.Empty);
        await using (var scope = stack.WebScope())
        {
            await scope.ServiceProvider.GetRequiredService<IDirectoryWriter>()
                .CreateUserAsync(org.Id, new NewUser("peer@" + org.Domain, "Peer", Password: StackFixture.UserPassword), Actor.System, default);
        }

        var now = DateTimeOffset.UtcNow;
        var world = new DirectoryWorld(stack);
        var resource = await world.DbAsync(db => db.ApiResources.IgnoreQueryFilters().Select(r => r.Id).FirstAsync());
        var eligibility = await world.DbAsync(db => db.AdminRoleEligibilities.IgnoreQueryFilters().Where(e => e.TenantId == org.Id).Select(e => e.Id).FirstAsync());
        var method = new MfaMethod { TenantId = org.Id, UserId = person, Type = MfaMethodType.EmailOtp, Name = "Mail", Email = "person@" + org.Domain };
        var device = new KnownDevice { TenantId = org.Id, UserId = person, DeviceHash = Guid.NewGuid().ToByteArray(), LastSeenAt = now };
        var password = new AppPassword { TenantId = org.Id, UserId = person, ResourceId = resource, Name = "Old mail", Hash = Guid.NewGuid().ToByteArray() };
        var ownership = new AppOwner { TenantId = org.Id, ApplicationId = org.Refs["applicationId"], UserId = person };
        var certificate = new AppCertificate { TenantId = org.Id, ApplicationId = org.Refs["applicationId"], Thumbprint = "ab", Certificate = "x", NotAfter = now.AddYears(1) };
        var active = new AdminRoleAssignment { TenantId = org.Id, UserId = person, RoleCode = AdminRoles.HelpdeskAdmin, EligibilityId = eligibility, ExpiresAt = now.AddHours(1) };
        var signIn = await world.DbAsync(async db =>
        {
            db.AddRange(method, device, password, ownership, certificate, active);
            await db.AccessPackages.IgnoreQueryFilters().Where(p => p.TenantId == org.Id).ExecuteUpdateAsync(s => s.SetProperty(p => p.Requestable, false));
            await db.SaveChangesAsync();
            theirSession = await db.Sessions.IgnoreQueryFilters().Where(s => s.UserId == person && s.RevokedAt == null).Select(s => s.Id).FirstAsync();
            return await db.SignInLogs.IgnoreQueryFilters().Where(l => l.UserId == person).Select(l => l.Id).FirstAsync();
        });
        var ids = await IdsAsync(org.Id);
        var item = await world.DbAsync(db => db.AccessReviewItems.IgnoreQueryFilters().Where(i => i.TenantId == org.Id).Select(i => i.Id).FirstAsync());
        var join = await world.DbAsync(db => db.GroupJoinRequests.IgnoreQueryFilters().Where(i => i.TenantId == org.Id).Select(i => i.Id).FirstAsync());
        var peer = await stack.CookieOfAsync("peer@" + org.Domain);
        string Target(string path)
        {
            var parts = path["/me/v1/".Length..].Split('/');
            var first = parts[0] switch
            {
                "roles" when parts[1] == "activation-requests" => ids["policy.role_activation_requests"][0],
                "roles" when parts[1] == "activations" => active.Id,
                "roles" => eligibility,
                "access-reviews" => item,
                "access-packages" when parts[1] == "assignments" => ids["policy.access_package_assignments"][0],
                "access-packages" => ids["policy.access_packages"][0],
                "access-package-approvals" => ids["policy.access_package_assignments"][0],
                "sessions" => theirSession,
                "security" => method.Id,
                "organizations" => org.Id,
                "apps" => ids["apps.consents"][0],
                "groups" => org.Refs["groupId"],
                "devices" => device.Id,
                "app-passwords" => password.Id,
                "owned-applications" => org.Refs["applicationId"],
                "sign-ins" => (object)signIn,
                _ => throw new InvalidOperationException("whose id is it in " + path),
            };
            var second = new Dictionary<string, Guid> { ["{requestId}"] = join, ["{userId}"] = person, ["{certificateId}"] = certificate.Id };
            return "/me/v1/" + string.Join('/', parts.Select((p, i) => !p.StartsWith('{') ? p : parts.Take(i).Any(x => x.StartsWith('{')) ? second[p].ToString() : first.ToString()));
        }

        var before = await FingerprintAsync(org.Id);
        var found = new List<string>();
        var operations = Operations("me-v1.json").Where(o => o.Path.Contains('{')).ToList();
        operations.Count.Should().BeGreaterThan(30);
        foreach (var op in operations)
        {
            var body = op.Path switch
            {
                "/me/v1/access-reviews/items/{itemId}/decision" => JsonSerializer.SerializeToNode(new { decision = "DENY", justification = "x" }),
                "/me/v1/groups/{id}/members" => JsonSerializer.SerializeToNode(new { userPrincipalName = "peer@" + org.Domain }),
                "/me/v1/groups/{id}/guests" => JsonSerializer.SerializeToNode(new { email = "guest@elsewhere.example" }),
                "/me/v1/owned-applications/{id}/redirect-uris" => JsonSerializer.SerializeToNode(new { redirectUris = new[] { "https://evil.example/cb" }, postLogoutRedirectUris = Array.Empty<string>() }),
                "/me/v1/owned-applications/{id}/home-page" => JsonSerializer.SerializeToNode(new { homePageUrl = "https://evil.example/" }),
                _ => Body(op, org),
            };
            var (status, answer) = await stack.ApiAsync(peer, op.Method, Target(op.Path), body);
            // Two refusals are about the caller: their own organisation cannot be left, a private group cannot be joined by oneself.
            var expected = op.Path switch { "/me/v1/organizations/{tenantId}/leave" => "organization_is_home", "/me/v1/groups/{id}/join" => "group_not_joinable", _ => null };
            if (expected is null ? status is not (HttpStatusCode.NotFound or HttpStatusCode.Forbidden) : answer.GetProperty("errors")[0].GetProperty("code").GetString() != expected)
            {
                found.Add($"{(int)status} {op.Method} {op.Path}: {answer}");
            }
        }

        using var together = new FluentAssertions.Execution.AssertionScope();
        string.Join('\n', found).Should().BeEmpty();
        var after = await FingerprintAsync(org.Id);
        after.Where(t => before.GetValueOrDefault(t.Key) != t.Value).Select(t => t.Key).Should().BeEmpty("nothing of the colleague may change");

        // The ids were the right ones: their owner gets through with them.
        foreach (var (verb, path) in new[] { ("DELETE", $"devices/{device.Id}"), ("DELETE", $"app-passwords/{password.Id}"), ("DELETE", $"apps/{ids["apps.consents"][0]}"), ("DELETE", $"sessions/{theirSession}") })
        {
            var (status, answer) = await stack.ApiAsync(theirCookie, new HttpMethod(verb), "/me/v1/" + path);
            status.Should().Be(HttpStatusCode.OK, path + ": " + answer);
        }
    }

    /// <summary>A product or script with every directory scope of its own organisation, asking for the people and groups of another one by id and by name.</summary>
    [Fact]
    public async Task No_directory_operation_reaches_another_organisation()
    {
        var other = await OrgAsync("dir");
        var world = new DirectoryWorld(stack);
        var token = await world.AppTokenAsync();
        var tenant = await world.TenantAsync();
        var ownGroup = await world.WriterAsync((w, t) => w.CreateGroupAsync(t, new NewGroup("Isolation " + Guid.NewGuid().ToString("N")[..6]), Actor.System, default));
        var before = await FingerprintAsync(other.Id);
        var found = new List<string>();
        var operations = Operations("directory-v1.json").Where(o => o.Path.Contains("{id}")).ToList();
        operations.Count.Should().BeGreaterThanOrEqualTo(22);
        foreach (var op in operations)
        {
            var users = op.Path.Contains("/users/", StringComparison.Ordinal);
            string[] ids = users ? [other.Refs["userId"].ToString(), "person@" + other.Domain] : [other.Refs["groupId"].ToString()];
            var calls = ids.Select(i => op.Path.Replace("{id}", Uri.EscapeDataString(i))).ToList();
            if (op.Path.Contains("{memberId}") || op.Path.EndsWith("/groups/{id}/members", StringComparison.Ordinal) && op.Method == HttpMethod.Post)
            {
                calls.Add(op.Path.Replace("{id}", ownGroup.Id.ToString()));
            }

            var body = op.Path.EndsWith("/members", StringComparison.Ordinal) && op.Method == HttpMethod.Post
                ? JsonSerializer.SerializeToNode(new { type = "user", id = other.Refs["userId"] }) : Body(op, other);
            foreach (var path in calls.Select(c => c.Replace("{memberId}", other.Refs["userId"].ToString()).Replace("{sku}", "MAIL_BASIC")))
            {
                var (status, answer, _) = await world.CallAsync(token, op.Method, path, body);
                if (status is not (HttpStatusCode.NotFound or HttpStatusCode.Forbidden))
                {
                    found.Add($"{(int)status} {op.Method} {path}: {answer}");
                }
            }
        }

        using var together = new FluentAssertions.Execution.AssertionScope();
        string.Join('\n', found).Should().BeEmpty();
        var after = await FingerprintAsync(other.Id);
        after.Where(t => before.GetValueOrDefault(t.Key) != t.Value).Select(t => t.Key).Should().BeEmpty("no row of the other organisation may change");
        (await PointingAtAsync(tenant, [other.Id, other.Refs["userId"], other.Refs["groupId"]])).Should().BeEmpty();
    }

    /// <summary>The SCIM client of one organisation with the address and the objects of another one that is provisioned by SCIM as well.</summary>
    [Fact]
    public async Task No_scim_client_reaches_another_organisation()
    {
        var (mine, other) = (await OrgAsync("scim-a"), await OrgAsync("scim-b"));
        async Task<string> TokenAsync(Org org)
        {
            var (status, answer) = await stack.ApiAsync(org.Cookie, HttpMethod.Post, "/admin/v1/provisioning/clients", new { name = "Scim", kind = "token" });
            status.Should().Be(HttpStatusCode.OK, answer.ToString());
            return answer.GetProperty("data").GetProperty("token").GetString()!;
        }

        var (myToken, theirToken) = (await TokenAsync(mine), await TokenAsync(other));
        async Task<(HttpStatusCode Status, JsonElement Body)> ScimAsync(string token, HttpMethod method, Guid tenant, string path, object? body = null)
        {
            using var client = stack.Api.CreateClient();
            using var request = new HttpRequestMessage(method, $"/scim/v2/{tenant}/{path}");
            request.Headers.Authorization = new("Bearer", token);
            request.Content = body is null ? null : new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/scim+json");
            using var response = await client.SendAsync(request);
            var text = await response.Content.ReadAsStringAsync();
            return (response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
        }

        static object User(string name) => new { schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" }, userName = name, displayName = name, active = true };
        static object Group(string name, string? member) => new { schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }, displayName = name, members = member is null ? [] : new[] { new { value = member } } };
        static object Patch(string path, object value) => new { schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" }, Operations = new[] { new { op = "replace", path, value } } };
        var user = await ScimAsync(theirToken, HttpMethod.Post, other.Id, "Users", User("scim@" + other.Domain));
        user.Status.Should().Be(HttpStatusCode.Created, user.Body.ToString());
        var userId = user.Body.GetProperty("id").GetString()!;
        var group = await ScimAsync(theirToken, HttpMethod.Post, other.Id, "Groups", Group("Theirs", userId));
        group.Status.Should().Be(HttpStatusCode.Created, group.Body.ToString());
        var groupId = group.Body.GetProperty("id").GetString()!;
        var ownGroup = await ScimAsync(myToken, HttpMethod.Post, mine.Id, "Groups", Group("Ours", null));
        ownGroup.Status.Should().Be(HttpStatusCode.Created, ownGroup.Body.ToString());
        var ownGroupId = ownGroup.Body.GetProperty("id").GetString()!;
        (await ScimAsync(theirToken, HttpMethod.Get, other.Id, "Users/" + userId)).Status.Should().Be(HttpStatusCode.OK, "their own client finds it");

        var before = await FingerprintAsync(other.Id);
        using var together = new FluentAssertions.Execution.AssertionScope();
        foreach (var path in new[] { "Users", "Groups", "Users/" + userId, "Groups/" + groupId, "ServiceProviderConfig" })
        {
            (await ScimAsync(myToken, HttpMethod.Get, other.Id, path)).Status.Should().Be(HttpStatusCode.Unauthorized, "the token is not for that organisation: " + path);
        }

        foreach (var (method, path, body) in new (HttpMethod, string, object?)[]
        {
            (HttpMethod.Get, "Users/" + userId, null), (HttpMethod.Put, "Users/" + userId, User("taken@" + mine.Domain)), (HttpMethod.Patch, "Users/" + userId, Patch("active", false)),
            (HttpMethod.Delete, "Users/" + userId, null), (HttpMethod.Get, "Groups/" + groupId, null), (HttpMethod.Put, "Groups/" + groupId, Group("Taken", null)),
            (HttpMethod.Patch, "Groups/" + groupId, Patch("displayName", "Taken")), (HttpMethod.Delete, "Groups/" + groupId, null),
        })
        {
            (await ScimAsync(myToken, method, mine.Id, path, body)).Status.Should().Be(HttpStatusCode.NotFound, $"{method} {path}");
        }

        // As a member: of a new group, of an existing one, and through Bulk.
        var bulk = new { schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:BulkRequest" }, Operations = new object[] {
            new { method = "DELETE", path = "/Users/" + userId }, new { method = "POST", path = "/Groups", bulkId = "g", data = Group("Bulk", userId) } } };
        foreach (var (method, path, body) in new (HttpMethod, string, object)[] { (HttpMethod.Post, "Groups", Group("Mixed", userId)), (HttpMethod.Put, "Groups/" + ownGroupId, Group("Ours", userId)),
                     (HttpMethod.Patch, "Groups/" + ownGroupId, Patch("members", new[] { new { value = userId } })), (HttpMethod.Post, "Bulk", bulk) })
        {
            var (_, answer) = await ScimAsync(myToken, method, mine.Id, path, body);
            answer.ToString().Should().NotContain(other.Domain, $"{method} {path}");
        }

        var after = await FingerprintAsync(other.Id);
        after.Where(t => before.GetValueOrDefault(t.Key) != t.Value).Select(t => t.Key).Should().BeEmpty("no row of the other organisation may change");
        (await PointingAtAsync(mine.Id, [other.Id, Guid.Parse(userId), Guid.Parse(groupId)])).Should().BeEmpty();
    }

    private static string KindOf(string path)
    {
        var parts = path["/admin/v1/".Length..].Split('/');
        return (parts.Length > 1 && Kinds.TryGetValue(parts[0] + "/" + parts[1], out var kind)) || Kinds.TryGetValue(parts[0], out kind)
            ? kind : throw new InvalidOperationException("no kind of object for " + path);
    }

    /// <summary>For the operations whose body cannot be guessed from its shape: what creating such an object takes, or the body written here.</summary>
    private static JsonNode? ValidBody(Operation op, Org org)
    {
        object? body = op.Path["/admin/v1/".Length..] switch
        {
            "applications/{id}/api/role-assignments" => new { role = "Reports.Read", userId = org.Refs["userId"] },
            "enterprise-apps/{appId}/assignments" => new { userId = org.Refs["userId"] },
            "enterprise-apps/{appId}/provisioning" => new { targetUrl = "https://scim.example/v2", token = "sweep-token-1", enabled = false },
            "certificate-authorities/{id}" => new { name = "Sweep", crlUrl = (string?)null },
            "branding/themes/{id}/logo" or "branding/themes/{id}/logo-dark" => new { png = Png },
            _ => op.Method == HttpMethod.Put && op.Path.EndsWith('}')
                ? Seeds(org.Refs, "Sweep " + Guid.NewGuid().ToString("N")[..6], org.Domain).Where(s => s.Path == op.Path[..op.Path.LastIndexOf('/')]).Select(s => s.Body).FirstOrDefault()
                : null,
        };
        return body is null ? null : JsonSerializer.SerializeToNode(body);
    }

    /// <summary>The header of a 64 × 64 PNG, which is all BlueID reads of it.</summary>
    private static readonly string Png = Convert.ToBase64String([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, .. "IHDR"u8, 0, 0, 0, 64, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    private static bool HasContent(JsonElement answer) =>
        answer.ValueKind == JsonValueKind.Object && answer.TryGetProperty("data", out var data) &&
        data.ValueKind switch { JsonValueKind.Array => data.GetArrayLength() > 0, JsonValueKind.Null => false, _ => true };

    /// <summary>One object of every kind the admin API creates, with references to the given objects.</summary>
    private static IEnumerable<(HttpMethod Method, string Path, object Body)> Seeds(Dictionary<string, Guid> r, string name, string domain)
    {
        const string admin = "/admin/v1/";
        var key = "x" + Guid.NewGuid().ToString("N")[..10];
        yield return (HttpMethod.Post, admin + "org-units", new { name, parentId = r.GetValueOrDefault("orgUnitId", Guid.Empty) is var u && u == Guid.Empty ? (Guid?)null : u });
        yield return (HttpMethod.Post, admin + "groups", new { displayName = name, type = "SECURITY", membership = "ASSIGNED", visibility = "PRIVATE", orgUnitId = r.TryGetValue("orgUnitId", out var g) ? g : (Guid?)null });
        yield return (HttpMethod.Post, admin + "applications", new { name, kind = "confidential", redirectUris = new[] { "https://app.example/cb" }, scopes = new[] { "openid" } });
        yield return (HttpMethod.Post, admin + "enterprise-apps/saml", new { name, entityId = "https://" + key + ".example", acsUrl = "https://sp.example/acs", nameIdFormat = "email", attributes = Array.Empty<object>(), assignmentRequired = true, enabled = true });
        yield return (HttpMethod.Post, admin + "access/locations", new { name, ipRanges = new[] { "203.0.113.0/24" }, trusted = false });
        yield return (HttpMethod.Post, admin + "access/terms", new { name, text = "Be kind." });
        yield return (HttpMethod.Post, admin + "access/authentication-strengths", new { name, combinations = new[] { "passkey" } });
        yield return (HttpMethod.Post, admin + "access/policies", new { name, state = "OFF", conditions = new { users = new { include = new { users = new[] { r["userId"] } } }, applications = new { all = true } }, grant = new { requireMfa = true } });
        yield return (HttpMethod.Post, admin + "access-packages", new { name, groupIds = new[] { r["groupId"] }, appIds = Array.Empty<Guid>(), requestable = true, requestorGroupIds = Array.Empty<Guid>(), approvalRequired = true, approvers = "SELECTED", approverIds = new[] { r["userId"] }, requireJustification = false, durationDays = 30 });
        yield return (HttpMethod.Post, admin + "access-reviews", new { name, kind = "GROUP_MEMBERS", groupId = r["groupId"], reviewers = "SELECTED", reviewerIds = new[] { r["userId"] }, defaultDecision = "KEEP", durationDays = 7 });
        yield return (HttpMethod.Post, admin + "app-collections", new { name, position = 0, applicationIds = new[] { r["applicationId"] } });
        yield return (HttpMethod.Post, admin + "branding/themes", new { name, accentColor = "#0b5394", groupIds = new[] { r["groupId"] } });
        yield return (HttpMethod.Post, admin + "extension-attributes", new { name = key, displayName = name, type = "STRING" });
        yield return (HttpMethod.Post, admin + "federation/providers", new { name, type = "oidc", jitProvisioning = false, trustMfa = false, enabled = false, authority = "https://idp.example", clientId = "c", clientSecret = "not-a-real-secret" });
        yield return (HttpMethod.Post, admin + "lifecycle-workflows", new { name, kind = "JOINER", enabled = false, offsetDays = 0, orgUnitIds = Array.Empty<Guid>(), tasks = new[] { new { type = "ADD_TO_GROUPS", groupIds = new[] { r["groupId"] } } } });
        yield return (HttpMethod.Post, admin + "log-streams", new { name, targetUrl = "https://siem.example/x", format = "JSON_LINES", auditLogs = true, signInLogs = false, enabled = false });
        yield return (HttpMethod.Post, admin + "provisioning/clients", new { name, kind = "token" });
        yield return (HttpMethod.Post, admin + "resource-accounts", new { kind = "ROOM", userPrincipalName = key + "@" + domain, displayName = name, managerId = r["userId"] });
        yield return (HttpMethod.Post, admin + "custom-admin-roles", new { name, permissions = new[] { "directory.users.read" } });
        yield return (HttpMethod.Post, admin + "customers/invitations", new { name, roles = new[] { "USER_ADMIN" }, days = 30 });
        yield return (HttpMethod.Post, admin + "domains", new { domain = key + ".example" });
        yield return (HttpMethod.Post, admin + "admin-role-eligibilities", new { userId = r["userId"], role = "USER_ADMIN", scope = "TENANT", approvalRequired = true });
        yield return (HttpMethod.Post, admin + "admin-role-assignments", new { userId = r["userId"], role = "USER_ADMIN", scope = "TENANT" });
        yield return (HttpMethod.Post, admin + "users/bulk", new { action = "enable", ids = new[] { r["userId"] } });
    }

    private async Task<Org> OrgAsync(string label)
    {
        var slug = $"iso-{label}-" + Guid.NewGuid().ToString("N")[..8];
        var domain = slug + ".test";
        Guid tenant, person, admin;
        await using (var scope = stack.WebScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
            tenant = (await w.CreateTenantAsync("T " + slug, slug, TenantType.Customer, "en", "UTC", Actor.System, default)).Id;
            await w.AddDomainAsync(tenant, domain, true, true, Actor.System, default);
            admin = (await w.CreateUserAsync(tenant, new NewUser("owner@" + domain, "Owner", Password: StackFixture.UserPassword), Actor.System, default)).Id;
            person = (await w.CreateUserAsync(tenant, new NewUser("person@" + domain, "Person of " + domain, Password: StackFixture.UserPassword), Actor.System, default)).Id;
            await w.AssignAdminRoleAsync(tenant, admin, AdminRoles.GlobalAdmin, Actor.System, default);
        }

        var cookie = await stack.CookieOfAsync("owner@" + domain);
        var refs = new Dictionary<string, Guid> { ["userId"] = person };
        var names = new Dictionary<string, string> { ["org-units"] = "orgUnitId", ["groups"] = "groupId", ["applications"] = "applicationId", ["enterprise-apps/saml"] = "appId", ["custom-admin-roles"] = "" };
        var problems = new List<string>();
        // The sequence reads the references while it runs: what was just created is there for the next ones.
        foreach (var (method, path, body) in Seeds(refs, "Object of " + domain, domain))
        {
            var (status, answer) = await stack.ApiAsync(cookie, method, path, body);
            if ((int)status >= 300)
            {
                problems.Add($"{(int)status} {path}: {answer}");
            }
            else if (names.TryGetValue(path["/admin/v1/".Length..], out var key) && key.Length > 0)
            {
                refs[key] = Guid.Parse(FindId(answer.GetProperty("data"))!);
                if (key == "groupId")
                {
                    await using var scope = stack.WebScope();
                    var w = scope.ServiceProvider.GetRequiredService<IDirectoryWriter>();
                    await w.AddMemberAsync(tenant, refs[key], admin, null, Actor.System, default);
                    await w.AddOwnerAsync(tenant, refs[key], admin, Actor.System, default);
                }
            }
        }

        problems.Should().BeEmpty("every kind of object must exist");
        await new DirectoryWorld(stack).DbAsync(async db =>
        {
            var eligibility = await db.AdminRoleEligibilities.IgnoreQueryFilters().Where(e => e.TenantId == tenant).Select(e => e.Id).FirstAsync();
            var package = await db.AccessPackages.IgnoreQueryFilters().Where(p => p.TenantId == tenant).Select(p => p.Id).FirstAsync();
            var now = DateTimeOffset.UtcNow;
            db.AddRange(new AccessPackageAssignment { TenantId = tenant, PackageId = package, UserId = person, Justification = domain },
                new AppAssignment { TenantId = tenant, AppId = refs["appId"], UserId = person },
                new Consent { TenantId = tenant, ApplicationId = refs["applicationId"], UserId = person, GrantedAt = now },
                new ConsentRequest { TenantId = tenant, ApplicationId = refs["applicationId"], RequestedBy = person, Reason = domain, RequestedAt = now },
                new BlockedApplication { TenantId = tenant, ApplicationId = refs["applicationId"], Reason = domain, BlockedAt = now },
                new SupportRequest { TenantId = tenant, UserId = person, OperatorId = Guid.NewGuid(), OperatorName = domain, Reason = domain, Minutes = 30, RequestedAt = now, ExpiresAt = now.AddDays(1) },
                new CertificateAuthority { TenantId = tenant, Name = domain, Certificate = [1], Thumbprint = Guid.NewGuid().ToString("N"), Subject = domain, NotAfter = now.AddYears(1) });
            db.AddRange(new RoleActivationRequest { TenantId = tenant, EligibilityId = eligibility, UserId = person, Hours = 1, Justification = domain, RequestedAt = DateTimeOffset.UtcNow },
                new LicenseRequest { TenantId = tenant, UserId = person, ProductSku = "MAIL_BASIC", Reason = domain, RequestedAt = DateTimeOffset.UtcNow },
                new GroupJoinRequest { TenantId = tenant, GroupId = refs["groupId"], UserId = person, Reason = domain, RequestedAt = DateTimeOffset.UtcNow });
            return await db.SaveChangesAsync();
        });
        return new Org(tenant, domain, cookie, refs);
    }

    private static string? FindId(JsonElement data) =>
        data.TryGetProperty("id", out var id) ? id.GetString()
        : data.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Object).Select(p => FindId(p.Value)).FirstOrDefault(x => x is not null);

    private static List<Operation> Operations(string document = "admin-v1.json")
    {
        var doc = JsonNode.Parse(File.ReadAllText(Path.Combine(StackFixture.RepoRoot(), "docs", "openapi", document)))!;
        var result = new List<Operation>();
        foreach (var (path, item) in doc["paths"]!.AsObject())
        {
            foreach (var (verb, op) in item!.AsObject().Where(v => v.Key is "get" or "post" or "put" or "patch" or "delete"))
            {
                var ids = (op!["parameters"]?.AsArray() ?? []).Where(p => (string?)p!["in"] == "path" && (string?)p["schema"]?["format"] == "uuid").Select(p => (string)p!["name"]!).ToArray();
                var schema = op["requestBody"]?["content"]?["application/json"]?["schema"];
                result.Add(new Operation(new HttpMethod(verb.ToUpperInvariant()), path, ids, schema is null ? null : Example(schema, doc, "", 0)));
            }
        }

        return result;
    }

    /// <summary>A plausible body: ids are placeholders ("uuid:name") that <see cref="Body"/> fills.</summary>
    private static JsonNode? Example(JsonNode schema, JsonNode doc, string name, int depth)
    {
        if ((string?)schema["$ref"] is { } reference)
        {
            return Example(doc["components"]!["schemas"]![reference.Split('/')[^1]]!, doc, name, depth + 1);
        }

        if ((schema["oneOf"] ?? schema["anyOf"] ?? schema["allOf"]) is JsonArray any)
        {
            return Example(any[^1]!, doc, name, depth + 1);
        }

        if (schema["enum"] is JsonArray values)
        {
            return values.First(v => v is not null)!.DeepClone();
        }

        if (schema["properties"] is JsonObject properties)
        {
            var o = new JsonObject();
            foreach (var (key, value) in properties.Where(_ => depth < 6))
            {
                o[key] = Example(value!, doc, key, depth + 1);
            }

            return o;
        }

        var type = schema["type"] is JsonArray types ? types.Select(t => (string)t!).First(t => t != "null") : (string?)schema["type"];
        var format = (string?)schema["format"];
        return type switch
        {
            "array" => new JsonArray(Example(schema["items"]!, doc, name, depth + 1)),
            "boolean" => false,
            "integer" or "number" => 1,
            "object" or null => new JsonObject(),
            _ when format == "uuid" => "uuid:" + name,
            _ when format == "date-time" => DateTimeOffset.UtcNow.AddDays(30).ToString("O"),
            _ when format == "date" => "2030-01-01",
            _ => Text(name),
        };
    }

    private static string Text(string name) => name switch
    {
        "role" => "USER_ADMIN",
        "sku" => "MAIL_BASIC",
        "accentColor" => "#0b5394",
        "locale" => "en",
        "timeZone" => "UTC",
        _ => "sweep",
    };

    private static bool HasIds(JsonNode? body) => body?.ToJsonString().Contains("\"uuid:", StringComparison.Ordinal) == true;

    private static JsonNode? Body(Operation op, Org org)
    {
        if (op.Body is null)
        {
            return null;
        }

        var text = System.Text.RegularExpressions.Regex.Replace(op.Body.ToJsonString(), "\"uuid:(\\w*)\"", m => "\"" + RefOf(m.Groups[1].Value, org) + "\"");
        return JsonNode.Parse(text);
    }

    private static Guid RefOf(string name, Org org)
    {
        var key = name.EndsWith("Ids", StringComparison.Ordinal) ? name[..^1] : name;
        return key.Contains("group", StringComparison.OrdinalIgnoreCase) ? org.Refs["groupId"]
            : key.Contains("unit", StringComparison.OrdinalIgnoreCase) || key == "parentId" ? org.Refs["orgUnitId"]
            : org.Refs.GetValueOrDefault(key, org.Refs["userId"]);
    }

    private static string Fill(Operation op, Guid id, Org org)
    {
        var path = op.Path;
        for (var i = 0; i < op.IdParameters.Length; i++)
        {
            path = path.Replace("{" + op.IdParameters[i] + "}", (i == 0 ? id : RefOf(op.IdParameters[i], org)).ToString(), StringComparison.Ordinal);
        }

        return path.Replace("{sku}", "MAIL_BASIC").Replace("{address}", "person@" + org.Domain).Replace("{name}", "sweep").Replace("{code}", "USER_ADMIN").Replace("{algorithm}", "RS256");
    }

    private Task<List<string>> TablesAsync() => new DirectoryWorld(stack).DbAsync(db => db.Database.SqlQuery<string>($"""
        SELECT c.table_schema || '.' || c.table_name AS "Value" FROM information_schema.columns c
        JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name AND t.table_type = 'BASE TABLE'
        WHERE c.column_name = 'tenant_id' AND c.table_schema NOT IN ('pg_catalog', 'information_schema')
        """).ToListAsync());

    private async Task<List<string>> StillAsync() => (await TablesAsync()).Where(t => !Moving.Any(m => t.Contains(m, StringComparison.Ordinal))).ToList();

    private async Task<Dictionary<string, List<Guid>>> IdsAsync(Guid tenant)
    {
        var result = new Dictionary<string, List<Guid>>();
        foreach (var table in Kinds.Values.Where(k => k.Length > 0).Distinct())
        {
            // A few of each kind are enough.
            var sql = string.Concat("SELECT id AS \"Value\" FROM ", table, " WHERE tenant_id = {0} ORDER BY id LIMIT 3");
            result.Add(table, await new DirectoryWorld(stack).DbAsync(db => db.Database.SqlQueryRaw<Guid>(sql, tenant).ToListAsync()));
        }

        result.Where(r => r.Value.Count == 0).Select(r => r.Key).Should().BeEmpty("an object of every kind must exist to be reached for");
        return result;
    }

    private async Task<Dictionary<string, string>> FingerprintAsync(Guid tenant)
    {
        var result = new Dictionary<string, string>();
        foreach (var table in await StillAsync())
        {
            var sql = string.Concat("SELECT count(*) || ':' || coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '') AS \"Value\" FROM ", table, " t WHERE tenant_id = {0}");
            result[table] = await new DirectoryWorld(stack).DbAsync(db => db.Database.SqlQueryRaw<string>(sql, tenant).SingleAsync());
        }

        return result;
    }

    /// <summary>Every uuid, uuid[], text and jsonb column of the tenant's rows that holds one of the ids.</summary>
    private async Task<List<string>> PointingAtAsync(Guid tenant, List<Guid> ids)
    {
        var result = new List<string>();
        var pattern = string.Join('|', ids);
        foreach (var table in await StillAsync())
        {
            var sql = string.Concat("SELECT t::text AS \"Value\" FROM ", table, " t WHERE tenant_id = {0} AND t::text ~ {1} LIMIT 3");
            var hits = await new DirectoryWorld(stack).DbAsync(db => db.Database.SqlQueryRaw<string>(sql, tenant, pattern).ToListAsync());
            result.AddRange(hits.Select(h => $"{table}: {h}"));
        }

        return result;
    }
}
