using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BlueID.Application.Apps;

/// <summary>
/// BlueID as a SCIM client (PROMPT 6.11, docs/00 D26): the people assigned to an application are pushed into it. Each run
/// compares who is assigned (directly or through groups, active) with what BlueID sent before (apps.provisioned_objects):
/// new person → found by userName or created; changed → PUT; no longer assigned, disabled or deleted → switched off
/// (active=false, never deleted at the application). When chosen, the assigned groups follow (docs/00 D147). externalId is the BlueID id. The token is kept encrypted.
/// </summary>
public sealed class OutboundScim(IServiceScopeFactory scopes, IHttpClientFactory http, TimeProvider clock, ILogger<OutboundScim> log) : BackgroundService
{
    public const string HttpClientName = "blueid-outbound-scim";
    public const string Purpose = "outbound-scim";
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    /// <summary>For names inside a SCIM filter: letters stay letters, since not every application reads \u escapes there.</summary>
    private static readonly System.Text.Json.JsonSerializerOptions Plain = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public sealed record Report(DateTimeOffset At, int Assigned, int Created, int Adopted, int Updated, int Deactivated, int Unchanged, int Failed, IReadOnlyList<string> Errors,
        int GroupsCreated = 0, int GroupsUpdated = 0, int GroupsEmptied = 0);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken);
                Monitoring.JobHealth.Ran("SCIM_PUSH");
            }
            catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                Monitoring.JobHealth.Failed("SCIM_PUSH", e);
                log.LogError(e, "Outbound provisioning run failed");
            }

            await Task.Delay(Interval, clock, stoppingToken);
        }
    }

    public async Task RunOnceAsync(CancellationToken ct)
    {
        List<Guid> ids;
        await using (var scope = scopes.CreateAsyncScope())
        {
            ids = await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().OutboundProvisionings.IgnoreQueryFilters()
                .Where(p => p.Enabled && p.DeletedAt == null).Select(p => p.Id).ToListAsync(ct);
        }

        foreach (var id in ids)
        {
            // BUG-168: one application that cannot be served (another organisation's, perhaps) never keeps the others waiting.
            try
            {
                await RunAsync(id, ct);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                log.LogError(e, "Outbound provisioning {Id} stopped", id);
                await RecordStoppedAsync(id, e, ct);
            }
        }
    }

    /// <summary>The administrator sees that the run stopped; what exactly happened is for the operator's log.</summary>
    private async Task RecordStoppedAsync(Guid id, Exception e, CancellationToken ct)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var now = clock.GetUtcNow();
            var report = System.Text.Json.JsonSerializer.Serialize(new Report(now, 0, 0, 0, 0, 0, 0, 1, [$"the run stopped ({e.GetType().Name}); saving the token again may help"]),
                System.Text.Json.JsonSerializerOptions.Web);
            await scope.ServiceProvider.GetRequiredService<BlueIdDbContext>().OutboundProvisionings.IgnoreQueryFilters().Where(p => p.Id == id)
                .ExecuteUpdateAsync(p => p.SetProperty(x => x.LastRunAt, now).SetProperty(x => x.LastReport, report), ct);
        }
        catch (Exception again) when (!ct.IsCancellationRequested)
        {
            log.LogError(again, "The report of outbound provisioning {Id} could not be saved", id);
        }
    }

    public async Task<Report> RunAsync(Guid provisioningId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<BlueIdDbContext>();
        // Several Web nodes run this service: one run per application at a time, or the same person could be created twice at
        // the application. A session advisory lock on a connection held for the whole run (released when it closes).
        await db.Database.OpenConnectionAsync(ct);
        var lockKey = BitConverter.ToInt64(provisioningId.ToByteArray(), 0);
        if (!await db.Database.SqlQuery<bool>($"SELECT pg_try_advisory_lock({lockKey}) AS \"Value\"").SingleAsync(ct))
        {
            return new Report(clock.GetUtcNow(), 0, 0, 0, 0, 0, 0, 0, ["another node is running this provisioning"]);
        }

        try
        {
            return await RunLockedAsync(db, provisioningId, scope.ServiceProvider, ct);
        }
        finally
        {
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_unlock({lockKey})", CancellationToken.None);
        }
    }

    private async Task<Report> RunLockedAsync(BlueIdDbContext db, Guid provisioningId, IServiceProvider services, CancellationToken ct)
    {
        var master = services.GetRequiredService<MasterKey>();
        var access = services.GetRequiredService<AppAccess>();
        var p = await db.OutboundProvisionings.IgnoreQueryFilters().FirstAsync(x => x.Id == provisioningId, ct);
        var token = Encoding.UTF8.GetString(master.Decrypt(Purpose, p.TokenCiphertext));
        var baseUrl = p.TargetUrl.TrimEnd('/');
        var extra = OutboundAttributes.Read(p.Attributes);
        using var client = http.CreateClient(HttpClientName);
        var errors = new List<string>();
        int created = 0, adopted = 0, updated = 0, deactivated = 0, unchanged = 0, failed = 0;

        var assigned = (await access.AssignedUsersAsync(p.TenantId, p.AppId, ct)).ToHashSet();
        var users = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => assigned.Contains(u.Id)).ToListAsync(ct);
        var mapped = await db.ProvisionedObjects.IgnoreQueryFilters().Where(o => o.ProvisioningId == p.Id && o.DeletedAt == null).ToListAsync(ct);
        var byUser = mapped.ToDictionary(o => o.UserId);

        async Task<(HttpStatusCode Status, JsonNode? Body)> SendAsync(HttpMethod method, string path, JsonNode? body)
        {
            using var req = new HttpRequestMessage(method, baseUrl + path);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (body is not null)
            {
                req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/scim+json");
            }

            using var res = await client.SendAsync(req, ct);
            var text = await res.Content.ReadAsStringAsync(ct);
            JsonNode? parsed = null;
            try
            {
                parsed = text.Length > 0 ? JsonNode.Parse(text) : null;
            }
            catch (System.Text.Json.JsonException)
            {
                parsed = null;
            }

            return (res.StatusCode, parsed);
        }

        string Fail(HttpStatusCode s, JsonNode? b) => $"{(int)s} {b?["detail"] ?? ""}";

        foreach (var u in users)
        {
            var json = OutboundAttributes.Apply(UserJson(u), u, extra);
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json.ToJsonString())));
            try
            {
                if (!byUser.TryGetValue(u.Id, out var row))
                {
                    // Someone of that name may exist already (created by hand at the application): take them over.
                    var (fs, found) = await SendAsync(HttpMethod.Get, "/Users?filter=" + Uri.EscapeDataString($"userName eq \"{u.UserPrincipalName}\""), null);
                    string remoteId;
                    if (fs == HttpStatusCode.OK && found?["Resources"] is JsonArray { Count: > 0 } hits && hits[0]?["id"]?.ToString() is { } existing)
                    {
                        var (ps, pb) = await SendAsync(HttpMethod.Put, $"/Users/{existing}", json);
                        if (ps != HttpStatusCode.OK)
                        {
                            throw new HttpRequestException(Fail(ps, pb));
                        }

                        remoteId = existing;
                        adopted++;
                    }
                    else
                    {
                        var (cs, cb) = await SendAsync(HttpMethod.Post, "/Users", json);
                        if (cs != HttpStatusCode.Created || cb?["id"]?.ToString() is not { } newId)
                        {
                            throw new HttpRequestException(Fail(cs, cb));
                        }

                        remoteId = newId;
                        created++;
                    }

                    db.ProvisionedObjects.Add(new ProvisionedObject { TenantId = p.TenantId, ProvisioningId = p.Id, UserId = u.Id, RemoteId = remoteId, Hash = hash });
                }
                else if (row.Hash != hash || !row.Active)
                {
                    var (ps, pb) = await SendAsync(HttpMethod.Put, $"/Users/{row.RemoteId}", json);
                    if (ps == HttpStatusCode.NotFound)
                    {
                        // BUG-166: removed at the application. Forgotten here, so the next run looks the person up by name or creates them again.
                        db.ProvisionedObjects.Remove(row);
                    }

                    if (ps != HttpStatusCode.OK)
                    {
                        throw new HttpRequestException(Fail(ps, pb));
                    }

                    row.Hash = hash;
                    row.Active = true;
                    updated++;
                }
                else
                {
                    unchanged++;
                }
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                failed++;
                if (errors.Count < 20)
                {
                    errors.Add($"{u.UserPrincipalName}: {e.Message}");
                }
            }
        }

        foreach (var row in mapped.Where(o => o.Active && !assigned.Contains(o.UserId)))
        {
            try
            {
                var (s, b) = await SendAsync(HttpMethod.Patch, $"/Users/{row.RemoteId}", new JsonObject
                {
                    ["schemas"] = new JsonArray("urn:ietf:params:scim:api:messages:2.0:PatchOp"),
                    ["Operations"] = new JsonArray(new JsonObject { ["op"] = "replace", ["path"] = "active", ["value"] = false }),
                });
                if (s is not (HttpStatusCode.OK or HttpStatusCode.NoContent or HttpStatusCode.NotFound))
                {
                    throw new HttpRequestException(Fail(s, b));
                }

                row.Active = false;
                row.Hash = "";
                deactivated++;
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                failed++;
                if (errors.Count < 20)
                {
                    errors.Add($"switch off {row.UserId}: {e.Message}");
                }
            }
        }

        int groupsCreated = 0, groupsUpdated = 0, groupsEmptied = 0;
        if (p.PushGroups)
        {
            await PushGroupsAsync();
        }

        var report = new Report(clock.GetUtcNow(), assigned.Count, created, adopted, updated, deactivated, unchanged, failed, errors, groupsCreated, groupsUpdated,
            groupsEmptied);
        p.LastRunAt = report.At;
        p.LastReport = System.Text.Json.JsonSerializer.Serialize(report, System.Text.Json.JsonSerializerOptions.Web);
        await db.SaveChangesAsync(ct);
        log.LogInformation("Outbound provisioning {Id}: {Created} created, {Adopted} adopted, {Updated} updated, {Deactivated} switched off, {Failed} failed",
            p.Id, created, adopted, updated, deactivated, failed);
        return report;

        // After the people: a member is named by the id the application gave, so only accounts active there can be members.
        async Task PushGroupsAsync()
        {
            var remote = db.ProvisionedObjects.Local.Where(o => o.ProvisioningId == p.Id && o.Active).ToDictionary(o => o.UserId, o => o.RemoteId);
            var known = await db.ProvisionedGroups.IgnoreQueryFilters().Where(g => g.ProvisioningId == p.Id && g.DeletedAt == null).ToListAsync(ct);
            var wanted = await access.AssignedGroupsAsync(p.TenantId, p.AppId, ct);
            foreach (var (id, name, people) in wanted)
            {
                await TryAsync(name, async () =>
                {
                    var json = GroupJson(id, name, people.Where(remote.ContainsKey).Select(u => remote[u]));
                    var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json.ToJsonString())));
                    var row = known.FirstOrDefault(g => g.GroupId == id);
                    if (row is null)
                    {
                        var (fs, found) = await SendAsync(HttpMethod.Get, "/Groups?filter=" + Uri.EscapeDataString($"displayName eq {System.Text.Json.JsonSerializer.Serialize(name, Plain)}"), null);
                        var hits = fs == HttpStatusCode.OK && found?["Resources"] is JsonArray list ? list.OfType<JsonObject>().ToList() : [];
                        // Ours when an earlier run created it and could not remember it. Any other group of that name belongs to the application and may
                        // open things there: it is never taken over.
                        var mine = hits.FirstOrDefault(g => string.Equals(g["externalId"]?.ToString(), id.ToString(), StringComparison.OrdinalIgnoreCase));
                        if (mine is null && hits.Count > 0)
                        {
                            throw new HttpRequestException("the application already has a group of this name that BlueID did not create; rename one of them");
                        }

                        var (cs, cb) = mine is null ? await SendAsync(HttpMethod.Post, "/Groups", json) : await SendAsync(HttpMethod.Put, "/Groups/" + mine["id"], json);
                        var remoteId = mine?["id"]?.ToString() ?? cb?["id"]?.ToString();
                        if (cs is not (HttpStatusCode.OK or HttpStatusCode.Created or HttpStatusCode.NoContent) || remoteId is null)
                        {
                            throw new HttpRequestException(Fail(cs, cb));
                        }

                        db.ProvisionedGroups.Add(new ProvisionedGroup { TenantId = p.TenantId, ProvisioningId = p.Id, GroupId = id, RemoteId = remoteId, DisplayName = name, Hash = hash });
                        groupsCreated++;
                    }
                    else if (row.Hash != hash || !row.Active)
                    {
                        await PutGroupAsync(row, json);
                        (row.Hash, row.DisplayName, row.Active) = (hash, name, true);
                        groupsUpdated++;
                    }
                });
            }

            // No longer assigned, or deleted: nobody stays in it, but the group itself (and what it opens there) is the application's to remove.
            foreach (var row in known.Where(g => g.Active && wanted.All(w => w.Id != g.GroupId)))
            {
                await TryAsync(row.DisplayName, async () =>
                {
                    await PutGroupAsync(row, GroupJson(row.GroupId, row.DisplayName, []));
                    (row.Active, row.Hash) = (false, "");
                    groupsEmptied++;
                });
            }
        }

        async Task PutGroupAsync(ProvisionedGroup row, JsonObject json)
        {
            var (s, b) = await SendAsync(HttpMethod.Put, $"/Groups/{row.RemoteId}", json);
            if (s == HttpStatusCode.NotFound)
            {
                // Removed at the application: forgotten here, so an assigned group is created again by the next run.
                db.ProvisionedGroups.Remove(row);
            }

            if (s is not (HttpStatusCode.OK or HttpStatusCode.NoContent))
            {
                throw new HttpRequestException(Fail(s, b));
            }
        }

        async Task TryAsync(string name, Func<Task> work)
        {
            try
            {
                await work();
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                failed++;
                if (errors.Count < 20)
                {
                    errors.Add($"{name}: {e.Message}");
                }
            }
        }
    }

    private static JsonObject GroupJson(Guid id, string name, IEnumerable<string> members) => new()
    {
        ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:Group"),
        ["externalId"] = id.ToString(),
        ["displayName"] = name,
        ["members"] = new JsonArray([.. members.Order(StringComparer.Ordinal).Select(m => (JsonNode)new JsonObject { ["value"] = m })]),
    };

    public static JsonObject UserJson(User u)
    {
        var name = new JsonObject();
        if (u.GivenName is not null)
        {
            name["givenName"] = u.GivenName;
        }

        if (u.FamilyName is not null)
        {
            name["familyName"] = u.FamilyName;
        }

        var o = new JsonObject
        {
            ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:User"),
            ["userName"] = u.UserPrincipalName,
            ["externalId"] = u.Id.ToString(),
            ["active"] = true,
            ["displayName"] = u.DisplayName,
            ["emails"] = new JsonArray(new JsonObject { ["value"] = u.UserPrincipalName, ["type"] = "work", ["primary"] = true }),
        };
        if (name.Count > 0)
        {
            o["name"] = name;
        }

        if (u.JobTitle is not null)
        {
            o["title"] = u.JobTitle;
        }

        return o;
    }
}
