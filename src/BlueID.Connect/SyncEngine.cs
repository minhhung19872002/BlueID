using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;

namespace BlueID.Connect;

/// <summary>What one run did; sent to BlueID (agent sync report) and logged.</summary>
public enum Counter { UsersCreated, UsersUpdated, UsersUnchanged, UsersDisabled, UsersFailed, GroupsCreated, GroupsUpdated, GroupsUnchanged, GroupsFailed }

public sealed class SyncReport
{
    public string Mode { get; set; } = "full";
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset? FinishedAt { get; set; }
    /// <summary>How often this agent syncs when it runs as a service: BlueID tells administrators when it stays silent longer (contract 1.73).</summary>
    public int? IntervalSeconds { get; set; }
    public int UsersRead { get; set; }
    public int GroupsRead { get; set; }
    private readonly int[] _counts = new int[9];

    public int UsersCreated => Volatile.Read(ref _counts[0]);

    public int UsersUpdated => Volatile.Read(ref _counts[1]);

    public int UsersUnchanged => Volatile.Read(ref _counts[2]);

    public int UsersDisabled => Volatile.Read(ref _counts[3]);

    public int UsersFailed => Volatile.Read(ref _counts[4]);

    public int GroupsCreated => Volatile.Read(ref _counts[5]);

    public int GroupsUpdated => Volatile.Read(ref _counts[6]);

    public int GroupsUnchanged => Volatile.Read(ref _counts[7]);

    public int GroupsFailed => Volatile.Read(ref _counts[8]);

    public void Add(Counter c) => Interlocked.Increment(ref _counts[(int)c]);

    public ConcurrentQueue<string> Errors { get; } = new();

    // BlueID takes reports up to 16 KB; JSON writes a letter outside ASCII as six characters.
    private const int ErrorBudget = 12_000;
    private int _errorSize;

    public void Error(string message)
    {
        var text = message.Length > 300 ? message[..300] + "…" : message;
        if (Errors.Count < 50 && Interlocked.Add(ref _errorSize, JsonValue.Create(text)!.ToJsonString().Length + 1) <= ErrorBudget)
        {
            Errors.Enqueue(text);
        }
    }

    public JsonObject ToJson() => new()
    {
        ["mode"] = Mode, ["startedAt"] = StartedAt.ToString("O"), ["finishedAt"] = FinishedAt?.ToString("O"), ["intervalSeconds"] = IntervalSeconds,
        ["users"] = new JsonObject
        {
            ["read"] = UsersRead, ["created"] = UsersCreated, ["updated"] = UsersUpdated, ["unchanged"] = UsersUnchanged, ["disabled"] = UsersDisabled,
            ["failed"] = UsersFailed,
        },
        ["groups"] = new JsonObject { ["read"] = GroupsRead, ["created"] = GroupsCreated, ["updated"] = GroupsUpdated, ["unchanged"] = GroupsUnchanged, ["failed"] = GroupsFailed },
        ["errors"] = new JsonArray([.. Errors.Select(e => (JsonNode?)JsonValue.Create(e))]),
    };
}

/// <summary>
/// One synchronisation of the customer directory into BlueID over SCIM (PROMPT 6.10). Matching is by the directory's
/// stable id (externalId), never by name, so a rerun creates nothing twice and a renamed person stays the same person.
/// Unchanged people are not written. A full run also switches off people that left the directory (they can be restored
/// by an administrator; nothing is deleted). Groups come after people, with their members as BlueID ids.
/// </summary>
public sealed class SyncEngine(SignedClient client, IDirectorySource directory, ILogger<SyncEngine> log, int parallelism = 8,
    double maxDisableShare = SyncEngine.DefaultMaxDisableShare)
{
    /// <summary>
    /// BUG-110: a full sync switches off at most this share of the active synced accounts in one run (and always up to
    /// <see cref="AlwaysAllowedDisables"/>); more looks like a short read (lost read rights, an attribute no longer visible), not people
    /// leaving. Sync:MaxDisablePercent raises it for a real mass departure.
    /// </summary>
    public const double DefaultMaxDisableShare = 0.2;

    public const int AlwaysAllowedDisables = 10;

    private const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

    public int? IntervalSeconds { get; set; }

    // What the last full run refused to do; repeated in the reports of the short runs after it, which would otherwise hide it within minutes.
    private string? _refused;

    public async Task<SyncReport> RunAsync(DateTimeOffset? changedSince, CancellationToken ct)
    {
        var report = new SyncReport { Mode = changedSince is null ? "full" : "delta", StartedAt = DateTimeOffset.UtcNow, IntervalSeconds = IntervalSeconds };
        try
        {
            await SyncAsync(report, changedSince, ct);
        }
        catch (Exception e) when (!ct.IsCancellationRequested)
        {
            // BUG-172: administrators see in BlueID that synchronisation stopped, not only whoever reads this machine's log.
            report.Error($"the run stopped: {e.GetType().Name}: {e.Message}");
            try
            {
                await SendReportAsync(report, ct);
            }
            catch (Exception s) when (!ct.IsCancellationRequested)
            {
                log.LogWarning("Sync report not sent: {Error}", s.GetType().Name + ": " + s.Message);
            }

            throw;
        }

        await SendReportAsync(report, ct);
        log.LogInformation("Sync {Mode}: users read {Read}, created {Created}, updated {Updated}, unchanged {Unchanged}, disabled {Disabled}, failed {Failed}; " +
                           "groups read {GRead}, created {GCreated}, updated {GUpdated}, failed {GFailed}",
            report.Mode, report.UsersRead, report.UsersCreated, report.UsersUpdated, report.UsersUnchanged, report.UsersDisabled, report.UsersFailed,
            report.GroupsRead, report.GroupsCreated, report.GroupsUpdated, report.GroupsFailed);
        return report;
    }

    private async Task SendReportAsync(SyncReport report, CancellationToken ct)
    {
        report.FinishedAt = DateTimeOffset.UtcNow;
        var sent = await client.SendAsync(HttpMethod.Post, $"{client.AgentBase}/sync-report", report.ToJson(), ct);
        if (sent.Status != HttpStatusCode.NoContent)
        {
            log.LogWarning("Sync report not accepted: {Status}", (int)sent.Status);
        }
    }

    private async Task SyncAsync(SyncReport report, DateTimeOffset? changedSince, CancellationToken ct)
    {
        var people = await directory.UsersAsync(changedSince, ct);
        report.UsersRead = people.Count;

        // What BlueID has for this agent, by externalId.
        var existing = new ConcurrentDictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var u in await client.ListAllAsync("Users", "", ct))
        {
            if (u["externalId"]?.ToString() is { } ext)
            {
                existing[ext] = u;
            }
        }

        var ids = new ConcurrentDictionary<string, string>(existing.ToDictionary(kv => kv.Key, kv => kv.Value["id"]!.ToString()), StringComparer.Ordinal);
        await ForEachAsync(people, async p =>
        {
            var desired = UserJson(p);
            try
            {
                if (!existing.TryGetValue(p.ExternalId, out var current))
                {
                    var a = await client.SendAsync(HttpMethod.Post, $"{client.ScimBase}/Users", desired, ct);
                    if (a.Status != HttpStatusCode.Created)
                    {
                        throw new ConnectException($"{(int)a.Status} {SignedClient.Detail(a)}");
                    }

                    ids[p.ExternalId] = a.Body!["id"]!.ToString();
                    report.Add(Counter.UsersCreated);
                }
                else if (!Same(current, desired))
                {
                    var a = await client.SendAsync(HttpMethod.Put, $"{client.ScimBase}/Users/{current["id"]}", desired, ct);
                    if (a.Status != HttpStatusCode.OK)
                    {
                        throw new ConnectException($"{(int)a.Status} {SignedClient.Detail(a)}");
                    }

                    report.Add(Counter.UsersUpdated);
                }
                else
                {
                    report.Add(Counter.UsersUnchanged);
                }
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                report.Add(Counter.UsersFailed);
                report.Error($"user {p.UserName}: {e.Message}");
            }
        }, ct);

        if (changedSince is null)
        {
            // Left the directory: switch off (once).
            var present = people.Select(p => p.ExternalId).ToHashSet(StringComparer.Ordinal);
            var gone = existing.Where(kv => !present.Contains(kv.Key) && kv.Value["active"]?.GetValue<bool>() == true).Select(kv => kv.Value).ToList();
            var active = existing.Count(kv => kv.Value["active"]?.GetValue<bool>() == true);
            if (gone.Count > 0 && (people.Count == 0 || (gone.Count > AlwaysAllowedDisables && gone.Count > active * maxDisableShare)))
            {
                log.LogError("Refusing to switch off {Gone} of {Active} accounts in one run: the directory read looks incomplete (Sync:MaxDisablePercent)",
                    gone.Count, active);
                _refused = $"refused to switch off {gone.Count} of {active} accounts: directory read looks incomplete";
                report.Error(_refused);
                gone = [];
            }
            else
            {
                _refused = null;
            }

            await ForEachAsync(gone, async u =>
            {
                try
                {
                    var a = await client.SendAsync(HttpMethod.Patch, $"{client.ScimBase}/Users/{u["id"]}", new JsonObject
                    {
                        ["schemas"] = new JsonArray("urn:ietf:params:scim:api:messages:2.0:PatchOp"),
                        ["Operations"] = new JsonArray(new JsonObject { ["op"] = "replace", ["path"] = "active", ["value"] = false }),
                    }, ct);
                    if (a.Status != HttpStatusCode.OK)
                    {
                        throw new ConnectException($"{(int)a.Status} {SignedClient.Detail(a)}");
                    }

                    report.Add(Counter.UsersDisabled);
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    // BUG-172: one call that fails never keeps the other leavers switched on.
                    report.Add(Counter.UsersFailed);
                    report.Error($"disable {u["userName"]}: {e.Message}");
                }
            }, ct);
        }
        else if (_refused is not null)
        {
            report.Error(_refused);
        }

        await SyncGroupsAsync(changedSince, ids, report, ct);
    }

    private async Task SyncGroupsAsync(DateTimeOffset? changedSince, ConcurrentDictionary<string, string> userIds, SyncReport report, CancellationToken ct)
    {
        var groups = await directory.GroupsAsync(changedSince, ct);
        report.GroupsRead = groups.Count;
        if (groups.Count == 0)
        {
            return;
        }

        // Member DNs → external ids need every person's DN; a delta run reads them all once more (cheap next to writing).
        var people = changedSince is null ? null : await directory.UsersAsync(null, ct);
        var byDn = (people ?? await directory.UsersAsync(null, ct)).ToDictionary(p => Dn(p.Dn), p => p.ExternalId, StringComparer.Ordinal);
        var existing = (await client.ListAllAsync("Groups", "&excludedAttributes=members", ct))
            .Where(g => g["externalId"] is not null).ToDictionary(g => g["externalId"]!.ToString(), g => g["id"]!.ToString(), StringComparer.Ordinal);
        var groupIds = new Dictionary<string, string>(existing, StringComparer.Ordinal);

        foreach (var g in groups)
        {
            try
            {
                var members = g.MemberDns.Select(dn => byDn.TryGetValue(Dn(dn), out var ext) && userIds.TryGetValue(ext, out var id) ? id : null)
                    .Where(id => id is not null).Distinct(StringComparer.Ordinal).ToList();
                var desired = new JsonObject
                {
                    ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:Group"),
                    ["displayName"] = g.Name,
                    ["externalId"] = g.ExternalId,
                    ["members"] = new JsonArray([.. members.Select(id => (JsonNode)new JsonObject { ["value"] = id })]),
                };
                if (!groupIds.TryGetValue(g.ExternalId, out var gid))
                {
                    var a = await client.SendAsync(HttpMethod.Post, $"{client.ScimBase}/Groups", desired, ct, TimeSpan.FromMinutes(5));
                    if (a.Status != HttpStatusCode.Created)
                    {
                        throw new ConnectException($"{(int)a.Status} {SignedClient.Detail(a)}");
                    }

                    groupIds[g.ExternalId] = a.Body!["id"]!.ToString();
                    report.Add(Counter.GroupsCreated);
                    continue;
                }

                var current = await client.SendAsync(HttpMethod.Get, $"{client.ScimBase}/Groups/{gid}", null, ct);
                var have = (current.Body?["members"] as JsonArray ?? []).Select(m => m?["value"]?.ToString()).ToHashSet(StringComparer.Ordinal);
                if (current.Body?["displayName"]?.ToString() == g.Name && have.SetEquals(members))
                {
                    report.Add(Counter.GroupsUnchanged);
                    continue;
                }

                var put = await client.SendAsync(HttpMethod.Put, $"{client.ScimBase}/Groups/{gid}", desired, ct, TimeSpan.FromMinutes(5));
                if (put.Status != HttpStatusCode.OK)
                {
                    throw new ConnectException($"{(int)put.Status} {SignedClient.Detail(put)}");
                }

                report.Add(Counter.GroupsUpdated);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                report.Add(Counter.GroupsFailed);
                report.Error($"group {g.Name}: {e.Message}");
            }
        }
    }

    /// <summary>DNs compare without case and spacing differences after commas.</summary>
    private static string Dn(string dn) => string.Join(',', dn.Split(',').Select(p => p.Trim().ToLowerInvariant()));

    public static JsonObject UserJson(DirectoryUser p)
    {
        var ext = new JsonObject();
        if (p.Department is not null)
        {
            ext["department"] = p.Department;
        }

        if (p.EmployeeNumber is not null)
        {
            ext["employeeNumber"] = p.EmployeeNumber;
        }

        var o = new JsonObject
        {
            ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:User", Enterprise),
            ["userName"] = p.UserName,
            ["externalId"] = p.ExternalId,
            ["active"] = p.Enabled,
            ["displayName"] = p.DisplayName,
            ["name"] = new JsonObject { ["givenName"] = p.GivenName, ["familyName"] = p.FamilyName },
            [Enterprise] = ext,
        };
        if (p.Title is not null)
        {
            o["title"] = p.Title;
        }

        return o;
    }

    /// <summary>Whether BlueID already holds what the directory says (text compared after Unicode NFC and trimming).</summary>
    public static bool Same(JsonObject current, JsonObject desired)
    {
        static string? N(JsonNode? n) => n?.ToString().Trim().Normalize(NormalizationForm.FormC) is { Length: > 0 } s ? s : null;
        return string.Equals(N(current["userName"]), N(desired["userName"]), StringComparison.OrdinalIgnoreCase) &&
               N(current["displayName"]) == N(desired["displayName"]) &&
               N(current["name"]?["givenName"]) == N(desired["name"]?["givenName"]) &&
               N(current["name"]?["familyName"]) == N(desired["name"]?["familyName"]) &&
               N(current["title"]) == N(desired["title"]) &&
               N(current[Enterprise]?["department"]) == N(desired[Enterprise]?["department"]) &&
               N(current[Enterprise]?["employeeNumber"]) == N(desired[Enterprise]?["employeeNumber"]) &&
               current["active"]?.GetValue<bool>() == desired["active"]?.GetValue<bool>();
    }

    private async Task ForEachAsync<T>(IEnumerable<T> items, Func<T, Task> work, CancellationToken ct) =>
        await Parallel.ForEachAsync(items, new ParallelOptions { MaxDegreeOfParallelism = parallelism, CancellationToken = ct }, async (item, _) => await work(item));
}
