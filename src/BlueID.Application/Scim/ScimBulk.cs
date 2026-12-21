using System.Text.Json;
using System.Text.Json.Nodes;
using BlueID.Infrastructure.Persistence;

namespace BlueID.Application.Scim;

/// <summary>
/// SCIM Bulk (RFC 7644 3.7; contract 1.42, docs/00 D116, docs/13 row 18j): the way an HR source sends a batch of worker records. Operations run in
/// the order given, each on its own (no all-or-nothing); <c>failOnErrors</c> stops after that many failures. A <c>bulkId:x</c> reference (in a path,
/// or as a whole string value in data such as a member or manager value) names the resource an <b>earlier</b> operation of the same request created;
/// anything else is refused. A POST of a user whose <c>externalId</c> the caller already holds replaces that user (<see cref="ScimService.UpsertUserAsync"/>).
/// </summary>
public sealed class ScimBulk(ScimService scim, BlueIdDbContext db)
{
    public const int MaxOperations = 100;
    public const string RequestSchema = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
    public const string ResponseSchema = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";

    public async Task<JsonObject> RunAsync(ScimCaller c, string baseUrl, JsonElement body, CancellationToken ct)
    {
        if (body.ValueKind != JsonValueKind.Object)
        {
            throw ScimException.InvalidValue("A JSON object is expected.");
        }

        var request = JsonNode.Parse(body.GetRawText())!.AsObject();
        if (Get(request, "schemas") is not JsonArray schemas || !schemas.Any(x => string.Equals(x?.ToString(), RequestSchema, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ScimException(400, "invalidSyntax", $"schemas must contain {RequestSchema}.");
        }

        if (Get(request, "Operations") is not JsonArray ops || ops.Count == 0)
        {
            throw new ScimException(400, "invalidSyntax", "Operations must be a non-empty array.");
        }

        if (ops.Count > MaxOperations)
        {
            throw new ScimException(413, null, $"A bulk request holds at most {MaxOperations} operations.");
        }

        int? failOnErrors = Get(request, "failOnErrors") is JsonValue f && f.TryGetValue<int>(out var n) && n > 0 ? n : null;
        var created = new Dictionary<string, Guid>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var results = new JsonArray();
        var errors = 0;
        foreach (var node in ops)
        {
            if (failOnErrors is { } limit && errors >= limit)
            {
                break;
            }

            var op = node as JsonObject;
            var method = (op is null ? null : Get(op, "method")?.ToString())?.ToUpperInvariant() ?? "";
            var bulkId = op is null ? null : Get(op, "bulkId")?.ToString();
            var result = new JsonObject { ["method"] = method };
            if (bulkId is not null)
            {
                result["bulkId"] = bulkId;
            }

            try
            {
                if (op is null)
                {
                    throw new ScimException(400, "invalidSyntax", "An operation must be an object.");
                }

                var (status, location, version) = await RunOneAsync(c, baseUrl, op, method, bulkId, created, seen, ct);
                result["status"] = status.ToString(System.Globalization.CultureInfo.InvariantCulture);
                if (location is not null)
                {
                    result["location"] = location;
                }

                if (version is not null)
                {
                    result["version"] = version;
                }
            }
            catch (ScimException e)
            {
                errors++;
                result["status"] = e.Status.ToString(System.Globalization.CultureInfo.InvariantCulture);
                result["response"] = ScimResources.Error(e.Status, e.ScimType, e.Message);
            }
            finally
            {
                // Every operation starts clean, whatever the previous one left behind.
                db.ChangeTracker.Clear();
            }

            results.Add(result);
        }

        return new JsonObject { ["schemas"] = new JsonArray(ResponseSchema), ["Operations"] = results };
    }

    private async Task<(int Status, string? Location, string? Version)> RunOneAsync(ScimCaller c, string baseUrl, JsonObject op, string method, string? bulkId,
        Dictionary<string, Guid> created, HashSet<string> seen, CancellationToken ct)
    {
        if (method is not ("POST" or "PUT" or "PATCH" or "DELETE"))
        {
            throw new ScimException(400, "invalidSyntax", "method must be POST, PUT, PATCH or DELETE.");
        }

        if (method == "POST" && string.IsNullOrEmpty(bulkId))
        {
            throw new ScimException(400, "invalidSyntax", "A POST operation needs a bulkId.");
        }

        if (bulkId is not null && !seen.Add(bulkId))
        {
            throw ScimException.Uniqueness($"bulkId {bulkId} is used twice.");
        }

        var path = Get(op, "path")?.ToString() ?? throw new ScimException(400, "invalidPath", "path is required.");
        var parts = path.Trim('/').Split('/');
        var type = parts[0].ToLowerInvariant() switch
        {
            "users" => "Users",
            "groups" => "Groups",
            _ => throw new ScimException(400, "invalidPath", $"{path} is not /Users or /Groups."),
        };
        Guid? id = null;
        if (parts.Length == 2)
        {
            id = Resolve(parts[1], created);
        }

        if (parts.Length > 2 || (method == "POST") != (id is null))
        {
            throw new ScimException(400, "invalidPath", method == "POST" ? "POST goes to /Users or /Groups." : $"{method} needs /{type}/{{id}}.");
        }

        var version = Get(op, "version")?.ToString();
        JsonElement Data()
        {
            if (Get(op, "data") is not JsonObject data)
            {
                throw new ScimException(400, "invalidSyntax", "data must be an object.");
            }

            var copy = data.DeepClone();
            Substitute(copy, created);
            return JsonDocument.Parse(copy.ToJsonString()).RootElement.Clone();
        }

        switch (method, type)
        {
            case ("POST", "Users"):
            {
                var (b, v, isNew) = await scim.UpsertUserAsync(c, baseUrl, Data(), null, ct);
                created[bulkId!] = Guid.Parse(b["id"]!.ToString());
                return (isNew ? 201 : 200, b["meta"]?["location"]?.ToString(), v);
            }

            case ("POST", "Groups"):
            {
                var (b, v) = await scim.CreateGroupAsync(c, baseUrl, Data(), ct);
                created[bulkId!] = Guid.Parse(b["id"]!.ToString());
                return (201, b["meta"]?["location"]?.ToString(), v);
            }

            case ("PUT", "Users"):
            {
                var (_, v) = await scim.ReplaceUserAsync(c, baseUrl, id!.Value, Data(), version, ct);
                return (200, $"{baseUrl}/Users/{id}", v);
            }

            case ("PUT", "Groups"):
            {
                var (_, v) = await scim.ReplaceGroupAsync(c, baseUrl, id!.Value, Data(), version, ct);
                return (200, $"{baseUrl}/Groups/{id}", v);
            }

            case ("PATCH", "Users"):
            {
                var (_, v) = await scim.PatchUserAsync(c, baseUrl, id!.Value, Data(), version, ct);
                return (200, $"{baseUrl}/Users/{id}", v);
            }

            case ("PATCH", "Groups"):
                return (204, $"{baseUrl}/Groups/{id}", await scim.PatchGroupAsync(c, baseUrl, id!.Value, Data(), version, ct));

            case ("DELETE", "Users"):
                await scim.DeleteUserAsync(c, id!.Value, version, ct);
                return (204, $"{baseUrl}/Users/{id}", null);

            default:
                await scim.DeleteGroupAsync(c, id!.Value, version, ct);
                return (204, $"{baseUrl}/Groups/{id}", null);
        }
    }

    private static Guid Resolve(string raw, Dictionary<string, Guid> created)
    {
        if (raw.StartsWith("bulkId:", StringComparison.Ordinal))
        {
            return created.TryGetValue(raw["bulkId:".Length..], out var g)
                ? g
                : throw ScimException.InvalidValue($"{raw} does not name a resource created by an earlier operation of this request.");
        }

        return Guid.TryParse(raw, out var id) ? id : throw ScimException.NotFound($"{raw} not found.");
    }

    /// <summary>Replaces every string value "bulkId:x" (members, manager) with the id the earlier operation created.</summary>
    private static void Substitute(JsonNode? node, Dictionary<string, Guid> created)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var key in o.Select(kv => kv.Key).ToList())
                {
                    if (o[key] is JsonValue v && v.TryGetValue<string>(out var s) && s.StartsWith("bulkId:", StringComparison.Ordinal))
                    {
                        o[key] = Resolve(s, created).ToString();
                    }
                    else
                    {
                        Substitute(o[key], created);
                    }
                }

                break;
            case JsonArray a:
                for (var i = 0; i < a.Count; i++)
                {
                    if (a[i] is JsonValue v && v.TryGetValue<string>(out var s) && s.StartsWith("bulkId:", StringComparison.Ordinal))
                    {
                        a[i] = Resolve(s, created).ToString();
                    }
                    else
                    {
                        Substitute(a[i], created);
                    }
                }

                break;
        }
    }

    private static JsonNode? Get(JsonObject o, string name) =>
        o.FirstOrDefault(kv => string.Equals(kv.Key, name, StringComparison.OrdinalIgnoreCase)).Value;
}
