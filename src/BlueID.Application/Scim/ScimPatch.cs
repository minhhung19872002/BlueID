using System.Text.Json;
using System.Text.Json.Nodes;

namespace BlueID.Application.Scim;

/// <summary>
/// SCIM PATCH (RFC 7644 3.5.2) applied to the JSON form of a resource; the result is then saved like a PUT, so both
/// share one set of checks. Accepts what large IdPs send: op names in any case ("Replace"), "active": "False" strings,
/// no-path operations whose keys are paths or schema URNs, value-path filters on multi-valued attributes
/// (<c>emails[type eq "work"].value</c>, <c>members[value eq "…"]</c>).
/// </summary>
public static class ScimPatch
{
    public const string PatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    public const int MaxOperations = 1000;

    public static void Apply(JsonObject resource, JsonElement body)
    {
        if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("Operations", out var ops) && !body.TryGetProperty("operations", out ops) ||
            ops.ValueKind != JsonValueKind.Array)
        {
            throw ScimException.InvalidValue("A PatchOp with an Operations array is expected.");
        }

        if (ops.GetArrayLength() > MaxOperations)
        {
            throw new ScimException(413, null, "Too many operations.");
        }

        foreach (var op in ops.EnumerateArray())
        {
            var name = Prop(op, "op")?.GetString()?.ToLowerInvariant();
            var path = Prop(op, "path")?.GetString();
            var value = Prop(op, "value") is { } v ? JsonNode.Parse(v.GetRawText()) : null;
            switch (name)
            {
                case "add":
                case "replace":
                    if (string.IsNullOrEmpty(path))
                    {
                        if (value is not JsonObject obj)
                        {
                            throw ScimException.InvalidValue("An operation without a path needs an object value.");
                        }

                        foreach (var (key, child) in obj.ToList())
                        {
                            // An extension schema URN ("…:enterprise:2.0:User") holds an object of attributes (its "2.0" is not a path dot).
                            if (child is JsonObject ext && IsSchemaUrn(key))
                            {
                                // An extension object: each of its attributes in turn.
                                foreach (var (subKey, subValue) in ext.ToList())
                                {
                                    Set(resource, key + ":" + subKey, subValue?.DeepClone(), name == "add");
                                }
                            }
                            else
                            {
                                Set(resource, key, child?.DeepClone(), name == "add");
                            }
                        }
                    }
                    else
                    {
                        Set(resource, path, value, name == "add");
                    }

                    break;
                case "remove":
                    if (string.IsNullOrEmpty(path))
                    {
                        throw ScimException.NoTarget("remove needs a path.");
                    }

                    Remove(resource, path, value);
                    break;
                default:
                    throw ScimException.InvalidValue($"Unknown operation '{name}'.");
            }
        }
    }

    private static bool IsSchemaUrn(string key)
    {
        var k = key.ToLowerInvariant() + ":";
        return k == ScimFilter.Enterprise || k == ScimFilter.Hr || k == ScimFilter.Organisation || k == ScimFilter.CoreUser || k == ScimFilter.CoreGroup;
    }

    private static JsonElement? Prop(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
        {
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return p.Value;
            }
        }

        return null;
    }

    /// <summary>attr, attr.sub, attr[filter], attr[filter].sub; schema URN prefixes allowed (enterprise → its object).</summary>
    private sealed record Path(JsonObject Container, string Attr, string? Filter, string? Sub);

    private static Path Resolve(JsonObject resource, string raw)
    {
        var path = raw.Trim();
        var container = resource;
        var lower = path.ToLowerInvariant();
        if (IsSchemaUrn(path) && !lower.StartsWith(ScimFilter.CoreUser[..^1], StringComparison.Ordinal) &&
            !lower.StartsWith(ScimFilter.CoreGroup[..^1], StringComparison.Ordinal))
        {
            // The extension object itself ("urn:…:enterprise:2.0:User"): its "2.0" is not a path dot (BUG-034).
            return new Path(resource, Key(resource, lower + ":" == ScimFilter.Hr ? ScimResources.HrSchema
                : lower + ":" == ScimFilter.Organisation ? ScimResources.OrganisationSchema : ScimResources.EnterpriseSchema), null, null);
        }

        // Extension attributes (enterprise; contract 1.42 the HR extension, docs/00 D116) live in the extension's object.
        foreach (var (prefix, schema) in new[]
                 {
                     (ScimFilter.Enterprise, ScimResources.EnterpriseSchema), (ScimFilter.Hr, ScimResources.HrSchema),
                     (ScimFilter.Organisation, ScimResources.OrganisationSchema),
                 })
        {
            if (!lower.StartsWith(prefix, StringComparison.Ordinal))
            {
                continue;
            }

            var key = resource.Select(kv => kv.Key).FirstOrDefault(k => string.Equals(k + ":", prefix, StringComparison.OrdinalIgnoreCase)) ?? schema;
            if (resource[key] is not JsonObject ext)
            {
                ext = [];
                resource[key] = ext;
            }

            container = ext;
            path = path[prefix.Length..];
            break;
        }

        if (container == resource &&
            (lower.StartsWith(ScimFilter.CoreUser, StringComparison.Ordinal) || lower.StartsWith(ScimFilter.CoreGroup, StringComparison.Ordinal)))
        {
            path = path[ScimFilter.CoreUser.Length..];
        }

        string attr;
        string? filter = null;
        string? sub = null;
        var bracket = path.IndexOf('[', StringComparison.Ordinal);
        if (bracket >= 0)
        {
            var close = path.LastIndexOf(']');
            if (close < bracket)
            {
                throw ScimException.InvalidPath($"'{raw}' is not a valid path.");
            }

            attr = path[..bracket];
            filter = path[(bracket + 1)..close];
            var rest = path[(close + 1)..];
            if (rest.Length > 0)
            {
                if (rest[0] != '.')
                {
                    throw ScimException.InvalidPath($"'{raw}' is not a valid path.");
                }

                sub = rest[1..];
            }
        }
        else
        {
            var dot = path.IndexOf('.', StringComparison.Ordinal);
            attr = dot >= 0 ? path[..dot] : path;
            sub = dot >= 0 ? path[(dot + 1)..] : null;
        }

        if (attr.Length == 0)
        {
            throw ScimException.InvalidPath($"'{raw}' is not a valid path.");
        }

        return new Path(container, Key(container, attr), filter, sub);
    }

    /// <summary>The existing key spelled in any case, or the attribute as given.</summary>
    private static string Key(JsonObject o, string attr) =>
        o.Select(kv => kv.Key).FirstOrDefault(k => string.Equals(k, attr, StringComparison.OrdinalIgnoreCase)) ?? attr;

    private static void Set(JsonObject resource, string raw, JsonNode? value, bool add)
    {
        var p = Resolve(resource, raw);
        if (p.Filter is not null)
        {
            if (p.Container[p.Attr] is not JsonArray items)
            {
                items = [];
                p.Container[p.Attr] = items;
            }

            var matches = items.OfType<JsonObject>().Where(i => Matches(i, p.Filter)).ToList();
            if (matches.Count == 0)
            {
                // Replacing a value that is not there yet adds it (what Entra expects for emails[type eq "work"].value).
                var created = SeedFromFilter(p.Filter);
                items.Add(created);
                matches.Add(created);
            }

            foreach (var m in matches)
            {
                if (p.Sub is null)
                {
                    if (value is JsonObject v)
                    {
                        foreach (var (k, child) in v.ToList())
                        {
                            m[Key(m, k)] = child?.DeepClone();
                        }
                    }
                }
                else
                {
                    m[Key(m, p.Sub)] = value?.DeepClone();
                }
            }

            return;
        }

        if (p.Sub is not null)
        {
            if (p.Container[p.Attr] is not JsonObject complex)
            {
                complex = [];
                p.Container[p.Attr] = complex;
            }

            complex[Key(complex, p.Sub)] = value;
            return;
        }

        // Multi-valued attributes: "add" appends (without duplicates by value), "replace" swaps the whole list.
        if (add && p.Container[p.Attr] is JsonArray existing)
        {
            foreach (var item in value is JsonArray list ? list.ToList() : [value])
            {
                var copy = item?.DeepClone();
                var id = (copy as JsonObject)?["value"]?.ToString();
                if (id is null || !existing.OfType<JsonObject>().Any(e => e["value"]?.ToString() == id))
                {
                    existing.Add(copy);
                }
            }

            return;
        }

        if (value is JsonObject merge && p.Container[p.Attr] is JsonObject target && !add)
        {
            // Replacing a complex attribute with an object replaces its listed sub-attributes.
            foreach (var (k, child) in merge.ToList())
            {
                target[Key(target, k)] = child?.DeepClone();
            }

            return;
        }

        p.Container[p.Attr] = value;
    }

    private static void Remove(JsonObject resource, string raw, JsonNode? value)
    {
        var p = Resolve(resource, raw);
        if (p.Filter is not null)
        {
            if (p.Container[p.Attr] is JsonArray items)
            {
                foreach (var m in items.OfType<JsonObject>().Where(i => Matches(i, p.Filter)).ToList())
                {
                    if (p.Sub is null)
                    {
                        items.Remove(m);
                    }
                    else
                    {
                        m.Remove(Key(m, p.Sub));
                    }
                }
            }

            return;
        }

        if (p.Sub is not null)
        {
            (p.Container[p.Attr] as JsonObject)?.Remove(p.Sub);
            return;
        }

        // remove "members" with a value list (Entra's way of removing some members) removes just those.
        if (value is JsonArray drop && p.Container[p.Attr] is JsonArray current)
        {
            var ids = drop.OfType<JsonObject>().Select(d => d["value"]?.ToString()).Where(v => v is not null).ToHashSet();
            foreach (var m in current.OfType<JsonObject>().Where(m => ids.Contains(m["value"]?.ToString())).ToList())
            {
                current.Remove(m);
            }

            return;
        }

        p.Container.Remove(p.Attr);
    }

    /// <summary>Value filters inside brackets: <c>sub eq "v"</c> joined by <c>and</c> (what IdPs send).</summary>
    private static bool Matches(JsonObject item, string filter)
    {
        foreach (var term in SplitAnd(filter))
        {
            var (sub, op, val) = term;
            var actual = item.FirstOrDefault(kv => string.Equals(kv.Key, sub, StringComparison.OrdinalIgnoreCase)).Value?.ToString();
            var ok = op switch
            {
                "eq" => string.Equals(actual, val, StringComparison.OrdinalIgnoreCase),
                "ne" => !string.Equals(actual, val, StringComparison.OrdinalIgnoreCase),
                "pr" => actual is not null,
                _ => throw ScimException.InvalidFilter($"Operator '{op}' is not supported in a value path."),
            };
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    private static JsonObject SeedFromFilter(string filter)
    {
        var o = new JsonObject();
        foreach (var (sub, op, val) in SplitAnd(filter))
        {
            if (op == "eq" && val is not null)
            {
                o[sub] = val;
            }
        }

        return o;
    }

    private static List<(string Sub, string Op, string? Value)> SplitAnd(string filter)
    {
        var terms = new List<(string, string, string?)>();
        var parts = System.Text.RegularExpressions.Regex.Split(filter.Trim(), @"\s+and\s+", System.Text.RegularExpressions.RegexOptions.IgnoreCase,
            TimeSpan.FromMilliseconds(100));
        foreach (var part in parts)
        {
            var m = System.Text.RegularExpressions.Regex.Match(part.Trim(), "^([A-Za-z0-9_$.-]+)\\s+(eq|ne|pr)(?:\\s+(\"(?:[^\"\\\\]|\\\\.)*\"|true|false|null|[-0-9.]+))?$",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(100));
            if (!m.Success)
            {
                throw ScimException.InvalidFilter($"'{part}' is not a supported value filter.");
            }

            var raw = m.Groups[3].Success ? m.Groups[3].Value : null;
            var value = raw is null ? null : raw.StartsWith('"') ? JsonSerializer.Deserialize<string>(raw) : raw == "null" ? null : raw;
            terms.Add((m.Groups[1].Value, m.Groups[2].Value.ToLowerInvariant(), value));
        }

        return terms;
    }
}
