using System.Globalization;
using System.Text.Json.Nodes;
using BlueID.Domain;

namespace BlueID.Application.Scim;

/// <summary>The JSON shapes of RFC 7643/7644 as BlueID serves them.</summary>
public static class ScimResources
{
    public const string UserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
    public const string EnterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    /// <summary>Contract 1.42 (docs/00 D116): hire and leave dates for HR-driven provisioning; <c>managerEmployeeNumber</c> is write-only.</summary>
    public const string HrSchema = "urn:blueid:params:scim:schemas:extension:hr:1.0:User";
    /// <summary>Contract 1.66 (docs/00 D145): the extension attributes the organisation defined (D107); there only when it defined some.</summary>
    public const string OrganisationSchema = "urn:blueid:params:scim:schemas:extension:organisation:1.0:User";
    public const string GroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
    public const string ListSchema = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    public const string ErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error";
    public const string MediaType = "application/scim+json";
    public const int MaxPage = 200;

    public static string Time(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    public static JsonObject User(User u, string baseUrl, Guid? managerId, IReadOnlyList<(Guid Id, string Name)>? groups)
    {
        var o = new JsonObject
        {
            ["schemas"] = new JsonArray(UserSchema),
            ["id"] = u.Id.ToString(),
            ["userName"] = u.UserPrincipalName,
            ["displayName"] = u.DisplayName,
            ["active"] = u.Status == UserStatus.Active,
            ["emails"] = new JsonArray(new JsonObject { ["value"] = u.UserPrincipalName, ["type"] = "work", ["primary"] = true }),
        };
        if (u.ExternalId is not null)
        {
            o["externalId"] = u.ExternalId;
        }

        if (u.GivenName is not null || u.FamilyName is not null)
        {
            var name = new JsonObject { ["formatted"] = u.DisplayName };
            if (u.GivenName is not null)
            {
                name["givenName"] = u.GivenName;
            }

            if (u.FamilyName is not null)
            {
                name["familyName"] = u.FamilyName;
            }

            o["name"] = name;
        }

        if (u.JobTitle is not null)
        {
            o["title"] = u.JobTitle;
        }

        if (u.Locale is not null)
        {
            o["locale"] = u.Locale;
            o["preferredLanguage"] = u.Locale;
        }

        if (u.TimeZone is not null)
        {
            o["timezone"] = u.TimeZone;
        }

        var phones = new JsonArray();
        if (u.MobilePhone is not null)
        {
            phones.Add(new JsonObject { ["value"] = u.MobilePhone, ["type"] = "mobile" });
        }

        if (u.BusinessPhone is not null)
        {
            phones.Add(new JsonObject { ["value"] = u.BusinessPhone, ["type"] = "work" });
        }

        if (phones.Count > 0)
        {
            o["phoneNumbers"] = phones;
        }

        var ext = new JsonObject();
        if (u.EmployeeId is not null)
        {
            ext["employeeNumber"] = u.EmployeeId;
        }

        if (u.Department is not null)
        {
            ext["department"] = u.Department;
        }

        if (managerId is { } m)
        {
            ext["manager"] = new JsonObject { ["value"] = m.ToString(), ["$ref"] = $"{baseUrl}/Users/{m}" };
        }

        if (ext.Count > 0)
        {
            o[EnterpriseSchema] = ext;
            o["schemas"]!.AsArray().Add(EnterpriseSchema);
        }

        if (u.EmployeeHireDate is not null || u.EmployeeLeaveDate is not null)
        {
            var hr = new JsonObject();
            if (u.EmployeeHireDate is { } hire)
            {
                hr["hireDate"] = hire.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            }

            if (u.EmployeeLeaveDate is { } leave)
            {
                hr["leaveDate"] = leave.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            }

            o[HrSchema] = hr;
            o["schemas"]!.AsArray().Add(HrSchema);
        }

        if (Directory.ExtensionAttributes.Read(u.Extensions) is { } own)
        {
            o[OrganisationSchema] = new JsonObject(own.Select(x => KeyValuePair.Create(x.Key, JsonNode.Parse(x.Value.GetRawText()))));
            o["schemas"]!.AsArray().Add(OrganisationSchema);
        }

        if (groups is not null)
        {
            o["groups"] = new JsonArray([.. groups.Select(g => (JsonNode)new JsonObject
            {
                ["value"] = g.Id.ToString(), ["$ref"] = $"{baseUrl}/Groups/{g.Id}", ["display"] = g.Name, ["type"] = "direct",
            })]);
        }

        o["meta"] = Meta("User", u.CreatedAt, u.UpdatedAt, $"{baseUrl}/Users/{u.Id}");
        return o;
    }

    public static JsonObject Group(Group g, string baseUrl, IReadOnlyList<(Guid Id, string Display, bool IsGroup)>? members)
    {
        var o = new JsonObject
        {
            ["schemas"] = new JsonArray(GroupSchema),
            ["id"] = g.Id.ToString(),
            ["displayName"] = g.DisplayName,
        };
        if (g.ExternalId is not null)
        {
            o["externalId"] = g.ExternalId;
        }

        if (members is not null)
        {
            o["members"] = new JsonArray([.. members.Select(m => (JsonNode)new JsonObject
            {
                ["value"] = m.Id.ToString(), ["$ref"] = $"{baseUrl}/{(m.IsGroup ? "Groups" : "Users")}/{m.Id}", ["display"] = m.Display,
                ["type"] = m.IsGroup ? "Group" : "User",
            })]);
        }

        o["meta"] = Meta("Group", g.CreatedAt, g.UpdatedAt, $"{baseUrl}/Groups/{g.Id}");
        return o;
    }

    private static JsonObject Meta(string type, DateTimeOffset created, DateTimeOffset updated, string location) => new()
    {
        ["resourceType"] = type, ["created"] = Time(created), ["lastModified"] = Time(updated), ["location"] = location,
    };

    public static JsonObject List(IEnumerable<JsonObject> resources, long total, int startIndex)
    {
        var items = new JsonArray([.. resources]);
        return new JsonObject
        {
            ["schemas"] = new JsonArray(ListSchema), ["totalResults"] = total, ["startIndex"] = startIndex, ["itemsPerPage"] = items.Count, ["Resources"] = items,
        };
    }

    public static JsonObject Error(int status, string? scimType, string detail)
    {
        var o = new JsonObject { ["schemas"] = new JsonArray(ErrorSchema), ["status"] = status.ToString(CultureInfo.InvariantCulture), ["detail"] = detail };
        if (scimType is not null)
        {
            o["scimType"] = scimType;
        }

        return o;
    }

    /// <summary>
    /// attributes / excludedAttributes (RFC 7644 3.4.2.5), down to sub-attributes (<c>name.givenName</c>,
    /// <c>urn:…:enterprise:2.0:User:department</c>); id and schemas are always returned.
    /// </summary>
    public static JsonObject Project(JsonObject resource, string? attributes, string? excluded)
    {
        static List<(string Top, string? Sub)> Paths(string? list) => (list ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(a =>
            {
                var n = ScimFilter.NormalizePath(a);
                var parts = n.Split('.', 3);
                return parts[0] == "enterprise"
                    ? ("enterprise", parts.Length > 1 ? parts[1] : null)
                    : (parts[0], parts.Length > 1 ? parts[1] : (string?)null);
            }).ToList();

        var keep = Paths(attributes);
        var drop = Paths(excluded);
        if (keep.Count == 0 && drop.Count == 0)
        {
            return resource;
        }

        static string TopOf(string key) => key.Equals(EnterpriseSchema, StringComparison.OrdinalIgnoreCase) ? "enterprise"
            : key.Equals(HrSchema, StringComparison.OrdinalIgnoreCase) ? "hr"
            : key.Equals(OrganisationSchema, StringComparison.OrdinalIgnoreCase) ? "organisation" : key.ToLowerInvariant();

        static void OnlySubs(JsonNode? node, HashSet<string> subs)
        {
            foreach (var o in node is JsonArray a ? a.OfType<JsonObject>() : node is JsonObject single ? [single] : [])
            {
                foreach (var k in o.Select(kv => kv.Key).ToList())
                {
                    if (!subs.Contains(k.ToLowerInvariant()))
                    {
                        o.Remove(k);
                    }
                }
            }
        }

        foreach (var key in resource.Select(kv => kv.Key).ToList())
        {
            if (key is "id" or "schemas")
            {
                continue;
            }

            var top = TopOf(key);
            if (keep.Count > 0)
            {
                var wanted = keep.Where(k => k.Top == top).ToList();
                if (wanted.Count == 0)
                {
                    resource.Remove(key);
                    continue;
                }

                if (wanted.All(k => k.Sub is not null))
                {
                    OnlySubs(resource[key], wanted.Select(k => k.Sub!).ToHashSet());
                }
            }

            foreach (var d in drop.Where(d => d.Top == top))
            {
                if (d.Sub is null)
                {
                    resource.Remove(key);
                    break;
                }

                foreach (var o in resource[key] is JsonArray a ? a.OfType<JsonObject>() : resource[key] is JsonObject single ? [single] : [])
                {
                    foreach (var k in o.Select(kv => kv.Key).Where(k => k.Equals(d.Sub, StringComparison.OrdinalIgnoreCase)).ToList())
                    {
                        o.Remove(k);
                    }
                }
            }

            if (resource[key] is JsonObject { Count: 0 })
            {
                resource.Remove(key);
            }
        }

        return resource;
    }

    public static JsonObject ServiceProviderConfig(string baseUrl) => new()
    {
        ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"),
        ["documentationUri"] = baseUrl,
        ["patch"] = new JsonObject { ["supported"] = true },
        // Contract 1.42 (docs/00 D116): RFC 7644 3.7, operations run in order, references only to earlier bulkIds.
        ["bulk"] = new JsonObject { ["supported"] = true, ["maxOperations"] = ScimBulk.MaxOperations, ["maxPayloadSize"] = Provisioning.ProvisioningAuth.MaxBody },
        ["filter"] = new JsonObject { ["supported"] = true, ["maxResults"] = MaxPage },
        ["changePassword"] = new JsonObject { ["supported"] = false },
        ["sort"] = new JsonObject { ["supported"] = true },
        ["etag"] = new JsonObject { ["supported"] = true },
        ["authenticationSchemes"] = new JsonArray(new JsonObject
        {
            ["type"] = "oauthbearertoken", ["name"] = "Bearer token",
            ["description"] = "A provisioning token of the tenant, or a request signed by a BlueID Connect agent.",
            ["primary"] = true,
        }),
        ["meta"] = new JsonObject { ["resourceType"] = "ServiceProviderConfig", ["location"] = baseUrl + "/ServiceProviderConfig" },
    };

    public static JsonObject ResourceTypes(string baseUrl, bool organisation) => List(
    [
        ResourceType("User", "/Users", UserSchema, baseUrl, organisation ? [EnterpriseSchema, HrSchema, OrganisationSchema] : [EnterpriseSchema, HrSchema]),
        ResourceType("Group", "/Groups", GroupSchema, baseUrl),
    ], 2, 1);

    public static JsonObject ResourceType(string name, string endpoint, string schema, string baseUrl, params string[] extensions)
    {
        var o = new JsonObject
        {
            ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:ResourceType"),
            ["id"] = name, ["name"] = name, ["endpoint"] = endpoint, ["schema"] = schema,
            ["meta"] = new JsonObject { ["resourceType"] = "ResourceType", ["location"] = $"{baseUrl}/ResourceTypes/{name}" },
        };
        if (extensions.Length > 0)
        {
            o["schemaExtensions"] = new JsonArray([.. extensions.Select(x => (JsonNode)new JsonObject { ["schema"] = x, ["required"] = false })]);
        }

        return o;
    }

    public static JsonObject Schemas(string baseUrl, IReadOnlyList<ExtensionAttribute> organisation)
    {
        var all = AllSchemas(baseUrl, organisation).ToList();
        return List(all, all.Count, 1);
    }

    public static IEnumerable<JsonObject> AllSchemas(string baseUrl, IReadOnlyList<ExtensionAttribute> organisation)
    {
        yield return Schema(UserSchema, "User", baseUrl,
        [
            Attr("userName", required: true, uniqueness: "server"),
            Attr("name", type: "complex", sub: [Attr("formatted"), Attr("givenName"), Attr("familyName")]),
            Attr("displayName"), Attr("title"), Attr("locale"), Attr("preferredLanguage"), Attr("timezone"),
            Attr("active", type: "boolean"),
            Attr("emails", type: "complex", multi: true, mutability: "readOnly",
                sub: [Attr("value", mutability: "readOnly"), Attr("type", mutability: "readOnly"), Attr("primary", type: "boolean", mutability: "readOnly")]),
            Attr("phoneNumbers", type: "complex", multi: true, sub: [Attr("value"), Attr("type")]),
            Attr("groups", type: "complex", multi: true, mutability: "readOnly", sub: [Attr("value", mutability: "readOnly"), Attr("display", mutability: "readOnly")]),
        ]);
        yield return Schema(EnterpriseSchema, "EnterpriseUser", baseUrl,
        [
            Attr("employeeNumber"), Attr("department"),
            Attr("manager", type: "complex", sub: [Attr("value"), Attr("$ref", type: "reference")]),
        ]);
        yield return Schema(HrSchema, "HrUser", baseUrl,
        [
            Attr("hireDate"), Attr("leaveDate"), // yyyy-MM-dd: a calendar day, not a dateTime
            Attr("managerEmployeeNumber", mutability: "writeOnly", returned: "never"),
        ]);
        if (organisation.Count > 0)
        {
            yield return Schema(OrganisationSchema, "OrganisationUser", baseUrl, [.. organisation.Select(x =>
            {
                // DATE is a string yyyy-MM-dd: a calendar day, not a dateTime.
                var a = Attr(x.Name, x.Type switch { "INTEGER" => "integer", "BOOLEAN" => "boolean", _ => "string" });
                a["description"] = x.DisplayName;
                return a;
            })]);
        }

        yield return Schema(GroupSchema, "Group", baseUrl,
        [
            Attr("displayName", required: true),
            Attr("members", type: "complex", multi: true, sub: [Attr("value", mutability: "immutable"), Attr("display", mutability: "readOnly"), Attr("type", mutability: "immutable")]),
        ]);
    }

    private static JsonObject Schema(string id, string name, string baseUrl, JsonObject[] attributes) => new()
    {
        ["schemas"] = new JsonArray("urn:ietf:params:scim:schemas:core:2.0:Schema"),
        ["id"] = id, ["name"] = name, ["attributes"] = new JsonArray([.. attributes]),
        ["meta"] = new JsonObject { ["resourceType"] = "Schema", ["location"] = $"{baseUrl}/Schemas/{id}" },
    };

    private static JsonObject Attr(string name, string type = "string", bool multi = false, bool required = false, string mutability = "readWrite",
        string uniqueness = "none", JsonObject[]? sub = null, string returned = "default")
    {
        var o = new JsonObject
        {
            ["name"] = name, ["type"] = type, ["multiValued"] = multi, ["required"] = required, ["caseExact"] = false, ["mutability"] = mutability,
            ["returned"] = returned, ["uniqueness"] = uniqueness,
        };
        if (sub is not null)
        {
            o["subAttributes"] = new JsonArray([.. sub]);
        }

        return o;
    }
}
