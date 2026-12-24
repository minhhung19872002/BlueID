using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BlueID.Application.Directory;
using BlueID.Domain;

namespace BlueID.Application.Apps;

/// <summary>One extra field of the SCIM push: where it comes from and the attribute the application knows it by.</summary>
public sealed record OutboundAttribute(string Source, string Target);

/// <summary>
/// Contract 1.67 (docs/00 D146): the fields beyond the basic profile that an application gets through the SCIM push. Nothing extra is sent unless an
/// administrator chose it. A target is <c>schema URN:attribute</c>, or one of the few core attributes that say nothing about access: the account's
/// identity, state, password, groups and roles can never be written this way.
/// </summary>
public static partial class OutboundAttributes
{
    public const int Max = 20;
    public const string ExtensionPrefix = "ext.";
    public const string CoreSchemas = "urn:ietf:params:scim:schemas:core:";
    public static readonly IReadOnlyList<string> Sources = ["department", "employee_id", "office_location"];
    public static readonly IReadOnlyList<string> CoreTargets = ["nickName", "userType"];

    public static IReadOnlyList<OutboundAttribute> Read(string json) =>
        JsonSerializer.Deserialize<OutboundAttribute[]>(json, JsonSerializerOptions.Web) ?? [];

    public static string Write(IEnumerable<OutboundAttribute> attributes) => JsonSerializer.Serialize(attributes, JsonSerializerOptions.Web);

    public static bool TargetAllowed(string target) =>
        CoreTargets.Contains(target, StringComparer.Ordinal) ||
        (target.Length <= 256 && UrnTarget().IsMatch(target) && !target.StartsWith(CoreSchemas, StringComparison.OrdinalIgnoreCase));

    public static JsonObject Apply(JsonObject o, User u, IReadOnlyList<OutboundAttribute> attributes)
    {
        if (attributes.Count == 0)
        {
            return o;
        }

        var own = ExtensionAttributes.Read(u.Extensions);
        foreach (var a in attributes)
        {
            JsonNode? value = a.Source switch
            {
                "department" => u.Department,
                "employee_id" => u.EmployeeId,
                "office_location" => u.Office,
                _ when a.Source.StartsWith(ExtensionPrefix, StringComparison.Ordinal) && own is not null && own.TryGetValue(a.Source[ExtensionPrefix.Length..], out var v) =>
                    JsonNode.Parse(v.GetRawText()),
                _ => null,
            };
            if (value is null)
            {
                continue;
            }

            var at = a.Target.LastIndexOf(':');
            if (at < 0)
            {
                o[a.Target] = value;
                continue;
            }

            var schema = a.Target[..at];
            if (o[schema] is not JsonObject block)
            {
                o[schema] = block = new JsonObject();
                o["schemas"]!.AsArray().Add(schema);
            }

            block[a.Target[(at + 1)..]] = value;
        }

        return o;
    }

    [GeneratedRegex(@"^urn:[A-Za-z0-9][A-Za-z0-9.:_-]*:[A-Za-z][A-Za-z0-9_-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex UrnTarget();
}
