using System.Text.Json;

namespace BlueID.Infrastructure.Persistence;

/// <summary>
/// The text of one member of a flat jsonb object: PostgreSQL's <c>jsonb_extract_path_text</c> in a query, the same answer in memory (dynamic group
/// rules on one person). Null when the member is missing.
/// </summary>
public static class JsonText
{
    public static string? Of(string json, string name)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.TryGetProperty(name, out var v)
            ? v.ValueKind switch
            {
                JsonValueKind.Null => null,
                JsonValueKind.String => v.GetString(),
                _ => v.GetRawText(),
            }
            : null;
    }
}
