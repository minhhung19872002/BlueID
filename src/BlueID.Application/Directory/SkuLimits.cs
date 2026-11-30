using System.Text.Json;
using System.Text.RegularExpressions;
using BlueID.Application.Common;

namespace BlueID.Application.Directory;

/// <summary>
/// Contract 1.20 (R7 of BlueDrive): named limits of a SKU (for example storageBytesPerSeat) — defaults declared by the product with its
/// resource, overridable per subscription by the platform operator. BlueID stores and passes them on; their meaning is the product's.
/// </summary>
public static partial class SkuLimits
{
    public const int MaxNames = 20;

    [GeneratedRegex("^[a-z][A-Za-z0-9]{0,62}$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();

    /// <summary>Null when the names and values are acceptable (camelCase names, non-negative integers, at most 20), else the reason.</summary>
    public static string? Problem(IReadOnlyDictionary<string, long>? limits) =>
        limits is null ? null
        : limits.Count > MaxNames ? $"at most {MaxNames} limits"
        : limits.Keys.FirstOrDefault(k => !NamePattern().IsMatch(k)) is { } bad ? $"\"{bad}\" is not a limit name (camelCase letters and digits)"
        : limits.Values.Any(v => v < 0) ? "limits are non-negative integers"
        : null;

    public static void Check(IReadOnlyDictionary<string, long>? limits, string field)
    {
        if (Problem(limits) is not null)
        {
            throw new ValidationFailedException([new FieldError(field, "subscription_limits_invalid")]);
        }
    }

    /// <summary>The resource's defaults of one SKU (apps.resources.sku_limits: { "sku": { "name": n } }).</summary>
    public static Dictionary<string, long> Defaults(string? resourceSkuLimits, string sku)
    {
        if (string.IsNullOrEmpty(resourceSkuLimits))
        {
            return [];
        }

        var all = JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, long>>>(resourceSkuLimits) ?? [];
        return all.TryGetValue(sku, out var d) ? new Dictionary<string, long>(d, StringComparer.Ordinal) : [];
    }

    /// <summary>Effective limits of a subscription: the SKU's defaults, each name the subscription sets replaced by its value.</summary>
    public static Dictionary<string, long> Effective(string? resourceSkuLimits, string sku, string? subscriptionLimits)
    {
        var result = Defaults(resourceSkuLimits, sku);
        foreach (var (k, v) in string.IsNullOrEmpty(subscriptionLimits) ? [] : JsonSerializer.Deserialize<Dictionary<string, long>>(subscriptionLimits) ?? [])
        {
            result[k] = v;
        }

        return result;
    }
}
