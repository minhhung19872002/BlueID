using System.Text.Json;
using System.Text.RegularExpressions;

namespace BlueID.Application.Directory;

/// <summary>An app inside a SKU (contract 1.54): the product's own stable id ("mail.webmail") and a name for administrators.</summary>
public sealed record ServicePlan(string Id, string Name);

/// <summary>A plan of a licence somebody holds: <c>enabled</c> = on through at least one of their assignments of the SKU.</summary>
public sealed record LicensePlanDto(string Id, string Name, bool Enabled);

/// <summary>The effective SKUs of a person and, per SKU, the plans that are off in every assignment giving it.</summary>
public sealed class LicenseSet() : HashSet<string>(StringComparer.Ordinal)
{
    public Dictionary<string, HashSet<string>> Off { get; } = new(StringComparer.Ordinal);

    /// <summary>One more assignment of the SKU: a plan stays off only when this one has it off too.</summary>
    public void Grant(string sku, IReadOnlyCollection<string>? disabled)
    {
        if (Add(sku))
        {
            Off[sku] = new HashSet<string>(disabled ?? [], StringComparer.Ordinal);
        }
        else
        {
            Off[sku].IntersectWith(disabled ?? []);
        }
    }

    public LicenseSet Copy()
    {
        var copy = new LicenseSet();
        foreach (var sku in this)
        {
            copy.Grant(sku, Off.GetValueOrDefault(sku));
        }

        return copy;
    }

    public bool SamePlans(string sku, LicenseSet other) =>
        (Off.GetValueOrDefault(sku) ?? []).SetEquals(other.Off.GetValueOrDefault(sku) ?? []);
}

/// <summary>
/// Service plans (docs/00 D132): the apps inside a SKU. The product declares them and honours the <c>plans</c> claim; an assignment stores only what
/// it turns off, so a plan the product adds later is on for everybody. Stored ids the product no longer declares mean nothing.
/// </summary>
public static partial class ServicePlans
{
    public const int MaxPlans = 30;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [GeneratedRegex(@"^[a-z][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)+$", RegexOptions.CultureInvariant)]
    private static partial Regex IdPattern();

    /// <summary>Null when the declaration is acceptable, else the reason.</summary>
    public static string? Problem(IReadOnlyList<ServicePlan>? plans) =>
        plans is null || plans.Count is 0 or > MaxPlans ? $"one to {MaxPlans} plans"
        : plans.FirstOrDefault(p => p?.Id is not { Length: <= 64 } id || !IdPattern().IsMatch(id)) is { } bad ? $"\"{bad.Id}\" is not a plan id (\"product.plan\", lower case, at most 64 characters)"
        : plans.Any(p => p is null || string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 100) ? "every plan needs a name of at most 100 characters"
        : plans.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != plans.Count ? "a plan is listed twice"
        : null;

    public static string Store(IReadOnlyDictionary<string, IReadOnlyList<ServicePlan>>? plans) =>
        JsonSerializer.Serialize(plans ?? new Dictionary<string, IReadOnlyList<ServicePlan>>(), Json);

    public static IReadOnlyList<ServicePlan> Of(string? resourcePlans, string sku) => All(resourcePlans).GetValueOrDefault(sku) ?? [];

    /// <summary>Plans on for a person at a resource, over all SKUs they hold; null = the resource declares none for those SKUs.</summary>
    public static List<string>? Enabled(string? resourcePlans, LicenseSet held)
    {
        var declared = All(resourcePlans).Where(x => held.Contains(x.Key)).ToList();
        return declared.Count == 0 ? null
            : declared.SelectMany(x => x.Value.Select(p => p.Id).Where(id => held.Off.GetValueOrDefault(x.Key)?.Contains(id) != true))
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
    }

    private static Dictionary<string, List<ServicePlan>> All(string? resourcePlans) =>
        string.IsNullOrEmpty(resourcePlans) || resourcePlans == "{}" ? [] : JsonSerializer.Deserialize<Dictionary<string, List<ServicePlan>>>(resourcePlans, Json) ?? [];
}
