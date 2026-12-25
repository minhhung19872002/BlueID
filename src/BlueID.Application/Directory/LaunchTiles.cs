using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BlueID.Application.Directory;

/// <summary>A tile of a Blue product in the portal's app launcher (contract 1.80): shown to people holding the SKU.</summary>
/// <param name="Url">https; <c>{slug}</c> may stand for one whole label of the host: the organisation's short name.</param>
public sealed record LaunchTile(string Name, string Sku, string Url);

/// <summary>Launcher tiles the products declare in the product file (docs/00 D161). None declared: none shown.</summary>
public static class LaunchTiles
{
    public const int Max = 10;
    private const string Slot = "{slug}";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Null when the declaration is acceptable, else the reason.</summary>
    public static string? Problem(IReadOnlyList<LaunchTile>? tiles, bool allowPlainHttp) =>
        tiles is null || tiles.Count is 0 or > Max ? $"one to {Max} tiles"
        : tiles.Any(t => t is null || string.IsNullOrWhiteSpace(t.Name) || t.Name.Length > 100) ? "every tile needs a name of at most 100 characters"
        : tiles.Any(t => string.IsNullOrWhiteSpace(t.Sku)) ? "every tile needs a sku"
        : tiles.FirstOrDefault(t => !UrlOk(t.Url, allowPlainHttp)) is { } bad ? $"\"{bad.Url}\" is not an https address ({Slot} may only be one whole label of the host)"
        : tiles.Select(t => t.Name).Distinct(StringComparer.Ordinal).Count() != tiles.Count ? "two tiles have the same name"
        : null;

    public static string Store(IReadOnlyList<LaunchTile>? tiles) => JsonSerializer.Serialize(tiles ?? [], Json);

    public static IReadOnlyList<LaunchTile> Read(string? stored) =>
        string.IsNullOrEmpty(stored) || stored == "[]" ? [] : JsonSerializer.Deserialize<List<LaunchTile>>(stored, Json) ?? [];

    /// <summary>The address for one organisation; null when it needs a short name that cannot be an address of its own (<see cref="PlatformDomains.IsAddressName"/>).</summary>
    public static string? AddressFor(LaunchTile tile, string slug) =>
        !tile.Url.Contains(Slot, StringComparison.Ordinal) ? tile.Url
        : PlatformDomains.IsAddressName(slug) ? tile.Url.Replace(Slot, slug, StringComparison.Ordinal)
        : null;

    /// <summary>A stable id for the tile: the launcher's items are keyed by id.</summary>
    public static Guid IdOf(Guid resourceId, LaunchTile tile) => new(SHA256.HashData(Encoding.UTF8.GetBytes($"{resourceId:D}|{tile.Name}"))[..16]);

    private static bool UrlOk(string? url, bool allowPlainHttp)
    {
        if (string.IsNullOrEmpty(url) || url.Length > 2048)
        {
            return false;
        }

        // The slot must be a label of its own, once, and nowhere but in the host: "https://{slug}.site.example/".
        var probe = url.Replace(Slot, "slot-label", StringComparison.Ordinal);
        if (!Uri.TryCreate(probe, UriKind.Absolute, out var u) || !(u.Scheme == Uri.UriSchemeHttps || (allowPlainHttp && u.Scheme == Uri.UriSchemeHttp)) ||
            !string.IsNullOrEmpty(u.UserInfo) || probe.Contains('{', StringComparison.Ordinal) || probe.Contains('}', StringComparison.Ordinal))
        {
            return false;
        }

        var slots = url.Split(Slot).Length - 1;
        return slots == 0 || (slots == 1 && u.Host.Split('.').Contains("slot-label", StringComparer.Ordinal) && u.Host.Contains('.', StringComparison.Ordinal));
    }
}
