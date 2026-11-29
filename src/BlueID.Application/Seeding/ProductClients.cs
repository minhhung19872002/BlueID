using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Seeding;

/// <summary>
/// First-party applications of Blue products, from the operator's file BID_PRODUCT_CLIENTS_FILE (docs/00 D36, docs/12 4): one
/// confidential client per product, private_key_jwt only, bound to the product's registered resource. The file is configuration of
/// the operator (like the BID_RESOURCE_* variables), never data a tenant can change. Wrong content stops the start (no half seed).
/// </summary>
public sealed record ProductClient(
    string ClientId,
    string Name,
    string Resource,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    JsonWebKeySet Jwks,
    string? BackchannelLogoutUri,
    string? EventEndpoint,
    string? EventBearerToken,
    IReadOnlyList<string> EventTypes,
    int? AccessTokenMinutes,
    int? RefreshTokenDays,
    bool RequirePar,
    string TokenSigningAlgorithm)
{
    /// <summary>An event type of docs/05 7.2 ("user.disabled") or a prefix pattern of whole segments ("user.*").</summary>
    private static readonly System.Text.RegularExpressions.Regex EventTypePattern =
        new(@"^[a-z][a-z_]*(\.[a-z][a-z_]*)*(\.\*)?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>
    /// Reads the file; jwksFile paths are relative to the file itself. URIs are https only; plain http only when
    /// <paramref name="allowPlainHttp"/> (Development/Testing, like the federation rule of docs/00 Z3).
    /// </summary>
    public static IReadOnlyList<ProductClient> Load(string path, bool allowPlainHttp)
    {
        var full = Path.GetFullPath(path);
        Entry[] entries;
        try
        {
            entries = JsonSerializer.Deserialize<Entry[]>(File.ReadAllText(full), Json) ?? [];
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE is not a valid list of product clients: {e.Message}", e);
        }

        var dir = Path.GetDirectoryName(full)!;
        var result = new List<ProductClient>();
        foreach (var e in entries)
        {
            string Required(string? value, string field) => string.IsNullOrWhiteSpace(value)
                ? throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: \"{field}\" is required ({e.ClientId ?? "entry without clientId"}).")
                : value;

            var clientId = Required(e.ClientId, "clientId");
            if ((e.Jwks is null) == (e.JwksFile is null))
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} needs exactly one of \"jwks\" and \"jwksFile\" (private_key_jwt only).");
            }

            var jwksText = e.Jwks is { } inline ? inline.GetRawText() : File.ReadAllText(Path.Combine(dir, e.JwksFile!));
            var jwks = new JsonWebKeySet(jwksText);
            if (jwks.Keys.Count == 0 || jwks.Keys.Any(k => !string.IsNullOrEmpty(k.D) || !string.IsNullOrEmpty(k.K)))
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: the JWKS of {clientId} must hold public keys only, at least one.");
            }

            foreach (var uri in (e.RedirectUris ?? []).Concat(e.PostLogoutRedirectUris ?? [])
                         .Concat(new[] { e.BackchannelLogoutUri, e.EventEndpoint }.OfType<string>()))
            {
                if (!Uri.TryCreate(uri, UriKind.Absolute, out var u) || !(u.Scheme == Uri.UriSchemeHttps || (allowPlainHttp && u.Scheme == Uri.UriSchemeHttp)) || !string.IsNullOrEmpty(u.Fragment))
                {
                    throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has an invalid URI \"{uri}\" (absolute, no fragment, https{(allowPlainHttp ? " or http" : "")}).");
                }
            }

            try
            {
                OAuth.TokenLifetimes.Check(e.AccessTokenMinutes, e.RefreshTokenDays);
            }
            catch (Common.ValidationFailedException)
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has token lifetimes outside docs/05 5.4 " +
                    $"(accessTokenMinutes {OAuth.TokenLifetimes.MinAccessMinutes}–{OAuth.TokenLifetimes.MaxAccessMinutes}, " +
                    $"refreshTokenDays {OAuth.TokenLifetimes.MinRefreshDays}–{OAuth.TokenLifetimes.MaxRefreshDays}).");
            }

            if (e.TokenSigningAlgorithm is not (null or "RS256" or "ES256"))
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has tokenSigningAlgorithm \"{e.TokenSigningAlgorithm}\" (RS256 or ES256).");
            }

            if ((e.EventTypes ?? []).FirstOrDefault(t => !EventTypePattern.IsMatch(t)) is { } badType)
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has an invalid event type \"{badType}\" (\"user.disabled\" or \"user.*\").");
            }

            result.Add(new ProductClient(clientId, Required(e.Name, "name"), Required(e.Resource, "resource"), e.RedirectUris ?? [],
                e.PostLogoutRedirectUris ?? [], jwks, e.BackchannelLogoutUri, e.EventEndpoint, e.EventBearerToken, e.EventTypes ?? [],
                e.AccessTokenMinutes, e.RefreshTokenDays, e.RequirePar ?? false, e.TokenSigningAlgorithm ?? "RS256"));
        }

        var duplicate = result.GroupBy(c => c.ClientId, StringComparer.Ordinal).FirstOrDefault(g => g.Count() > 1)
            ?? result.GroupBy(c => c.Resource, StringComparer.Ordinal).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: \"{duplicate.Key}\" appears twice (one client per product).");
        }

        return result;
    }

    private sealed record Entry(
        string? ClientId,
        string? Name,
        string? Resource,
        IReadOnlyList<string>? RedirectUris,
        IReadOnlyList<string>? PostLogoutRedirectUris,
        JsonElement? Jwks,
        string? JwksFile,
        string? BackchannelLogoutUri,
        string? EventEndpoint,
        string? EventBearerToken,
        IReadOnlyList<string>? EventTypes,
        int? AccessTokenMinutes,
        int? RefreshTokenDays,
        bool? RequirePar,
        string? TokenSigningAlgorithm);
}
