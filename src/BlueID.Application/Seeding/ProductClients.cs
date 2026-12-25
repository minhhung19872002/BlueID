using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Seeding;

/// <summary>
/// First-party applications of Blue products, from the operator's file BID_PRODUCT_CLIENTS_FILE (docs/00 D36, docs/12 4): one
/// confidential client per product, private_key_jwt only, bound to the product's registered resource; and (contract 1.19) any number
/// of public clients per product for its desktop and mobile applications — no key, no secret, PKCE S256, code and refresh only. The
/// file is configuration of the operator (like the BID_RESOURCE_* variables), never data a tenant can change. Wrong content stops the
/// start (no half seed).
/// </summary>
public sealed record ProductClient(
    bool Public,
    string ClientId,
    string Name,
    string Resource,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    /// <summary>The confidential client's public keys (private_key_jwt); null for a public client.</summary>
    JsonWebKeySet? Jwks,
    string? BackchannelLogoutUri,
    string? EventEndpoint,
    string? EventBearerToken,
    IReadOnlyList<string> EventTypes,
    int? AccessTokenMinutes,
    int? RefreshTokenDays,
    bool RequirePar,
    string TokenSigningAlgorithm,
    int? PublicClientRefreshTokenDays,
    string? TenantStatusBaseUrl = null,
    IReadOnlyDictionary<string, IReadOnlyDictionary<string, long>>? SkuLimits = null,
    /// <summary>Contract 1.31 (B-26, docs/00 D70): a public client that may use the device authorization grant (RFC 8628), e.g. a CLI.</summary>
    bool DeviceCode = false,
    /// <summary>Contract 1.54 (B-46): the apps inside each SKU that administrators may turn off.</summary>
    IReadOnlyDictionary<string, IReadOnlyList<Directory.ServicePlan>>? ServicePlans = null,
    /// <summary>Contract 1.80: the product's tiles in the portal's app launcher.</summary>
    IReadOnlyList<Directory.LaunchTile>? LaunchTiles = null)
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
            var isPublic = e.Type switch
            {
                null or "confidential" => false,
                "public" => true,
                _ => throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has type \"{e.Type}\" (\"confidential\" or \"public\")."),
            };
            if (isPublic)
            {
                // A desktop or mobile application keeps no secret (RFC 8252 8.4): nothing a public client could not protect, nothing
                // that configures the product's resource (that belongs to the product's confidential client).
                var refused = new (string Field, bool Set)[]
                {
                    ("jwks", e.Jwks is not null), ("jwksFile", e.JwksFile is not null), ("backchannelLogoutUri", e.BackchannelLogoutUri is not null),
                    ("eventEndpoint", e.EventEndpoint is not null), ("eventBearerToken", e.EventBearerToken is not null), ("eventTypes", e.EventTypes is not null),
                    ("accessTokenMinutes", e.AccessTokenMinutes is not null), ("refreshTokenDays", e.RefreshTokenDays is not null),
                    ("publicClientRefreshTokenDays", e.PublicClientRefreshTokenDays is not null),
                    ("tenantStatusBaseUrl", e.TenantStatusBaseUrl is not null), ("skuLimits", e.SkuLimits is not null), ("servicePlans", e.ServicePlans is not null),
                    ("launchTiles", e.LaunchTiles is not null),
                }.FirstOrDefault(f => f.Set).Field;
                if (refused is not null)
                {
                    throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} is a public client: \"{refused}\" is not allowed (keys and the resource's settings go with the product's confidential client).");
                }

                if ((e.RedirectUris ?? []).Count == 0 && e.DeviceCode != true)
                {
                    throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} is a public client and needs at least one redirect URI (or \"deviceCode\": true).");
                }

                foreach (var uri in (e.RedirectUris ?? []).Concat(e.PostLogoutRedirectUris ?? []))
                {
                    if (!PublicClientRedirect(uri, allowPlainHttp))
                    {
                        throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has an invalid redirect URI \"{uri}\" for a public client " +
                            "(http://127.0.0.1 or http://[::1] loopback, a private-use scheme with a dot such as vn.example.app:/oauth, or https; no fragment).");
                    }
                }
            }
            else if (e.DeviceCode is not null)
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId}: \"deviceCode\" is for public clients (a command-line tool or a device without a browser).");
            }
            else if ((e.Jwks is null) == (e.JwksFile is null))
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} needs exactly one of \"jwks\" and \"jwksFile\" (private_key_jwt only).");
            }

            JsonWebKeySet? jwks = null;
            if (!isPublic)
            {
                var jwksText = e.Jwks is { } inline ? inline.GetRawText() : File.ReadAllText(Path.Combine(dir, e.JwksFile!));
                jwks = new JsonWebKeySet(jwksText);
                if (jwks.Keys.Count == 0 || jwks.Keys.Any(k => !string.IsNullOrEmpty(k.D) || !string.IsNullOrEmpty(k.K)))
                {
                    throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: the JWKS of {clientId} must hold public keys only, at least one.");
                }

                foreach (var uri in (e.RedirectUris ?? []).Concat(e.PostLogoutRedirectUris ?? [])
                             .Concat(new[] { e.BackchannelLogoutUri, e.EventEndpoint, e.TenantStatusBaseUrl }.OfType<string>()))
                {
                    if (!Uri.TryCreate(uri, UriKind.Absolute, out var u) || !(u.Scheme == Uri.UriSchemeHttps || (allowPlainHttp && u.Scheme == Uri.UriSchemeHttp)) || !string.IsNullOrEmpty(u.Fragment))
                    {
                        throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has an invalid URI \"{uri}\" (absolute, no fragment, https{(allowPlainHttp ? " or http" : "")}).");
                    }
                }
            }

            try
            {
                OAuth.TokenLifetimes.Check(e.AccessTokenMinutes, e.RefreshTokenDays, e.PublicClientRefreshTokenDays);
            }
            catch (Common.ValidationFailedException)
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has token lifetimes outside docs/05 5.4 " +
                    $"(accessTokenMinutes {OAuth.TokenLifetimes.MinAccessMinutes}–{OAuth.TokenLifetimes.MaxAccessMinutes}, " +
                    $"refreshTokenDays and publicClientRefreshTokenDays {OAuth.TokenLifetimes.MinRefreshDays}–{OAuth.TokenLifetimes.MaxRefreshDays}).");
            }

            foreach (var (sku, limits) in e.SkuLimits ?? [])
            {
                if (Directory.SkuLimits.Problem(limits) is { } problem)
                {
                    throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has invalid skuLimits for {sku}: {problem}.");
                }
            }

            foreach (var (sku, plans) in e.ServicePlans ?? [])
            {
                if (Directory.ServicePlans.Problem(plans) is { } problem)
                {
                    throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has invalid servicePlans for {sku}: {problem}.");
                }
            }

            if (e.LaunchTiles is not null && Directory.LaunchTiles.Problem(e.LaunchTiles, allowPlainHttp) is { } tileProblem)
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has invalid launchTiles: {tileProblem}.");
            }

            if (e.TokenSigningAlgorithm is not (null or "RS256" or "ES256"))
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has tokenSigningAlgorithm \"{e.TokenSigningAlgorithm}\" (RS256 or ES256).");
            }

            if ((e.EventTypes ?? []).FirstOrDefault(t => !EventTypePattern.IsMatch(t)) is { } badType)
            {
                throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: {clientId} has an invalid event type \"{badType}\" (\"user.disabled\" or \"user.*\").");
            }

            result.Add(new ProductClient(isPublic, clientId, Required(e.Name, "name"), Required(e.Resource, "resource"), e.RedirectUris ?? [],
                e.PostLogoutRedirectUris ?? [], jwks, e.BackchannelLogoutUri, e.EventEndpoint, e.EventBearerToken, e.EventTypes ?? [],
                e.AccessTokenMinutes, e.RefreshTokenDays, e.RequirePar ?? false,
                // D46: Blue products' applications sign with ES256 unless the file says RS256 (products accept both since contract 1.5).
                e.TokenSigningAlgorithm ?? "ES256", e.PublicClientRefreshTokenDays,
                e.TenantStatusBaseUrl, e.SkuLimits?.ToDictionary(k => k.Key, k => (IReadOnlyDictionary<string, long>)k.Value), e.DeviceCode == true,
                e.ServicePlans?.ToDictionary(k => k.Key, k => (IReadOnlyList<Directory.ServicePlan>)k.Value), e.LaunchTiles));
        }

        var duplicate = result.GroupBy(c => c.ClientId, StringComparer.Ordinal).FirstOrDefault(g => g.Count() > 1)
            ?? result.Where(c => !c.Public).GroupBy(c => c.Resource, StringComparer.Ordinal).FirstOrDefault(g => g.Count() > 1);
        if (duplicate is not null)
        {
            throw new InvalidOperationException($"BID_PRODUCT_CLIENTS_FILE: \"{duplicate.Key}\" appears twice (one confidential client per product; public clients may be several).");
        }

        return result;
    }

    /// <summary>
    /// Redirects a public client may register (RFC 8252 7): a loopback IP literal over http (any port at run time, 7.3), a
    /// private-use scheme in reverse-domain form (7.1: it must contain a dot), or https (7.2). Plain http to another host only in
    /// Development/Testing. No fragment, no user info.
    /// </summary>
    public static bool PublicClientRedirect(string value, bool allowPlainHttp)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var u) || !string.IsNullOrEmpty(u.Fragment) || !string.IsNullOrEmpty(u.UserInfo) ||
            value.Contains('*', StringComparison.Ordinal))
        {
            return false;
        }

        if (OAuth.LoopbackRedirects.IsLoopback(value, out _) || u.Scheme == Uri.UriSchemeHttps)
        {
            return true;
        }

        if (u.Scheme == Uri.UriSchemeHttp)
        {
            return allowPlainHttp;
        }

        // Private-use scheme: reverse domain name (vn.bluestar.bluedrive), never a scheme a browser or the system already owns.
        return u.Scheme.Contains('.', StringComparison.Ordinal) && u.Scheme is not ("javascript" or "data" or "file" or "ftp" or "ws" or "wss");
    }

    private sealed record Entry(
        string? Type,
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
        string? TokenSigningAlgorithm,
        int? PublicClientRefreshTokenDays,
        string? TenantStatusBaseUrl,
        Dictionary<string, Dictionary<string, long>>? SkuLimits,
        bool? DeviceCode,
        Dictionary<string, List<Directory.ServicePlan>>? ServicePlans,
        List<Directory.LaunchTile>? LaunchTiles);
}
