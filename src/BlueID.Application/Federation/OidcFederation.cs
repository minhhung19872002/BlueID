using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Federation;

/// <summary>The parts of an OIDC provider's discovery document BlueID uses.</summary>
public sealed record OidcProviderMetadata(string Issuer, string AuthorizationEndpoint, string TokenEndpoint, JsonWebKeySet Keys);

/// <summary>A verified ID token of a customer's IdP.</summary>
public sealed record OidcIdentity(string Subject, IReadOnlyDictionary<string, string> Claims, IReadOnlyList<string> Amr);

/// <summary>
/// BlueID as an OpenID Connect relying party of a customer's IdP (PROMPT 6.9): authorization code + PKCE S256, client
/// secret over HTTP Basic, ID token checked as OIDC Core 3.1.3.7 says (signature by the IdP's JWKS with RS256/ES256 only,
/// exact issuer, audience = our client, nonce, lifetime). Nothing else of the IdP's answer is trusted.
/// </summary>
public sealed class OidcFederation(IHttpClientFactory http, TimeProvider clock)
{
    public const string HttpClientName = "blueid-federation";

    public Task<OidcProviderMetadata> MetadataAsync(string authority, CancellationToken ct) =>
        AnsweredAsync("oidc_metadata_unreachable", "oidc_metadata_invalid", () => ReadMetadataAsync(authority, ct), ct);

    /// <summary>
    /// The customer's provider may be slow, down or answer nonsense (BUG-178): each is a refused sign-in with a reason in the log, never an
    /// error page of BlueID.
    /// </summary>
    private static async Task<T> AnsweredAsync<T>(string unreachable, string invalid, Func<Task<T>> work, CancellationToken ct)
    {
        try
        {
            return await work();
        }
        catch (Exception e) when (e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new FederationException(unreachable);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or UriFormatException or ArgumentException)
        {
            throw new FederationException(invalid);
        }
    }

    private async Task<OidcProviderMetadata> ReadMetadataAsync(string authority, CancellationToken ct)
    {
        using var client = http.CreateClient(HttpClientName);
        var baseUrl = authority.TrimEnd('/');
        var doc = await GetJsonAsync(client, baseUrl + "/.well-known/openid-configuration", ct);
        string S(string name) => doc.TryGetProperty(name, out var v) && v.GetString() is { Length: > 0 } s ? s : throw new FederationException("oidc_metadata_invalid");
        var issuer = S("issuer");
        // OIDC Discovery 4.3: the issuer in the document must be the one asked for.
        if (issuer.TrimEnd('/') != baseUrl)
        {
            throw new FederationException("oidc_issuer_mismatch");
        }

        var jwks = await GetJsonAsync(client, S("jwks_uri"), ct);
        return new OidcProviderMetadata(issuer, S("authorization_endpoint"), S("token_endpoint"), new JsonWebKeySet(jwks.GetRawText()));
    }

    public static (string Verifier, string Challenge) Pkce()
    {
        var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        return (verifier, Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }

    public static string AuthorizeUrl(OidcProviderMetadata m, string clientId, string redirectUri, string scopes, string state, string nonce, string challenge,
        string? loginHint)
    {
        var q = new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = clientId, ["redirect_uri"] = redirectUri, ["scope"] = scopes, ["state"] = state, ["nonce"] = nonce,
            ["code_challenge"] = challenge, ["code_challenge_method"] = "S256", ["login_hint"] = loginHint,
        };
        return Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(m.AuthorizationEndpoint, q.Where(kv => kv.Value is not null)!);
    }

    public Task<OidcIdentity> RedeemAsync(OidcProviderMetadata m, string clientId, string clientSecret, string redirectUri, string code, string verifier,
        string nonce, CancellationToken ct) =>
        AnsweredAsync("oidc_token_unreachable", "oidc_token_invalid", () => ExchangeCodeAsync(m, clientId, clientSecret, redirectUri, code, verifier, nonce, ct), ct);

    private async Task<OidcIdentity> ExchangeCodeAsync(OidcProviderMetadata m, string clientId, string clientSecret, string redirectUri, string code, string verifier,
        string nonce, CancellationToken ct)
    {
        using var client = http.CreateClient(HttpClientName);
        using var req = new HttpRequestMessage(HttpMethod.Post, m.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = redirectUri, ["code_verifier"] = verifier,
            }),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(Uri.EscapeDataString(clientId) + ":" + Uri.EscapeDataString(clientSecret))));
        using var res = await client.SendAsync(req, ct);
        var body = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
        {
            throw new FederationException("oidc_token_refused");
        }

        using var doc = JsonDocument.Parse(body);
        var idToken = doc.RootElement.TryGetProperty("id_token", out var t) ? t.GetString() : null;
        if (string.IsNullOrEmpty(idToken))
        {
            throw new FederationException("oidc_no_id_token");
        }

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(idToken, new TokenValidationParameters
        {
            ValidIssuer = m.Issuer,
            ValidAudience = clientId,
            IssuerSigningKeys = m.Keys.GetSigningKeys(),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.RsaSsaPssSha256],
            ClockSkew = TimeSpan.FromMinutes(2),
            RequireExpirationTime = true,
            LifetimeValidator = (nb, exp, _, _) => exp is { } e && e > clock.GetUtcNow().UtcDateTime.AddMinutes(-2),
        });
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
        {
            throw new FederationException("oidc_id_token_invalid");
        }

        if (!jwt.TryGetPayloadValue<string>("nonce", out var n) || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(n), Encoding.UTF8.GetBytes(nonce)))
        {
            throw new FederationException("oidc_nonce");
        }

        var claims = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var c in jwt.Claims)
        {
            claims.TryAdd(c.Type, c.Value);
        }

        var amr = jwt.Claims.Where(c => c.Type == "amr").Select(c => c.Value).ToList();
        return new OidcIdentity(jwt.Subject, claims, amr);
    }

    private static async Task<JsonElement> GetJsonAsync(HttpClient client, string url, CancellationToken ct)
    {
        using var res = await client.GetAsync(url, ct);
        if (!res.IsSuccessStatusCode)
        {
            throw new FederationException("oidc_metadata_unreachable");
        }

        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        return doc.RootElement.Clone();
    }
}

public sealed class FederationException(string code) : Exception(code)
{
    public string Code { get; } = code;
}
