using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Connect;

/// <summary>
/// Talks to BlueID the way the contract asks of an agent (docs/05 4.4): every request carries a fresh JWT signed with the
/// agent key — <c>kid</c>/<c>iss</c>/<c>sub</c> = client id, <c>aud</c> = endpoint base, <c>htm</c>, <c>htu</c> (path and query),
/// <c>bh</c> = SHA-256 of the body, <c>jti</c>, 2-minute lifetime. Nothing else authenticates the agent.
/// </summary>
public sealed class SignedClient(HttpClient http, string issuer, Guid tenantId, Guid clientId, RSA key)
{
    private readonly SigningCredentials _credentials = new(new RsaSecurityKey(key) { KeyId = clientId.ToString() }, SecurityAlgorithms.RsaSha256);
    private readonly string _issuer = issuer.TrimEnd('/');

    public Guid TenantId { get; } = tenantId;

    public string ScimBase => $"/scim/v2/{TenantId}";

    public string AgentBase => $"/agent/v1/{TenantId}";

    public sealed record Answer(HttpStatusCode Status, JsonNode? Body, string Text);

    public async Task<Answer> SendAsync(HttpMethod method, string pathAndQuery, JsonNode? body, CancellationToken ct, TimeSpan? timeout = null)
    {
        var bytes = body is null ? [] : Encoding.UTF8.GetBytes(body.ToJsonString());
        var area = pathAndQuery.StartsWith(AgentBase, StringComparison.Ordinal) ? AgentBase : ScimBase;
        var now = DateTime.UtcNow;
        var jwt = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Claims = new Dictionary<string, object>
            {
                ["iss"] = clientId.ToString(), ["sub"] = clientId.ToString(), ["aud"] = _issuer + area, ["htm"] = method.Method, ["htu"] = pathAndQuery,
                ["bh"] = Base64UrlEncoder.Encode(SHA256.HashData(bytes)), ["jti"] = Guid.NewGuid().ToString("N"),
            },
            IssuedAt = now,
            NotBefore = now.AddSeconds(-5),
            Expires = now.AddMinutes(2),
            SigningCredentials = _credentials,
        });
        using var req = new HttpRequestMessage(method, new Uri(pathAndQuery, UriKind.Relative));
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
        if (body is not null)
        {
            req.Content = new ByteArrayContent(bytes);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/scim+json");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(60));
        using var res = await http.SendAsync(req, cts.Token);
        var text = await res.Content.ReadAsStringAsync(cts.Token);
        JsonNode? parsed = null;
        if (text.Length > 0)
        {
            try
            {
                parsed = JsonNode.Parse(text);
            }
            catch (System.Text.Json.JsonException)
            {
                parsed = null;
            }
        }

        return new Answer(res.StatusCode, parsed, text);
    }

    /// <summary>Every resource of a SCIM list endpoint, page by page (startIndex/count).</summary>
    public async Task<List<JsonObject>> ListAllAsync(string resource, string extraQuery, CancellationToken ct)
    {
        var all = new List<JsonObject>();
        for (var start = 1; ; start += 200)
        {
            var a = await SendAsync(HttpMethod.Get, $"{ScimBase}/{resource}?count=200&startIndex={start}{extraQuery}", null, ct);
            if (a.Status != HttpStatusCode.OK || a.Body?["Resources"] is not JsonArray page)
            {
                throw new ConnectException($"Listing {resource} failed: {(int)a.Status} {Detail(a)}");
            }

            all.AddRange(page.OfType<JsonObject>());
            var total = a.Body["totalResults"]?.GetValue<long>() ?? 0;
            if (page.Count == 0 || all.Count >= total)
            {
                return all;
            }
        }
    }

    public static string Detail(Answer a) => a.Body?["detail"]?.ToString() ?? (a.Text.Length > 200 ? a.Text[..200] : a.Text);
}

public sealed class ConnectException(string message) : Exception(message);
