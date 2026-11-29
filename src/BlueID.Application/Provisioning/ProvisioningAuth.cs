using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Scim;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.Application.Provisioning;

/// <summary>
/// Authentication of provisioning callers (docs/00 D25).
/// <list type="bullet">
/// <item>Token clients (customer IdPs): <c>Authorization: Bearer bidp_…</c>; only the SHA-256 of the token is stored.</item>
/// <item>Connect agents: <c>Authorization: Bearer &lt;JWT&gt;</c> signed with the agent's key, one per request: <c>kid</c> = client id,
/// <c>iss</c> = <c>sub</c> = client id, <c>aud</c> = the endpoint base (<c>{issuer}/scim/v2/{tenant}</c> or <c>{issuer}/agent/v1/{tenant}</c>),
/// <c>htm</c> = method, <c>htu</c> = path and query, <c>bh</c> = base64url(SHA-256(body)), <c>exp</c> ≤ 5 minutes, <c>jti</c> used once.
/// The body is therefore signed too: a captured request cannot be replayed or altered.</item>
/// </list>
/// </summary>
public sealed class ProvisioningAuth(BlueIdDbContext db, BidSettings settings, TimeProvider clock)
{
    public const string TokenPrefix = "bidp_";
    public const int MaxBody = 1024 * 1024;
    private static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(5);
    private static readonly string[] Algorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.EcdsaSha256];

    public static string NewToken() => TokenPrefix + Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    public static byte[] Hash(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));

    public string Audience(string area, Guid tenantId) => $"{settings.Issuer.TrimEnd('/')}/{area}/{tenantId}";

    /// <summary>Reads the (bounded) body and authenticates the caller; null when not allowed. Never says why to the caller.</summary>
    public async Task<(ScimCaller? Caller, byte[] Body)> AuthenticateAsync(HttpContext http, Guid tenantId, string area, CancellationToken ct)
    {
        var body = await ReadBodyAsync(http.Request, ct);
        var header = http.Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.Ordinal))
        {
            return (null, body);
        }

        var credential = header["Bearer ".Length..].Trim();
        var client = credential.StartsWith(TokenPrefix, StringComparison.Ordinal)
            ? area == "scim/v2" ? await ByTokenAsync(tenantId, credential, ct) : null
            : await ByAgentJwtAsync(http, tenantId, area, credential, body, ct);
        // Nothing is provisioned into a suspended tenant (refused like any other caller: never says why).
        if (client is null || !await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == client.TenantId && t.DeletedAt == null &&
                (t.Status == TenantStatus.Active || t.Status == TenantStatus.Trial), ct))
        {
            return (null, body);
        }

        var now = clock.GetUtcNow();
        if (client.LastUsedAt is null || now - client.LastUsedAt > TimeSpan.FromMinutes(1))
        {
            await db.ProvisioningClients.IgnoreQueryFilters().Where(c => c.Id == client.Id)
                .ExecuteUpdateAsync(c => c.SetProperty(x => x.LastUsedAt, now), ct);
        }

        return (new ScimCaller(client.TenantId, client.Id, client.Name, client.Kind), body);
    }

    private async Task<ProvisioningClient?> ByTokenAsync(Guid tenantId, string token, CancellationToken ct)
    {
        var hash = Hash(token);
        var client = await db.ProvisioningClients.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(c => c.TokenHash == hash && c.Kind == ProvisioningKind.Token && c.DeletedAt == null, ct);
        return client is { Enabled: true, TokenHash: { } stored } && client.TenantId == tenantId && CryptographicOperations.FixedTimeEquals(stored, hash)
            ? client
            : null;
    }

    private async Task<ProvisioningClient?> ByAgentJwtAsync(HttpContext http, Guid tenantId, string area, string jwt, byte[] body, CancellationToken ct)
    {
        JsonWebToken token;
        try
        {
            token = new JsonWebToken(jwt);
        }
        catch (ArgumentException)
        {
            return null;
        }

        if (!Guid.TryParse(token.Kid, out var clientId))
        {
            return null;
        }

        var client = await db.ProvisioningClients.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == clientId && c.TenantId == tenantId && c.Kind == ProvisioningKind.Agent && c.DeletedAt == null && c.Enabled, ct);
        if (client?.PublicKeyJwk is null)
        {
            return null;
        }

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(jwt, new TokenValidationParameters
        {
            ValidIssuer = client.Id.ToString(),
            ValidAudience = Audience(area, tenantId),
            IssuerSigningKey = new JsonWebKey(client.PublicKeyJwk),
            ValidAlgorithms = Algorithms,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
        });
        if (!result.IsValid || result.SecurityToken is not JsonWebToken valid || valid.Subject != client.Id.ToString() ||
            valid.ValidTo - valid.IssuedAt > MaxLifetime + TimeSpan.FromSeconds(1) ||
            // Measured against now, not only iat (BUG-081): a token minted with iat and exp far in the future is refused.
            valid.IssuedAt == DateTime.MinValue || valid.IssuedAt > clock.GetUtcNow().UtcDateTime + TimeSpan.FromSeconds(30) ||
            valid.ValidTo > clock.GetUtcNow().UtcDateTime + MaxLifetime + TimeSpan.FromSeconds(30))
        {
            return null;
        }

        var expectedUrl = http.Request.Path.Value + http.Request.QueryString.Value;
        var bodyHash = Base64UrlEncoder.Encode(SHA256.HashData(body));
        if (!valid.TryGetPayloadValue<string>("htm", out var htm) || !string.Equals(htm, http.Request.Method, StringComparison.OrdinalIgnoreCase) ||
            !valid.TryGetPayloadValue<string>("htu", out var htu) || !string.Equals(htu, expectedUrl, StringComparison.Ordinal) ||
            !valid.TryGetPayloadValue<string>("bh", out var bh) ||
            !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(bh), Encoding.ASCII.GetBytes(bodyHash)) ||
            string.IsNullOrEmpty(valid.Id) || valid.Id.Length > 128)
        {
            return null;
        }

        var key = client.Id.ToString("N") + ":" + valid.Id;
        var expires = valid.ValidTo.ToUniversalTime().AddMinutes(1);
        var fresh = await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.used_tokens (kind, value, expires_at) VALUES ('agent', {key}, {new DateTimeOffset(expires, TimeSpan.Zero)})
            ON CONFLICT (kind, value) DO NOTHING
            """, ct);
        return fresh == 1 ? client : null;
    }

    private static async Task<byte[]> ReadBodyAsync(HttpRequest request, CancellationToken ct)
    {
        if (request.ContentLength > MaxBody)
        {
            throw new ScimException(413, null, "The request is too large.");
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, ct)) > 0)
        {
            if (buffer.Length + read > MaxBody)
            {
                throw new ScimException(413, null, "The request is too large.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}

/// <summary>
/// Guard of the SCIM and agent endpoints (docs/00 D25): authenticates the provisioning client of the route's tenant and
/// leaves the caller and the request body in HttpContext.Items. Failure answers in the endpoint's own error shape.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class RequireProvisioningClientAttribute(string area) : Attribute, Microsoft.AspNetCore.Mvc.Filters.IAsyncAuthorizationFilter
{
    public const string CallerKey = "bid.provisioning.caller";
    public const string BodyKey = "bid.provisioning.body";

    public string Area { get; } = area;

    public async Task OnAuthorizationAsync(Microsoft.AspNetCore.Mvc.Filters.AuthorizationFilterContext context)
    {
        var http = context.HttpContext;
        if (!Guid.TryParse(context.RouteData.Values["tenantId"]?.ToString(), out var tenantId))
        {
            context.Result = Refuse(http);
            return;
        }

        var auth = http.RequestServices.GetRequiredService<ProvisioningAuth>();
        try
        {
            var (caller, body) = await auth.AuthenticateAsync(http, tenantId, Area, http.RequestAborted);
            if (caller is null)
            {
                context.Result = Refuse(http);
                return;
            }

            http.Items[CallerKey] = caller;
            http.Items[BodyKey] = body;
        }
        catch (ScimException e)
        {
            context.Result = new Microsoft.AspNetCore.Mvc.ContentResult
            {
                StatusCode = e.Status, ContentType = ScimResources.MediaType, Content = ScimResources.Error(e.Status, e.ScimType, e.Message).ToJsonString(),
            };
        }
    }

    private Microsoft.AspNetCore.Mvc.IActionResult Refuse(HttpContext http)
    {
        http.Response.Headers.WWWAuthenticate = "Bearer";
        return new Microsoft.AspNetCore.Mvc.ContentResult
        {
            StatusCode = 401, ContentType = Area == "scim/v2" ? ScimResources.MediaType : "application/json",
            Content = ScimResources.Error(401, null, "Authentication is required.").ToJsonString(),
        };
    }
}
