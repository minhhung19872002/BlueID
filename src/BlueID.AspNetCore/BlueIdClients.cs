using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BlueID.AspNetCore;

/// <summary>A page of a directory list (docs/05 8.2).</summary>
public sealed record DirectoryPage(IReadOnlyList<JsonElement> Items, string? NextCursor);

/// <summary>One full delta round (docs/05 8.5): every changed object, and the token for next time.</summary>
public sealed record DeltaRound(IReadOnlyList<JsonElement> Items, string DeltaToken);

/// <summary>The directory API (docs/05 8) with the product's own client (directory.read.all / directory.delta).</summary>
public interface IBlueIdDirectoryClient
{
    /// <summary>A user by id or sign-in name (lan@acme.vn or upn:lan@acme.vn); null when not found.</summary>
    Task<JsonElement?> GetUserAsync(string idOrUpn, CancellationToken ct);

    Task<DirectoryPage> ListUsersAsync(string? filter, string? cursor, int top, CancellationToken ct);

    /// <summary>Reads users/delta or groups/delta to the end; <paramref name="deltaToken"/> null = full initial sync.</summary>
    Task<DeltaRound> DeltaAsync(string kind, string? deltaToken, CancellationToken ct);
}

public sealed class BlueIdDirectoryClient(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http) : IBlueIdDirectoryClient
{
    public async Task<JsonElement?> GetUserAsync(string idOrUpn, CancellationToken ct)
    {
        // docs/05 8.4: a sign-in name is addressed as "upn:<address>".
        var key = idOrUpn.Contains('@', StringComparison.Ordinal) && !idOrUpn.StartsWith("upn:", StringComparison.Ordinal) ? "upn:" + idOrUpn : idOrUpn;
        var (status, body) = await GetAsync($"users/{Uri.EscapeDataString(key)}", "directory.read.all", ct);
        return status == HttpStatusCode.NotFound ? null : body.GetProperty("data").Clone();
    }

    public async Task<DirectoryPage> ListUsersAsync(string? filter, string? cursor, int top, CancellationToken ct)
    {
        var q = $"users?top={top}" + (filter is null ? "" : "&filter=" + Uri.EscapeDataString(filter)) + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
        var (_, body) = await GetAsync(q, "directory.read.all", ct);
        var data = body.GetProperty("data");
        return new DirectoryPage(data.GetProperty("items").EnumerateArray().Select(x => x.Clone()).ToList(),
            data.GetProperty("nextCursor").ValueKind == JsonValueKind.String ? data.GetProperty("nextCursor").GetString() : null);
    }

    public async Task<DeltaRound> DeltaAsync(string kind, string? deltaToken, CancellationToken ct)
    {
        if (kind is not ("users" or "groups"))
        {
            throw new ArgumentOutOfRangeException(nameof(kind));
        }

        var items = new List<JsonElement>();
        string? cursor = null;
        while (true)
        {
            var q = $"{kind}/delta?top=500" + (deltaToken is null ? "" : "&deltaToken=" + Uri.EscapeDataString(deltaToken)) +
                    (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
            var (status, body) = await GetAsync(q, "directory.delta", ct);
            if (status == HttpStatusCode.Gone)
            {
                // docs/05 8.5: the token expired; start again from a full sync.
                return await DeltaAsync(kind, null, ct);
            }

            var data = body.GetProperty("data");
            items.AddRange(data.GetProperty("items").EnumerateArray().Select(x => x.Clone()));
            if (data.GetProperty("nextCursor").ValueKind == JsonValueKind.String)
            {
                cursor = data.GetProperty("nextCursor").GetString();
                continue;
            }

            return new DeltaRound(items, data.GetProperty("deltaToken").GetString()!);
        }
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> GetAsync(string path, string scope, CancellationToken ct)
    {
        var o = options.Value;
        var token = await tokens.GetAsync(o.IssuerWithSlash + "directory", scope, ct);
        using var client = http.CreateClient(BlueIdDefaults.HttpClient);
        using var req = new HttpRequestMessage(HttpMethod.Get, o.IssuerWithSlash + "directory/v1/" + path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var res = await client.SendAsync(req, ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode && res.StatusCode is not (HttpStatusCode.NotFound or HttpStatusCode.Gone))
        {
            throw new BlueIdException($"Directory API {path}: {(int)res.StatusCode} {text}");
        }

        return (res.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
    }
}

/// <summary>Result of an app-password check (docs/05 10).</summary>
public sealed record AppPasswordResult(bool Valid, string? Sub, string? Tid, string? AppPasswordId, string? Reason);

/// <summary>Checks an app password for this product (IMAP, SMTP, CalDAV…) through /internal/v1.</summary>
public interface IBlueIdAppPasswords
{
    Task<AppPasswordResult> VerifyAsync(string username, string password, string? clientIp, string protocol, CancellationToken ct);
}

public sealed class BlueIdAppPasswords(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http) : IBlueIdAppPasswords
{
    public async Task<AppPasswordResult> VerifyAsync(string username, string password, string? clientIp, string protocol, CancellationToken ct)
    {
        var o = options.Value;
        var token = await tokens.GetAsync(o.IssuerWithSlash + "directory", "internal.app_passwords.verify", ct);
        using var client = http.CreateClient(BlueIdDefaults.HttpClient);
        using var req = new HttpRequestMessage(HttpMethod.Post, o.IssuerWithSlash + "internal/v1/app-passwords/verify")
        {
            Content = new StringContent(JsonSerializer.Serialize(new { username, password, clientIp, protocol }), Encoding.UTF8, "application/json"),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var res = await client.SendAsync(req, ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
        {
            throw new BlueIdException($"App password check: {(int)res.StatusCode} {text}");
        }

        var d = JsonDocument.Parse(text).RootElement.GetProperty("data");
        string? S(string n) => d.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        return new AppPasswordResult(d.GetProperty("valid").GetBoolean(), S("sub"), S("tid"), S("appPasswordId"), S("reason"));
    }
}

/// <summary>
/// Endpoint guards for products (docs/05 11): a valid BlueID access token, not revoked, with one of the listed values
/// in scp (delegated) / scope, roles, or lic. Unauthenticated → 401 (with insufficient_claims when revoked), lacking → 403.
/// </summary>
public abstract class BlueIdRequirementAttribute(string claim, string[] values) : Attribute, IAsyncAuthorizationFilter
{
    public IReadOnlyList<string> Values { get; } = values;

    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var principal = await context.HttpContext.AuthenticateBlueIdAsync();
        if (principal is null)
        {
            if (context.HttpContext.Items[BlueIdServiceCollectionExtensions.RevokedKey] is Revocation r)
            {
                context.HttpContext.Response.Headers.WWWAuthenticate = BlueIdServiceCollectionExtensions.Challenge(r);
            }
            else
            {
                context.HttpContext.Response.Headers.WWWAuthenticate = "Bearer";
            }

            context.Result = new UnauthorizedResult();
            return;
        }

        context.HttpContext.User = principal;
        if (!Has(principal, claim, Values))
        {
            context.HttpContext.Response.Headers.WWWAuthenticate = claim == "scp" ? $"Bearer error=\"insufficient_scope\", scope=\"{string.Join(' ', Values)}\"" : "Bearer";
            context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden);
        }
    }

    public static bool Has(ClaimsPrincipal p, string claim, IReadOnlyList<string> values)
    {
        var granted = claim == "scp"
            ? p.FindAll("scp").Concat(p.FindAll("scope")).SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            : p.FindAll(claim).Select(c => c.Value);
        return granted.Intersect(values, StringComparer.Ordinal).Any();
    }
}

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireScopeAttribute(params string[] scopes) : BlueIdRequirementAttribute("scp", scopes);

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireRoleAttribute(params string[] roles) : BlueIdRequirementAttribute("roles", roles);

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireLicenseAttribute(params string[] skus) : BlueIdRequirementAttribute("lic", skus);

/// <summary>The same guards for minimal APIs: <c>app.MapGet(...).RequireBlueId(scopes: ["mail.read"])</c>.</summary>
public static class BlueIdEndpointFilters
{
    public static TBuilder RequireBlueId<TBuilder>(this TBuilder builder, string[]? scopes = null, string[]? roles = null, string[]? licenses = null)
        where TBuilder : Microsoft.AspNetCore.Builder.IEndpointConventionBuilder =>
        Microsoft.AspNetCore.Http.EndpointFilterExtensions.AddEndpointFilter(builder, async (ctx, next) =>
        {
            var http = ctx.HttpContext;
            var principal = await http.AuthenticateBlueIdAsync();
            if (principal is null)
            {
                http.Response.Headers.WWWAuthenticate = http.Items[BlueIdServiceCollectionExtensions.RevokedKey] is Revocation r
                    ? BlueIdServiceCollectionExtensions.Challenge(r) : "Bearer";
                return Results.Unauthorized();
            }

            http.User = principal;
            if ((scopes is { Length: > 0 } && !BlueIdRequirementAttribute.Has(principal, "scp", scopes)) ||
                (roles is { Length: > 0 } && !BlueIdRequirementAttribute.Has(principal, "roles", roles)) ||
                (licenses is { Length: > 0 } && !BlueIdRequirementAttribute.Has(principal, "lic", licenses)))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            return await next(ctx);
        });
}

/// <summary>An access token obtained by Token Exchange, with its expiry.</summary>
public sealed record ExchangedToken(string AccessToken, DateTimeOffset ExpiresAt);

/// <summary>
/// Token Exchange (RFC 8693, docs/05 9): call another product on behalf of the user whose access token this product
/// received. BlueID allows it only along exchange rules set by platform administrators.
/// </summary>
public interface IBlueIdTokenExchange
{
    Task<ExchangedToken> ExchangeAsync(string userAccessToken, string targetResource, string? scope, CancellationToken ct);
}

public sealed class BlueIdTokenExchange(IOptions<BlueIdOptions> options, IHttpClientFactory http,
    Microsoft.IdentityModel.Protocols.ConfigurationManager<Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectConfiguration> config, TimeProvider clock)
    : IBlueIdTokenExchange
{
    public async Task<ExchangedToken> ExchangeAsync(string userAccessToken, string targetResource, string? scope, CancellationToken ct)
    {
        var o = options.Value;
        var meta = await config.GetConfigurationAsync(ct);
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
            ["subject_token"] = userAccessToken,
            ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
            ["resource"] = targetResource,
            ["client_id"] = o.ClientId ?? throw new InvalidOperationException("BlueIdOptions.ClientId is required for calls to BlueID."),
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = BlueIdTokenClient.CreateAssertion(o, meta.Issuer),
        };
        if (!string.IsNullOrEmpty(scope))
        {
            form["scope"] = scope;
        }

        using var client = http.CreateClient(BlueIdDefaults.HttpClient);
        using var res = await client.PostAsync(meta.TokenEndpoint, new FormUrlEncodedContent(form), ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
        {
            // invalid_target: no exchange rule; invalid_grant: the user's token or session is no longer good.
            throw new BlueIdException($"Token exchange refused: {(int)res.StatusCode} {text}");
        }

        var d = JsonDocument.Parse(text).RootElement;
        var expiresIn = d.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 60;
        return new ExchangedToken(d.GetProperty("access_token").GetString()!, clock.GetUtcNow().AddSeconds(expiresIn));
    }
}
