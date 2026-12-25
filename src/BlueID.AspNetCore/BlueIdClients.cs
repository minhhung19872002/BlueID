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
/// <param name="Items">The objects of this page, as the directory API returns them (docs/05 8.3).</param>
/// <param name="NextCursor">The cursor of the next page; null on the last page.</param>
public sealed record DirectoryPage(IReadOnlyList<JsonElement> Items, string? NextCursor);

/// <summary>One full delta round (docs/05 8.5): every changed object, and the token for next time.</summary>
/// <param name="Items">Each changed object once, in its latest state; removed ones as <c>{ "id", "@removed": { "reason" } }</c>.</param>
/// <param name="DeltaToken">Pass it to the next <see cref="IBlueIdDirectoryClient.DeltaAsync"/>; keep it with the data it brought.</param>
/// <param name="IsFullSync">
/// True when <see cref="Items"/> is the whole live set, not only changes: the first round, or a round restarted because the token
/// had expired (410). Then every object of yours that is not in <see cref="Items"/> no longer exists at BlueID — remove it.
/// </param>
public sealed record DeltaRound(IReadOnlyList<JsonElement> Items, string DeltaToken, bool IsFullSync = false);

/// <summary>
/// The directory API (docs/05 8) with the product's own application (client credentials, <c>directory.read.all</c> /
/// <c>directory.delta</c>). Registered by <see cref="BlueIdServiceCollectionExtensions.AddBlueId"/>; it reads the tenant of the
/// application itself — for each tenant the product serves use <see cref="IBlueIdTenants.Directory"/>.
/// </summary>
public interface IBlueIdDirectoryClient
{
    /// <summary>A user by id or sign-in name (<c>lan@acme.vn</c> or <c>upn:lan@acme.vn</c>); null when not found.</summary>
    /// <exception cref="BlueIdException">BlueID answered anything but 200 or 404.</exception>
    Task<JsonElement?> GetUserAsync(string idOrUpn, CancellationToken ct);

    /// <summary>One page of users (docs/05 8.2): <paramref name="filter"/> in BlueID's filter language, <paramref name="top"/> ≤ 999.</summary>
    /// <exception cref="BlueIdException">BlueID refused the request (bad filter, missing permission…).</exception>
    Task<DirectoryPage> ListUsersAsync(string? filter, string? cursor, int top, CancellationToken ct);

    /// <summary>
    /// Reads <c>users/delta</c>, <c>groups/delta</c> or <c>orgUnits/delta</c> (contract 1.20) to the end of the round, following
    /// every page. <paramref name="deltaToken"/> null = initial full sync. An expired token (410) starts a full sync by itself and
    /// says so with <see cref="DeltaRound.IsFullSync"/>.
    /// </summary>
    /// <param name="kind"><c>users</c>, <c>groups</c> or <c>orgUnits</c>.</param>
    /// <param name="deltaToken">The token of the previous round, or null for a full sync.</param>
    /// <param name="ct">Cancels the round (nothing is returned partly).</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="kind"/> is none of the three.</exception>
    /// <exception cref="BlueIdException">BlueID refused a page (the round is not returned partly).</exception>
    Task<DeltaRound> DeltaAsync(string kind, string? deltaToken, CancellationToken ct);
}

/// <summary>The default <see cref="IBlueIdDirectoryClient"/>: HTTP to <c>{issuer}directory/v1</c>, tokens from <see cref="BlueIdTokenClient"/>.</summary>
public sealed class BlueIdDirectoryClient : IBlueIdDirectoryClient
{
    private readonly IOptions<BlueIdOptions> _options;
    private readonly BlueIdTokenClient _tokens;
    private readonly IHttpClientFactory _http;
    private readonly string? _tenant;

    /// <summary>The client of the application's own tenant (what dependency injection builds).</summary>
    public BlueIdDirectoryClient(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http)
        : this(options, tokens, http, null)
    {
    }

    /// <summary>A client of one tenant the product serves (contract 1.19, docs/05 3.4); null = the application's own tenant.</summary>
    public BlueIdDirectoryClient(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http, string? tenantId)
    {
        _options = options;
        _tokens = tokens;
        _http = http;
        _tenant = tenantId;
    }

    /// <inheritdoc />
    public async Task<JsonElement?> GetUserAsync(string idOrUpn, CancellationToken ct)
    {
        // docs/05 8.4: a sign-in name is addressed as "upn:<address>".
        var key = idOrUpn.Contains('@', StringComparison.Ordinal) && !idOrUpn.StartsWith("upn:", StringComparison.Ordinal) ? "upn:" + idOrUpn : idOrUpn;
        var (status, body) = await GetAsync($"users/{Uri.EscapeDataString(key)}", "directory.read.all", ct);
        return status == HttpStatusCode.NotFound ? null : body.GetProperty("data").Clone();
    }

    /// <inheritdoc />
    public async Task<DirectoryPage> ListUsersAsync(string? filter, string? cursor, int top, CancellationToken ct)
    {
        var q = $"users?top={top}" + (filter is null ? "" : "&filter=" + Uri.EscapeDataString(filter)) + (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
        var (_, body) = await GetAsync(q, "directory.read.all", ct);
        var data = body.GetProperty("data");
        return new DirectoryPage(data.GetProperty("items").EnumerateArray().Select(x => x.Clone()).ToList(),
            data.GetProperty("nextCursor").ValueKind == JsonValueKind.String ? data.GetProperty("nextCursor").GetString() : null);
    }

    /// <inheritdoc />
    public async Task<DeltaRound> DeltaAsync(string kind, string? deltaToken, CancellationToken ct)
    {
        if (kind is not ("users" or "groups" or "orgUnits"))
        {
            throw new ArgumentOutOfRangeException(nameof(kind), kind, "users, groups or orgUnits");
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
                // docs/05 8.5: the token expired; start again from a full sync (IsFullSync tells the caller).
                return await DeltaAsync(kind, null, ct);
            }

            var data = body.GetProperty("data");
            items.AddRange(data.GetProperty("items").EnumerateArray().Select(x => x.Clone()));
            if (data.GetProperty("nextCursor").ValueKind == JsonValueKind.String)
            {
                cursor = data.GetProperty("nextCursor").GetString();
                continue;
            }

            return new DeltaRound(items, data.GetProperty("deltaToken").GetString()!, deltaToken is null);
        }
    }

    private async Task<(HttpStatusCode Status, JsonElement Body)> GetAsync(string path, string scope, CancellationToken ct)
    {
        var o = _options.Value;
        var token = await _tokens.GetAsync(o.IssuerWithSlash + "directory", scope, _tenant, ct);
        using var client = _http.CreateClient(BlueIdDefaults.HttpClient);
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

/// <summary>A subscription of a tenant to one of the product's SKUs (docs/05 10, <c>GET /internal/v1/tenants</c>).</summary>
/// <param name="Sku">The SKU, one of the product's resource.</param>
/// <param name="Seats">Seats bought.</param>
/// <param name="ValidFrom">Start of the subscription.</param>
/// <param name="ValidTo">End of the subscription; null = no end date.</param>
/// <param name="Trial">A trial subscription.</param>
/// <param name="Limits">Contract 1.20: the SKU's named limits for this tenant (the product's defaults, overridden by the subscription).</param>
public sealed record BlueIdSubscription(string Sku, int Seats, DateTimeOffset ValidFrom, DateTimeOffset? ValidTo, bool Trial, IReadOnlyDictionary<string, long> Limits);

/// <summary>
/// A tenant the product serves: active or trial, with a live subscription of one of the product's SKUs (docs/05 3.4) — or, only when asked for,
/// a suspended one.
/// </summary>
/// <param name="Id">The tenant id (<c>tid</c>).</param>
/// <param name="Name">The tenant's name.</param>
/// <param name="Status"><c>ACTIVE</c> or <c>TRIAL</c>; <c>SUSPENDED</c> only with <c>includeSuspended</c> (treat other values as "other", docs/05 1).</param>
/// <param name="Subscriptions">Its live subscriptions of the product's SKUs.</param>
public sealed record BlueIdServedTenant(string Id, string Name, string Status, IReadOnlyList<BlueIdSubscription> Subscriptions)
{
    /// <summary>
    /// Contract 1.80: the organisation's short name, for addresses such as <c>acme.site.example</c>. It can change (event <c>tenant.slug_changed</c>):
    /// key data by <see cref="Id"/>. Null from a BlueID older than 1.80.
    /// </summary>
    public string? Slug { get; init; }

    /// <summary>Contract 1.80: short names the organisation had before, oldest first; never given to another one, so old links can lead to it.</summary>
    public IReadOnlyList<string> FormerSlugs { get; init; } = [];
}

/// <summary>A page of <see cref="IBlueIdTenants.ListAsync(string?, CancellationToken)"/>.</summary>
/// <param name="Items">The tenants of this page, ordered by id.</param>
/// <param name="NextCursor">The cursor of the next page; null on the last page.</param>
public sealed record ServedTenantsPage(IReadOnlyList<BlueIdServedTenant> Items, string? NextCursor);

/// <summary>
/// Contract 1.19 (R5): a platform product reads each tenant it serves. Needs the scopes <c>internal.tenants.read</c>,
/// <c>directory.read.all</c> and <c>directory.delta</c> on the product's application (Blue products have them).
/// </summary>
public interface IBlueIdTenants
{
    /// <summary>One page of the tenants the product serves, with their subscriptions (<c>GET /internal/v1/tenants</c>).</summary>
    /// <exception cref="BlueIdException">BlueID refused the request.</exception>
    Task<ServedTenantsPage> ListAsync(string? cursor, CancellationToken ct);

    /// <summary>
    /// Contract 1.70: as <see cref="ListAsync(string?, CancellationToken)"/>; with <paramref name="includeSuspended"/> also the suspended tenants that hold
    /// or held a subscription of the product (<c>Status</c> = <c>SUSPENDED</c>, perhaps without a live subscription). For catching up after missed
    /// events: a tenant that is absent is not suspended, only not served. Their directory cannot be read.
    /// </summary>
    Task<ServedTenantsPage> ListAsync(string? cursor, bool includeSuspended, CancellationToken ct) =>
        includeSuspended ? throw new NotSupportedException("This implementation does not list suspended tenants.") : ListAsync(cursor, ct);

    /// <summary>
    /// The directory of one served tenant (client credentials with <c>tenant=&lt;tid&gt;</c>). Its calls throw
    /// <see cref="BlueIdException"/> once the tenant is no longer served (subscription ended, tenant suspended).
    /// </summary>
    IBlueIdDirectoryClient Directory(string tenantId);
}

/// <summary>The default <see cref="IBlueIdTenants"/>.</summary>
public sealed class BlueIdTenants(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http) : IBlueIdTenants
{
    /// <inheritdoc />
    public Task<ServedTenantsPage> ListAsync(string? cursor, CancellationToken ct) => ListAsync(cursor, false, ct);

    /// <inheritdoc />
    public async Task<ServedTenantsPage> ListAsync(string? cursor, bool includeSuspended, CancellationToken ct)
    {
        var o = options.Value;
        var token = await tokens.GetAsync(o.IssuerWithSlash + "directory", "internal.tenants.read", ct);
        using var client = http.CreateClient(BlueIdDefaults.HttpClient);
        using var req = new HttpRequestMessage(HttpMethod.Get, o.IssuerWithSlash + "internal/v1/tenants?top=200" + (includeSuspended ? "&includeSuspended=true" : "") +
            (cursor is null ? "" : "&cursor=" + Uri.EscapeDataString(cursor)));
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var res = await client.SendAsync(req, ct);
        var text = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
        {
            throw new BlueIdException($"Served tenants: {(int)res.StatusCode} {text}");
        }

        var data = JsonDocument.Parse(text).RootElement.GetProperty("data");
        var items = data.GetProperty("items").EnumerateArray().Select(t => new BlueIdServedTenant(
            t.GetProperty("id").GetString()!, t.GetProperty("name").GetString()!, t.GetProperty("status").GetString()!,
            t.GetProperty("subscriptions").EnumerateArray().Select(s => new BlueIdSubscription(
                s.GetProperty("sku").GetString()!, s.GetProperty("seats").GetInt32(), s.GetProperty("validFrom").GetDateTimeOffset(),
                s.GetProperty("validTo").ValueKind == JsonValueKind.Null ? null : s.GetProperty("validTo").GetDateTimeOffset(), s.GetProperty("trial").GetBoolean(),
                s.TryGetProperty("limits", out var l) && l.ValueKind == JsonValueKind.Object
                    ? l.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetInt64(), StringComparer.Ordinal)
                    : new Dictionary<string, long>(StringComparer.Ordinal))).ToList())
        {
            Slug = t.TryGetProperty("slug", out var slug) ? slug.GetString() : null,
            FormerSlugs = t.TryGetProperty("formerSlugs", out var former) ? former.EnumerateArray().Select(x => x.GetString()!).ToList() : [],
        }).ToList();
        return new ServedTenantsPage(items, data.GetProperty("nextCursor").ValueKind == JsonValueKind.String ? data.GetProperty("nextCursor").GetString() : null);
    }

    /// <inheritdoc />
    public IBlueIdDirectoryClient Directory(string tenantId) => new BlueIdDirectoryClient(options, tokens, http, tenantId);
}

/// <summary>Result of an app-password check (docs/05 10).</summary>
/// <param name="Valid">The password is good for this product and the account may use it now.</param>
/// <param name="Sub">The person's <c>sub</c> when valid.</param>
/// <param name="Tid">The person's tenant when valid.</param>
/// <param name="AppPasswordId">Which app password matched (its revocation arrives as <c>user.credentials_changed</c>).</param>
/// <param name="Reason">When not valid: <c>invalid</c>, <c>locked</c>, <c>disabled_by_policy</c>, <c>blocked_by_policy</c>, <c>federated_domain</c> (treat others as "invalid").</param>
public sealed record AppPasswordResult(bool Valid, string? Sub, string? Tid, string? AppPasswordId, string? Reason);

/// <summary>Checks an app password for this product (IMAP, SMTP, CalDAV…) through <c>/internal/v1</c> (scope <c>internal.app_passwords.verify</c>).</summary>
public interface IBlueIdAppPasswords
{
    /// <summary>
    /// Asks BlueID whether <paramref name="password"/> is an app password of <paramref name="username"/> for this product. A wrong
    /// password is a result (<c>Valid = false</c>), not an exception; BlueID counts failures per account and per
    /// <paramref name="clientIp"/>, so always pass the client's address.
    /// </summary>
    /// <param name="username">The sign-in name or any address of the person.</param>
    /// <param name="password">The app password as typed (spaces and dashes are ignored by BlueID).</param>
    /// <param name="clientIp">The client's IP address (for BlueID's guessing limits); null only when unknown.</param>
    /// <param name="protocol">What the person uses (<c>imap</c>, <c>smtp</c>…), for BlueID's sign-in log.</param>
    /// <param name="ct">Cancels the call.</param>
    /// <exception cref="BlueIdException">BlueID could not answer (not a wrong password).</exception>
    Task<AppPasswordResult> VerifyAsync(string username, string password, string? clientIp, string protocol, CancellationToken ct);
}

/// <summary>The default <see cref="IBlueIdAppPasswords"/>.</summary>
public sealed class BlueIdAppPasswords(IOptions<BlueIdOptions> options, BlueIdTokenClient tokens, IHttpClientFactory http) : IBlueIdAppPasswords
{
    /// <inheritdoc />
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
/// Endpoint guards for MVC controllers (docs/05 11): a valid BlueID access token, not revoked, with <b>one of</b> the listed values in
/// <c>scp</c>/<c>scope</c>, <c>roles</c> or <c>lic</c>. Several attributes on one endpoint must <b>all</b> pass. No or bad token → 401
/// (<c>WWW-Authenticate: Bearer</c>; a revoked token gets <c>insufficient_claims</c>, docs/05 7.6); token without the value → 403.
/// </summary>
public abstract class BlueIdRequirementAttribute(string claim, string[] values) : Attribute, IAsyncAuthorizationFilter
{
    /// <summary>The accepted values: any one of them is enough.</summary>
    public IReadOnlyList<string> Values { get; } = values;

    /// <summary>Runs the check (called by MVC before the action).</summary>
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

    /// <summary>Whether <paramref name="p"/> carries one of <paramref name="values"/> in <paramref name="claim"/> (<c>scp</c> also reads <c>scope</c>; ordinal match).</summary>
    public static bool Has(ClaimsPrincipal p, string claim, IReadOnlyList<string> values)
    {
        var granted = claim == "scp"
            ? p.FindAll("scp").Concat(p.FindAll("scope")).SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            : p.FindAll(claim).Select(c => c.Value);
        return granted.Intersect(values, StringComparer.Ordinal).Any();
    }
}

/// <summary>Requires one of the delegated scopes (<c>scp</c>/<c>scope</c>), for example <c>[RequireScope("mail.read")]</c>; 403 with <c>insufficient_scope</c> otherwise.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireScopeAttribute(params string[] scopes) : BlueIdRequirementAttribute("scp", scopes);

/// <summary>Requires one of the application roles (<c>roles</c>), for example <c>[RequireRole("Mail.Admin")]</c>.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireRoleAttribute(params string[] roles) : BlueIdRequirementAttribute("roles", roles);

/// <summary>Requires one of the licences (<c>lic</c>), for example <c>[RequireLicense("mail.standard", "mail.premium")]</c>.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireLicenseAttribute(params string[] skus) : BlueIdRequirementAttribute("lic", skus);

/// <summary>
/// Requires one of the service plans (<c>plans</c>, contract 1.54), for example <c>[RequireServicePlan("mail.webmail")]</c>. Only for products that
/// declare <c>servicePlans</c>: without the declaration no token carries the claim and every request is refused.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireServicePlanAttribute(params string[] plans) : BlueIdRequirementAttribute("plans", plans);

/// <summary>The same guards for minimal APIs.</summary>
public static class BlueIdEndpointFilters
{
    /// <summary>
    /// <c>app.MapGet(...).RequireBlueId(scopes: ["mail.read"])</c>: a valid, unrevoked BlueID token (401 otherwise, with
    /// <c>insufficient_claims</c> when revoked); within each list one value is enough, and each given list must be satisfied (403).
    /// </summary>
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
/// <param name="AccessToken">The token for the target product (never longer-lived than the user's own, at most 15 minutes).</param>
/// <param name="ExpiresAt">When it expires (from <c>expires_in</c>); exchange again after that, do not cache past it.</param>
public sealed record ExchangedToken(string AccessToken, DateTimeOffset ExpiresAt);

/// <summary>
/// Token Exchange (RFC 8693, docs/05 9): call another product on behalf of the user whose access token this product
/// received. BlueID allows it only along exchange rules set by platform administrators.
/// </summary>
public interface IBlueIdTokenExchange
{
    /// <summary>Trades <paramref name="userAccessToken"/> (issued for this product) for one for <paramref name="targetResource"/>.</summary>
    /// <param name="userAccessToken">The user's access token this product received (its <c>aud</c> is this product).</param>
    /// <param name="targetResource">The identifier of the product to call.</param>
    /// <param name="scope">Scopes of the target to ask for; null = what the rule allows.</param>
    /// <param name="ct">Cancels the call.</param>
    /// <exception cref="BlueIdException">
    /// BlueID refused: no exchange rule (<c>invalid_target</c>), the user's token or session is no longer good (<c>invalid_grant</c>), a
    /// policy blocks it. Nothing is retried.
    /// </exception>
    Task<ExchangedToken> ExchangeAsync(string userAccessToken, string targetResource, string? scope, CancellationToken ct);
}

/// <summary>The default <see cref="IBlueIdTokenExchange"/>: one request to BlueID's token endpoint per call (no cache).</summary>
public sealed class BlueIdTokenExchange(IOptions<BlueIdOptions> options, IHttpClientFactory http,
    Microsoft.IdentityModel.Protocols.ConfigurationManager<Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectConfiguration> config, TimeProvider clock)
    : IBlueIdTokenExchange
{
    /// <inheritdoc />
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
