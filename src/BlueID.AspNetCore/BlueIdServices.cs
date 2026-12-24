using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.AspNetCore;

/// <summary>How a product talks to BlueID (docs/05 11).</summary>
public sealed class BlueIdOptions
{
    /// <summary>BlueID's issuer, as in its discovery document (with or without the trailing "/").</summary>
    public string Issuer { get; set; } = "";

    /// <summary>The product's resource identifier: the "aud" of its access tokens and SETs.</summary>
    public string Resource { get; set; } = "";

    /// <summary>The product's own client (client credentials with private_key_jwt) for the directory, internal API and polling.</summary>
    public string? ClientId { get; set; }

    /// <summary>PEM of the client's RSA or EC private key (its public half is registered in BlueID).</summary>
    public string? PrivateKeyPem { get; set; }

    /// <summary>The <c>kid</c> of that key in the JWKS registered at BlueID (the client assertion's header names it).</summary>
    public string? KeyId { get; set; }

    /// <summary>The bearer token BlueID sends with pushed SETs (eventAuth = bearer), if configured; checked in fixed time.</summary>
    public string? EventBearerToken { get; set; }

    /// <summary>Fetch events by polling (RFC 8936) as well as receiving pushes — the fallback of docs/05 7.4.</summary>
    public bool PollEvents { get; set; }

    /// <summary>
    /// How long a revocation is kept: longer than an unused browser session (cookie) of the product stays valid, and never less than the
    /// longest access token lifetime, 60 minutes (docs/05 7.5). A cookie checked against revocations that are already forgotten would let a
    /// disabled person back in. The in-memory store forgets everything on a restart: a product with cookies registers a durable one.
    /// </summary>
    public TimeSpan RevocationRetention { get; set; } = TimeSpan.FromDays(31);

    /// <summary>Tests and special networks: the handler used to reach BlueID.</summary>
    public HttpMessageHandler? BackchannelHandler { get; set; }

    internal string IssuerWithSlash => Issuer.EndsWith('/') ? Issuer : Issuer + "/";
}

/// <summary>Names the package registers.</summary>
public static class BlueIdDefaults
{
    /// <summary>The authentication scheme of BlueID access tokens.</summary>
    public const string Scheme = "BlueID";

    /// <summary>The named <see cref="System.Net.Http.HttpClient"/> every call to BlueID goes through (configure proxies on it).</summary>
    public const string HttpClient = "BlueID";
}

/// <summary>Registration of the package.</summary>
public static class BlueIdServiceCollectionExtensions
{
    /// <summary>
    /// Token validation per docs/05 5.2 (RS256/ES256, typ at+jwt, exact issuer and audience, 60 s skew, keys from
    /// JWKS with rotation), revocations from security events (docs/05 7.5) answered with insufficient_claims (7.6), and
    /// the clients of the directory, the internal API and event polling. Shared stores (<see cref="IBlueIdRevocations"/>,
    /// <see cref="IBlueIdEventStore"/>) registered <b>before</b> this call are kept (TryAdd); otherwise the in-memory ones are used.
    /// </summary>
    public static IServiceCollection AddBlueId(this IServiceCollection services, Action<BlueIdOptions> configure)
    {
        services.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IBlueIdRevocations, InMemoryRevocations>();
        services.TryAddSingleton<IBlueIdEventStore, InMemoryEventStore>();
        services.TryAddSingleton<BlueIdEventProcessor>();
        services.TryAddSingleton<BlueIdTokenClient>();
        services.TryAddSingleton<IBlueIdDirectoryClient, BlueIdDirectoryClient>();
        services.TryAddSingleton<IBlueIdTenants, BlueIdTenants>();
        services.TryAddSingleton<IBlueIdAppPasswords, BlueIdAppPasswords>();
        services.TryAddSingleton<IBlueIdTokenExchange, BlueIdTokenExchange>();
        services.TryAddSingleton<BlueIdEventPoller>();
        services.AddHostedService(sp => sp.GetRequiredService<BlueIdEventPoller>());
        services.AddHttpClient(BlueIdDefaults.HttpClient).ConfigurePrimaryHttpMessageHandler(sp =>
            sp.GetRequiredService<IOptions<BlueIdOptions>>().Value.BackchannelHandler is { } h ? new NonDisposingHandler(h) : new SocketsHttpHandler());
        services.TryAddSingleton(sp =>
        {
            var o = sp.GetRequiredService<IOptions<BlueIdOptions>>().Value;
            var client = sp.GetRequiredService<IHttpClientFactory>().CreateClient(BlueIdDefaults.HttpClient);
            return new ConfigurationManager<OpenIdConnectConfiguration>(o.IssuerWithSlash + ".well-known/openid-configuration",
                new OpenIdConnectConfigurationRetriever(), new HttpDocumentRetriever(client) { RequireHttps = o.Issuer.StartsWith("https://", StringComparison.Ordinal) })
            {
                // A new signing key appears in JWKS 48 h before use; refresh often enough to see a rotation quickly.
                AutomaticRefreshInterval = TimeSpan.FromHours(1),
                RefreshInterval = TimeSpan.FromMinutes(1),
            };
        });

        services.AddAuthentication().AddJwtBearer(BlueIdDefaults.Scheme, _ => { });
        services.AddOptions<JwtBearerOptions>(BlueIdDefaults.Scheme)
            .Configure<IOptions<BlueIdOptions>, ConfigurationManager<OpenIdConnectConfiguration>>((jwt, blue, config) =>
            {
                var o = blue.Value;
                jwt.ConfigurationManager = config;
                jwt.MapInboundClaims = false;
                jwt.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = o.IssuerWithSlash,
                    ValidAudience = o.Resource,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
                    ValidTypes = ["at+jwt"],
                    ClockSkew = TimeSpan.FromSeconds(60),
                    NameClaimType = "name",
                    RoleClaimType = "roles",
                };
                jwt.Events = new JwtBearerEvents
                {
                    OnTokenValidated = async ctx =>
                    {
                        var revocations = ctx.HttpContext.RequestServices.GetRequiredService<IBlueIdRevocations>();
                        if (await revocations.CheckAsync(ctx.Principal!, ctx.HttpContext.RequestAborted) is { } revoked)
                        {
                            ctx.HttpContext.Items[RevokedKey] = revoked;
                            ctx.Fail("token revoked: " + revoked.Reason);
                        }
                    },
                    OnChallenge = ctx =>
                    {
                        if (ctx.HttpContext.Items[RevokedKey] is Revocation r)
                        {
                            // docs/05 7.6: the client asks BlueID for a token issued after the revocation.
                            ctx.HandleResponse();
                            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                            ctx.Response.Headers.WWWAuthenticate = Challenge(r);
                        }

                        return Task.CompletedTask;
                    },
                };
            });
        return services;
    }

    internal const string RevokedKey = "blueid.revoked";

    /// <summary>The <c>WWW-Authenticate</c> value of docs/05 7.6: <c>insufficient_claims</c> asking for a token with <c>nbf</c> after the revocation.</summary>
    public static string Challenge(Revocation r)
    {
        var claims = JsonSerializer.Serialize(new { access_token = new { nbf = new { essential = true, value = r.Toe.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture) } } });
        return $"Bearer error=\"insufficient_claims\", error_description=\"token revoked: {r.Reason}\", claims=\"{Base64UrlEncoder.Encode(claims)}\"";
    }

    /// <summary>The access token of the current request as a principal, or null (other schemes are left alone).</summary>
    public static async Task<ClaimsPrincipal?> AuthenticateBlueIdAsync(this HttpContext http)
    {
        var r = await http.AuthenticateAsync(BlueIdDefaults.Scheme);
        return r.Succeeded ? r.Principal : null;
    }

    private sealed class NonDisposingHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        // The handler belongs to whoever passed it in (tests share it): never dispose the inner handler.
        protected override void Dispose(bool disposing) => base.Dispose(false);
    }
}

/// <summary>A token issued before this moment, for this reason, is no longer accepted.</summary>
/// <param name="Reason"><c>user_disabled</c>, <c>user_deleted</c>, <c>password_changed</c>, <c>sessions_revoked</c>, <c>tenant_suspended</c>.</param>
/// <param name="Toe">The event's time: user revocations refuse tokens with <c>iat</c> at or before it.</param>
public sealed record Revocation(string Reason, DateTimeOffset Toe);

/// <summary>
/// "This user / session / tenant was revoked at …" (docs/05 7.5), fed by security events, read on every request. The
/// default keeps it in memory; a product with several processes registers a shared implementation before <c>AddBlueId</c>
/// (docs/11 "Tham chiếu gói": PostgreSQL, Valkey) — a pushed event reaches one process only.
/// </summary>
/// <remarks>
/// Rules every implementation keeps (the in-memory one does, <c>Phase5PrimitivesTests</c>): a user revocation refuses tokens with
/// <c>iat</c> ≤ its time and never weakens (an older event does not replace a newer one); a session revocation refuses every token of
/// the session; a suspended tenant refuses every token of the tenant until resumed; user and session revocations may be forgotten after
/// <see cref="BlueIdOptions.RevocationRetention"/>, tenant ones are kept.
/// </remarks>
public interface IBlueIdRevocations
{
    /// <summary>The user's tokens issued at or before <paramref name="toe"/> are refused (user.disabled, user.deleted, password change, all sessions revoked).</summary>
    Task RevokeUserAsync(string tid, string sub, DateTimeOffset toe, string reason, CancellationToken ct);

    /// <summary>Every token of these sessions (<c>sid</c>) is refused.</summary>
    Task RevokeSessionsAsync(IEnumerable<string> sids, DateTimeOffset toe, string reason, CancellationToken ct);

    /// <summary>Every token of the tenant is refused until <see cref="ResumeTenantAsync"/> (tenant.suspended; tenant.deleted for good).</summary>
    Task SuspendTenantAsync(string tid, DateTimeOffset toe, CancellationToken ct);

    /// <summary>The tenant's tokens are accepted again (tenant.resumed); user and session revocations stay.</summary>
    Task ResumeTenantAsync(string tid, CancellationToken ct);

    /// <summary>The revocation that applies to a token, or null.</summary>
    Task<Revocation?> CheckAsync(ClaimsPrincipal token, CancellationToken ct);
}

/// <summary>The default <see cref="IBlueIdRevocations"/>: memory of this process only (one-process products, tests).</summary>
public sealed class InMemoryRevocations(IOptions<BlueIdOptions> options, TimeProvider clock) : IBlueIdRevocations
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Revocation> _users = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Revocation> _sessions = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Revocation> _tenants = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public Task RevokeUserAsync(string tid, string sub, DateTimeOffset toe, string reason, CancellationToken ct)
    {
        _users.AddOrUpdate(sub, new Revocation(reason, toe), (_, old) => toe >= old.Toe ? new Revocation(reason, toe) : old);
        Trim();
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task RevokeSessionsAsync(IEnumerable<string> sids, DateTimeOffset toe, string reason, CancellationToken ct)
    {
        foreach (var sid in sids)
        {
            _sessions[sid] = new Revocation(reason, toe);
        }

        Trim();
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task SuspendTenantAsync(string tid, DateTimeOffset toe, CancellationToken ct)
    {
        _tenants[tid] = new Revocation("tenant_suspended", toe);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ResumeTenantAsync(string tid, CancellationToken ct)
    {
        _tenants.TryRemove(tid, out _);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<Revocation?> CheckAsync(ClaimsPrincipal token, CancellationToken ct)
    {
        if (token.FindFirst("tid")?.Value is { } tid && _tenants.TryGetValue(tid, out var t))
        {
            return Task.FromResult<Revocation?>(t);
        }

        if (token.FindFirst("sid")?.Value is { } sid && _sessions.TryGetValue(sid, out var s))
        {
            return Task.FromResult<Revocation?>(s);
        }

        // docs/05 7.5: tokens issued at or before the event's time of event are refused.
        if (token.FindFirst("sub")?.Value is { } sub && _users.TryGetValue(sub, out var u) &&
            long.TryParse(token.FindFirst("iat")?.Value, out var iat) && DateTimeOffset.FromUnixTimeSeconds(iat) <= u.Toe)
        {
            return Task.FromResult<Revocation?>(u);
        }

        return Task.FromResult<Revocation?>(null);
    }

    private void Trim()
    {
        var before = clock.GetUtcNow() - options.Value.RevocationRetention;
        foreach (var d in new[] { _users, _sessions })
        {
            foreach (var (k, v) in d)
            {
                if (v.Toe < before)
                {
                    d.TryRemove(k, out _);
                }
            }
        }
    }
}

/// <summary>
/// Client credentials tokens of the product's own client (private_key_jwt, RFC 7523), cached per resource, scope and tenant until one
/// minute before expiry. Used by the package's clients; use it for calls of your own to BlueID.
/// </summary>
public sealed class BlueIdTokenClient(IOptions<BlueIdOptions> options, IHttpClientFactory http, ConfigurationManager<OpenIdConnectConfiguration> config,
    TimeProvider clock) : IDisposable
{
    private readonly SemaphoreSlim _lock = new(1, 1);

    /// <summary>Releases the cache lock.</summary>
    public void Dispose() => _lock.Dispose();
    private readonly Dictionary<string, (string Token, DateTimeOffset Until)> _cache = new(StringComparer.Ordinal);

    /// <summary>A token of the application's own tenant for <paramref name="resource"/> and <paramref name="scope"/>.</summary>
    /// <exception cref="BlueIdException">BlueID refused the request.</exception>
    public Task<string> GetAsync(string resource, string scope, CancellationToken ct) => GetAsync(resource, scope, null, ct);

    /// <summary>
    /// A token for <paramref name="resource"/> and <paramref name="scope"/>; with <paramref name="tenantId"/>, one that reads that served
    /// tenant's directory (contract 1.19, docs/05 3.4: directory resource, <c>directory.read.all</c> / <c>directory.delta</c> only).
    /// </summary>
    /// <exception cref="BlueIdException">BlueID refused the request (for a tenant: it is not served — no live subscription).</exception>
    public async Task<string> GetAsync(string resource, string scope, string? tenantId, CancellationToken ct)
    {
        var key = resource + " " + scope + " " + tenantId;
        await _lock.WaitAsync(ct);
        try
        {
            if (_cache.TryGetValue(key, out var c) && c.Until > clock.GetUtcNow())
            {
                return c.Token;
            }

            var o = options.Value;
            var meta = await config.GetConfigurationAsync(ct);
            using var client = http.CreateClient(BlueIdDefaults.HttpClient);
            var form = new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = o.ClientId ?? throw new InvalidOperationException("BlueIdOptions.ClientId is required for calls to BlueID."),
                ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ["client_assertion"] = CreateAssertion(o, meta.Issuer),
                ["resource"] = resource,
                ["scope"] = scope,
            };
            if (tenantId is not null)
            {
                form["tenant"] = tenantId;
            }

            using var res = await client.PostAsync(meta.TokenEndpoint, new FormUrlEncodedContent(form), ct);
            var body = await res.Content.ReadAsStringAsync(ct);
            if (!res.IsSuccessStatusCode)
            {
                throw new BlueIdException($"Token request refused: {(int)res.StatusCode} {body}");
            }

            using var doc = JsonDocument.Parse(body);
            var token = doc.RootElement.GetProperty("access_token").GetString()!;
            var expiresIn = doc.RootElement.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 300;
            _cache[key] = (token, clock.GetUtcNow().AddSeconds(Math.Max(0, expiresIn - 60)));
            return token;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>RFC 7523 client assertion with the explicit type BlueID requires (docs/05 4): RS256 or ES256 by the key, 2 minutes, unique jti.</summary>
    public static string CreateAssertion(BlueIdOptions o, string audience)
    {
        var pem = o.PrivateKeyPem ?? throw new InvalidOperationException("BlueIdOptions.PrivateKeyPem is required for calls to BlueID.");
        SecurityKey key;
        string alg;
        if (pem.Contains("EC PRIVATE KEY", StringComparison.Ordinal) || TryEc(pem, out _))
        {
            var ec = ECDsa.Create();
            ec.ImportFromPem(pem);
            key = new ECDsaSecurityKey(ec) { KeyId = o.KeyId };
            alg = SecurityAlgorithms.EcdsaSha256;
        }
        else
        {
            var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            key = new RsaSecurityKey(rsa) { KeyId = o.KeyId };
            alg = SecurityAlgorithms.RsaSha256;
        }

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = o.ClientId,
            Audience = audience,
            Expires = DateTime.UtcNow.AddMinutes(2),
            TokenType = "client-authentication+jwt",
            Claims = new Dictionary<string, object> { ["sub"] = o.ClientId!, ["jti"] = Guid.NewGuid().ToString("N") },
            SigningCredentials = new SigningCredentials(key, alg),
        });
    }

    private static bool TryEc(string pem, out ECDsa? ec)
    {
        ec = ECDsa.Create();
        try
        {
            ec.ImportFromPem(pem);
            return true;
        }
        catch (ArgumentException)
        {
            ec.Dispose();
            ec = null;
            return false;
        }
        catch (CryptographicException)
        {
            ec.Dispose();
            ec = null;
            return false;
        }
    }
}

/// <summary>BlueID refused or could not answer a call of the package (the message carries BlueID's status and error; never a secret).</summary>
public sealed class BlueIdException(string message) : Exception(message);

internal static class Fixed
{
    public static bool Equal(string a, string b) => CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}
