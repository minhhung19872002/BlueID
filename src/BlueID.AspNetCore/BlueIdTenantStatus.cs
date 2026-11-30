using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace BlueID.AspNetCore;

/// <summary>What the product knows of one BlueID tenant (docs/05 7.7): null = the product does not count it.</summary>
/// <param name="Provisioned">The product has set the tenant up (its data exists).</param>
/// <param name="ActiveUsers">People using the product in that tenant; null = not counted.</param>
/// <param name="StorageBytes">Storage the tenant uses in the product; null = not counted.</param>
public sealed record BlueIdTenantStatus(bool Provisioned, long? ActiveUsers = null, long? StorageBytes = null);

/// <summary>The product answers BlueID's tenant status question (the platform operators' tenant page). Register one (scoped or singleton).</summary>
public interface IBlueIdTenantStatusProvider
{
    /// <summary>The status of <paramref name="tenantId"/>; called only after BlueID's question was verified. BlueID waits 5 seconds.</summary>
    Task<BlueIdTenantStatus> GetAsync(string tenantId, CancellationToken ct);
}

/// <summary>The tenant status endpoint of docs/05 7.7.</summary>
public static class BlueIdTenantStatusEndpoint
{
    /// <summary>The token type BlueID puts on the status question (never an access token, never a SET).</summary>
    public const string TokenType = "blueid-status+jwt";

    /// <summary>
    /// <c>GET {resource}/blueid/tenants/{tid}/status</c> (docs/05 7.7): BlueID asks with a short JWT signed by its keys (aud = this
    /// product's resource, tid = the tenant asked about, at most two minutes). 401 without a valid one; 200
    /// <c>{ "provisioned", "activeUsers", "storageBytes" }</c> otherwise; 404 when no <see cref="IBlueIdTenantStatusProvider"/> is
    /// registered. Register one.
    /// </summary>
    public static IEndpointConventionBuilder MapBlueIdTenantStatus(this IEndpointRouteBuilder app, string pattern = "/blueid/tenants/{tid}/status") =>
        app.MapGet(pattern, async (HttpContext http, string tid, IOptions<BlueIdOptions> options, ConfigurationManager<OpenIdConnectConfiguration> config,
            IServiceProvider services) =>
        {
            var auth = http.Request.Headers.Authorization.ToString();
            if (!auth.StartsWith("Bearer ", StringComparison.Ordinal))
            {
                return Results.Unauthorized();
            }

            var o = options.Value;
            var parameters = new TokenValidationParameters
            {
                ValidIssuer = o.IssuerWithSlash,
                ValidAudience = o.Resource,
                IssuerSigningKeys = (await config.GetConfigurationAsync(http.RequestAborted)).SigningKeys,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
                ValidTypes = [TokenType],
                RequireExpirationTime = true,
                ClockSkew = TimeSpan.FromSeconds(30),
            };
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(auth[7..], parameters);
            if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                // A key BlueID published since the last refresh: look again once.
                config.RequestRefresh();
                parameters.IssuerSigningKeys = (await config.GetConfigurationAsync(http.RequestAborted)).SigningKeys;
                result = await new JsonWebTokenHandler().ValidateTokenAsync(auth[7..], parameters);
            }

            if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt || !jwt.TryGetPayloadValue<string>("tid", out var asked) ||
                !string.Equals(asked, tid, StringComparison.Ordinal) || jwt.ValidTo - jwt.IssuedAt > TimeSpan.FromMinutes(2))
            {
                return Results.Unauthorized();
            }

            var provider = services.GetService<IBlueIdTenantStatusProvider>();
            if (provider is null)
            {
                return Results.NotFound();
            }

            var status = await provider.GetAsync(tid, http.RequestAborted);
            return Results.Json(new { provisioned = status.Provisioned, activeUsers = status.ActiveUsers, storageBytes = status.StorageBytes });
        });
}
