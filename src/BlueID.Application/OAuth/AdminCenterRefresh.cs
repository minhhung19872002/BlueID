using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// Contract 1.23 (B-04, BUG-126): the admin center turns its sign-in into a token for one Blue product's resource with that product's
/// <c>*.admin</c> scope by refreshing with <c>resource=&lt;product&gt;</c>. The access token is for the product; the new refresh token keeps
/// the sign-in's grant (scopes and resource), so the chain goes on for the directory or another product. OidcController decides whether
/// the request qualifies; these handlers only make room for it in OpenIddict.
/// </summary>
public static class AdminCenterRefresh
{
    /// <summary>Transaction property: the grant the next refresh token keeps (set by OidcController for a cross-resource refresh).</summary>
    public const string KeptGrant = ".bid_kept_grant";

    public sealed record Grant(IReadOnlyList<string> Scopes, string? Resource);

    /// <summary>
    /// Replaces OpenIddict's Exchange.ValidateGrantedScopes: a token request may only ask for scopes it was granted — except, on a refresh,
    /// a product's admin scope, which the controller grants only to the admin center (and refuses with invalid_target otherwise).
    /// </summary>
    public sealed class GrantedScopes : IOpenIddictServerHandler<ValidateTokenRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; } = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
            .UseSingletonHandler<GrantedScopes>()
            .SetOrder(OpenIddictServerHandlers.Exchange.ValidateGrantedScopes.Descriptor.Order)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

        public ValueTask HandleAsync(ValidateTokenRequestContext context)
        {
            if (string.IsNullOrEmpty(context.Request.Scope) || (context.AuthorizationCodePrincipal ?? context.RefreshTokenPrincipal ?? context.DeviceCodePrincipal) is not { } principal ||
                !(context.Request.IsAuthorizationCodeGrantType() || context.Request.IsRefreshTokenGrantType() || context.Request.IsDeviceCodeGrantType()))
            {
                return default;
            }

            var granted = principal.GetScopes();
            var refresh = context.Request.IsRefreshTokenGrantType();
            if (context.Request.GetScopes().Any(s => !granted.Contains(s, StringComparer.Ordinal) &&
                    !(refresh && AdminCenter.ProductScopes.Values.Contains(s, StringComparer.Ordinal))))
            {
                context.Reject(OpenIddictConstants.Errors.InvalidGrant, "The specified 'scope' is invalid.");
            }

            return default;
        }
    }

    /// <summary>After OpenIddict copied the sign-in principal into the refresh token's: put the kept grant back.</summary>
    public sealed class KeepGrant : IOpenIddictServerHandler<ProcessSignInContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; } = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessSignInContext>()
            .UseSingletonHandler<KeepGrant>()
            .SetOrder(OpenIddictServerHandlers.PrepareRefreshTokenPrincipal.Descriptor.Order + 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

        public ValueTask HandleAsync(ProcessSignInContext context)
        {
            if (context.RefreshTokenPrincipal is { } refresh && context.Transaction.Properties.TryGetValue(KeptGrant, out var value) && value is Grant grant)
            {
                refresh.SetScopes(grant.Scopes);
                if (grant.Resource is null)
                {
                    refresh.SetResources([]);
                }
                else
                {
                    refresh.SetResources(grant.Resource);
                }
            }

            return default;
        }
    }
}
