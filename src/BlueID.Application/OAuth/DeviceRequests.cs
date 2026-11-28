using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// Device authorization requests (RFC 8628) follow the same target rules as the authorize endpoint (docs/05 3.2): the
/// resource and scopes are checked when the device asks, so a device never shows a code for a request that /device would
/// refuse anyway.
/// </summary>
public sealed class DeviceRequestTargets(OAuthTargets targets) : IOpenIddictServerHandler<ValidateDeviceAuthorizationRequestContext>
{
    public async ValueTask HandleAsync(ValidateDeviceAuthorizationRequestContext context)
    {
        var (_, error) = await targets.ValidateAsync(context.Request.GetScopes(), context.Request.GetResources(), context.CancellationToken);
        if (error is not null)
        {
            context.Reject(error.Error, error.Description);
        }
    }
}

/// <summary>
/// OpenIddict keeps the scopes of a device request but not its resource indicators (we disable its resource validation):
/// they are copied onto the principal stored with the device and user codes, so /device knows the audience.
/// </summary>
public sealed class DeviceRequestResources : IOpenIddictServerHandler<ProcessSignInContext>
{
    public ValueTask HandleAsync(ProcessSignInContext context)
    {
        if (context.EndpointType == OpenIddictServerEndpointType.DeviceAuthorization && context.Principal is { } principal && context.Request is { } request)
        {
            principal.SetResources(request.GetResources());
        }

        return default;
    }
}

/// <summary>
/// Replaces OpenIddict's Exchange.ValidateAuthorizedParty: codes, refresh tokens and device codes stay bound to the client
/// they were issued to (same rule), but a Token Exchange subject token is by definition another client's token
/// (RFC 8693); OidcController requires its audience to be the calling product instead (docs/05 9).
/// </summary>
public sealed class AuthorizedParty : IOpenIddictServerHandler<ValidateTokenRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
        .UseSingletonHandler<AuthorizedParty>()
        .SetOrder(OpenIddictServerHandlers.Exchange.ValidateAuthorizedParty.Descriptor.Order)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    public ValueTask HandleAsync(ValidateTokenRequestContext context)
    {
        if (context.Request.GrantType == OpenIddictConstants.GrantTypes.TokenExchange)
        {
            return default;
        }

        var principal = context.AuthorizationCodePrincipal ?? context.RefreshTokenPrincipal ?? context.DeviceCodePrincipal;
        var presenters = principal?.GetPresenters() ?? [];
        if (presenters.Length > 0 && (context.Request.ClientId is not { } clientId || !presenters.Contains(clientId, StringComparer.Ordinal)))
        {
            context.Reject(OpenIddictConstants.Errors.InvalidGrant, "The specified token cannot be used by this client application.");
        }

        return default;
    }
}
