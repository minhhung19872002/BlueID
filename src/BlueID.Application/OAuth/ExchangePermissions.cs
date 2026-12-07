using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// BUG-128: in a Token Exchange the platform rule (<see cref="ExchangeRules"/>, docs/05 9) and the built-in exchanges decide the
/// target and its scopes, in OidcController. A product's application from the operator file holds permissions only for its own resource and the
/// directory, so OpenIddict's per-application scope and resource permissions refused every rule to another product. They are skipped for Token
/// Exchange only; every other grant keeps OpenIddict's checks unchanged.
/// </summary>
public static class ExchangePermissions
{
    public static bool IsExchange(ValidateTokenRequestContext context) =>
        context.Request.GrantType == OpenIddictConstants.GrantTypes.TokenExchange;

    /// <summary>Replaces OpenIddict's Exchange.ValidateScopePermissions (delegates to it for every other grant).</summary>
    public sealed class ScopePermissions(IOpenIddictApplicationManager applications) : IOpenIddictServerHandler<ValidateTokenRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; } = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
            .UseScopedHandler<ScopePermissions>()
            .SetOrder(OpenIddictServerHandlers.Exchange.ValidateScopePermissions.Descriptor.Order)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

        public ValueTask HandleAsync(ValidateTokenRequestContext context) =>
            IsExchange(context) ? ValueTask.CompletedTask : new OpenIddictServerHandlers.Exchange.ValidateScopePermissions(applications).HandleAsync(context);
    }
}
