using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using BlueID.Infrastructure.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

public static class OAuthServer
{
    public const string ConfigurationPath = ".well-known/openid-configuration";
    public const string AuthorizationServerMetadataPath = ".well-known/oauth-authorization-server";
    public const string JwksPath = ".well-known/jwks.json";

    /// <summary>OpenIddict core (stores) and the key ring: every process, so the registry and keys work everywhere.</summary>
    public static IServiceCollection AddBlueIdOAuthCore(this IServiceCollection services, IConfiguration config)
    {
        services.AddSingleton(MasterKey.Load(config));
        services.AddSingleton<KeyRing>();
        services.AddOpenIddict().AddCore(o =>
        {
            o.UseEntityFrameworkCore().UseDbContext<BlueIdDbContext>().ReplaceDefaultEntities<Guid>();
            // RFC 8252 §7.3: any port for registered loopback IP redirects (docs/05 4).
            o.ReplaceApplicationManager(typeof(BlueIdApplicationManager<>));
        });
        services.AddScoped<ApplicationRegistry>();
        services.AddScoped<BackchannelLogoutQueue>();
        services.AddSingleton<ServerOnlyTokenSigning>();
        // The tenant status question to the products (docs/05 7.7), asked from the admin API: operator-registered URLs, like events.
        services.AddHttpClient(Features.Tenants.GetTenantProductStatusHandler.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(10))
            .ConfigurePrimaryHttpMessageHandler(sp => WithDevHosts(new SocketsHttpHandler { AllowAutoRedirect = false },
                Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment(sp.GetRequiredService<Microsoft.Extensions.Hosting.IHostEnvironment>())
                    ? config["BID_DEV_HOSTS"] : null));
        return services;
    }

    /// <summary>
    /// The OAuth 2.0 / OIDC server (PROMPT 3, docs/05 2-6). Only what the contract lists is enabled; everything else is
    /// refused with the standard error (implicit, hybrid, password, PKCE plain, client_secret_post...).
    /// </summary>
    public static IServiceCollection AddBlueIdOAuthServer(this IServiceCollection services, BidSettings settings, bool plainHttpAllowed, bool conformanceMode,
        string? devHosts = null)
    {
        services.AddOpenIddict().AddServer(o =>
        {
            o.SetIssuer(new Uri(settings.Issuer + "/"));
            o.SetAuthorizationEndpointUris("connect/authorize")
                .SetPushedAuthorizationEndpointUris("connect/par")
                .SetDeviceAuthorizationEndpointUris("connect/device")
                .SetEndUserVerificationEndpointUris("device")
                .SetTokenEndpointUris("connect/token")
                .SetUserInfoEndpointUris("connect/userinfo")
                .SetEndSessionEndpointUris("connect/logout")
                .SetIntrospectionEndpointUris("connect/introspect")
                .SetRevocationEndpointUris("connect/revoke")
                .SetConfigurationEndpointUris(ConfigurationPath, AuthorizationServerMetadataPath)
                .SetJsonWebKeySetEndpointUris(JwksPath);
            o.AllowAuthorizationCodeFlow().AllowRefreshTokenFlow().AllowClientCredentialsFlow()
                // docs/05 9: product → product on a user's behalf, only along exchange rules (OidcController decides).
                .AllowTokenExchangeFlow()
                // RFC 8628 for clients registered with the device_code grant; /device asks the person (Pages/Device).
                .AllowDeviceAuthorizationFlow();
            o.RegisterScopes([.. ApplicationRegistry.OidcScopes]);
            o.RegisterClaims(Claims.Subject, TokenClaims.Tenant, TokenClaims.Session, TokenClaims.AccountKind, TokenClaims.HomeTenant, TokenClaims.IdentityType,
                Claims.AuthenticationTime, Claims.AuthenticationMethodReference, Claims.AuthenticationContextReference, Claims.Name, Claims.GivenName,
                Claims.FamilyName, Claims.PreferredUsername, Claims.Email, Claims.EmailVerified, Claims.Locale, Claims.Zoneinfo, TokenClaims.HourCycle);
            o.SetAccessTokenLifetime(TimeSpan.FromMinutes(15))
                .SetIdentityTokenLifetime(TimeSpan.FromMinutes(15))
                .SetAuthorizationCodeLifetime(TimeSpan.FromSeconds(60))
                // Rolling refresh tokens, 14 days without use (sliding); the 90-day cap is checked at the token endpoint.
                .SetRefreshTokenLifetime(TimeSpan.FromDays(14))
                // A refresh token is good for exactly one exchange: a second use revokes the whole chain (PROMPT 3).
                .SetRefreshTokenReuseLeeway(TimeSpan.Zero);
            // Resources live in apps.resources and are added at run time; OidcController validates the resource parameter
            // itself (unknown, more than one, scope of another resource) and the client's rsrc: permission is still checked.
            o.DisableResourceValidation();
            // Products read access tokens (RFC 9068 JWT, signed, not encrypted).
            o.DisableAccessTokenEncryption();
            // Request objects (OIDC Core 6) are not supported. OpenIddict refuses them while validating, and errors raised
            // while validating are never sent back to the client (the redirect URI counts as validated only afterwards).
            // OIDC Core 6.1 wants request_not_supported at the client: OidcController refuses them instead (BUG-014).
            o.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Authentication.ValidateRequestParameter.Descriptor);
            // RFC 8628 requests: same target rules as authorize; the resource travels with the device code.
            o.AddEventHandler<ValidateDeviceAuthorizationRequestContext>(b => b.UseScopedHandler<DeviceRequestTargets>());
            o.AddEventHandler<ProcessSignInContext>(b => b.UseSingletonHandler<DeviceRequestResources>()
                .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.ValidateSignInDemand.Descriptor.Order + 1));
            // Token Exchange (docs/05 9): the subject token was issued to another client by design; OidcController checks
            // that its audience is the calling product.
            o.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateAuthorizedParty.Descriptor);
            o.AddEventHandler(AuthorizedParty.Descriptor);
            // Contract 1.26 (docs/00 D62): an exchange to a tab API (api://…) is decided by its pre-authorization in OidcController.
            o.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateResourcePermissions.Descriptor);
            o.AddEventHandler(TabApis.ResourcePermissions.Descriptor);
            // BUG-128: in a Token Exchange the platform rule decides the scopes (OidcController), not the application's scope permissions.
            o.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateScopePermissions.Descriptor);
            o.AddEventHandler(ExchangePermissions.ScopePermissions.Descriptor);
            // Contract 1.23 (B-04, BUG-126): the admin center refreshes into a product's *.admin scope; OidcController decides.
            o.RemoveEventHandler(OpenIddict.Server.OpenIddictServerHandlers.Exchange.ValidateGrantedScopes.Descriptor);
            o.AddEventHandler(AdminCenterRefresh.GrantedScopes.Descriptor);
            o.AddEventHandler(AdminCenterRefresh.KeepGrant.Descriptor);
            o.AddEventHandler<ValidateTokenContext>(b => b.UseInlineHandler(ctx =>
            {
                if (ctx.Transaction.Request is { GrantType: GrantTypes.TokenExchange, SubjectToken: { } subject } && ctx.Token == subject)
                {
                    ctx.DisablePresenterValidation = true;
                }

                return default;
            }).SetOrder(OpenIddict.Server.OpenIddictServerHandlers.Protection.ValidatePresenters.Descriptor.Order - 1));
            // docs/00 D20: ES256 for applications registered with it.
            o.AddEventHandler(PerClientSigning.Descriptor);
            o.AddEventHandler(TokenIssueTransaction.BeginDescriptor);
            o.AddEventHandler(TokenIssueTransaction.CommitDescriptor);
            o.AddEventHandler(IdentityTokenWithoutEntry.Descriptor);
            o.AddEventHandler(ServerOnlyTokenSigning.SignDescriptor);
            o.AddEventHandler(ServerOnlyTokenSigning.ValidateDescriptor);
            // BUG-024: the form_post page works under the strict CSP.
            o.AddEventHandler(FormPostResponse.Descriptor);
            // docs/00 D15: a reused refresh token also ends its BlueID session (user.sessions_revoked to products).
            o.AddEventHandler<ValidateTokenContext>(b => b.UseScopedHandler<RefreshReuseEvents>()
                .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 1));
            // PROMPT 6.5: expired client secrets are refused everywhere.
            o.AddEventHandler<ProcessAuthenticationContext>(b => b.UseScopedHandler<ClientSecretExpiry>()
                .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.ValidateAuthenticationDemand.Descriptor.Order + 2));
            // docs/00 D81: a tenant application's certificate must be named by the assertion and still valid.
            o.AddEventHandler<ProcessAuthenticationContext>(b => b.UseScopedHandler<ClientCertificateCheck>()
                .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.ValidateAuthenticationDemand.Descriptor.Order + 4));
            // Introspection reports a token inactive once its session no longer holds (BUG-108).
            o.AddEventHandler<ValidateIntrospectionRequestContext>(b => b.UseScopedHandler<IntrospectionSessionCheck>().SetOrder(int.MaxValue - 100_000));
            // docs/05 4: a client assertion once, at every endpoint (BUG-106).
            o.AddEventHandler<ProcessAuthenticationContext>(b => b.UseScopedHandler<ClientAssertionOnce>()
                .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.ValidateAuthenticationDemand.Descriptor.Order + 3));
            // docs/00 D16: client_secret_post only for applications registered with it.
            o.AddEventHandler<ProcessAuthenticationContext>(b => b.UseScopedHandler<ClientSecretPostGuard>()
                .SetOrder(OpenIddict.Server.OpenIddictServerHandlers.ValidateAuthenticationDemand.Descriptor.Order + 1));
            o.AddEventHandler<HandleConfigurationRequestContext>(b => b.UseInlineHandler(ctx =>
            {
                ctx.Metadata["backchannel_logout_supported"] = true;
                ctx.Metadata["backchannel_logout_session_supported"] = true;
                ctx.Metadata["acr_values_supported"] = System.Text.Json.JsonSerializer.SerializeToElement(new[] { TokenClaims.AcrSingleFactor, TokenClaims.AcrMultiFactor, TokenClaims.AcrPhishingResistant });
                // Request objects are not supported: no algorithm at all (request_parameter_supported is false too).
                ctx.Metadata["request_object_signing_alg_values_supported"] = System.Text.Json.JsonSerializer.SerializeToElement(Array.Empty<string>());
                return default;
            }));
            o.AddEventHandler<ApplyConfigurationResponseContext>(b => b.UseInlineHandler(ctx =>
            {
                // Not defined by RFC 9126 / RFC 8414 (the conformance suite flags it); OpenIddict adds it late, so it is
                // removed from the response just before it is written.
                ctx.Response.RemoveParameter("pushed_authorization_request_endpoint_auth_methods_supported");
                // Same for the device endpoint (not in RFC 8628 / RFC 8414; BUG-027).
                ctx.Response.RemoveParameter("device_authorization_endpoint_auth_methods_supported");
                return default;
            }).SetOrder(int.MinValue + 100_000));
            var aspnet = o.UseAspNetCore()
                .EnableAuthorizationEndpointPassthrough()
                .EnableTokenEndpointPassthrough()
                .EnableEndUserVerificationEndpointPassthrough()
                .EnableUserInfoEndpointPassthrough()
                .EnableEndSessionEndpointPassthrough()
                // OpenIddict decides whether an error can go back to the client; when it cannot (no valid redirect_uri,
                // missing response_type...), it leaves the body empty and BlueID.Web shows its translated error page.
                .EnableStatusCodePagesIntegration();
            if (plainHttpAllowed)
            {
                aspnet.DisableTransportSecurityRequirement();
            }
        });
        services.AddSingleton<KeyRingServerOptions>();
        services.AddSingleton<IConfigureOptions<OpenIddictServerOptions>>(sp => sp.GetRequiredService<KeyRingServerOptions>());
        services.AddSingleton<IOptionsChangeTokenSource<OpenIddictServerOptions>>(sp => sp.GetRequiredService<KeyRingServerOptions>());
        services.AddSingleton<IPostConfigureOptions<OpenIddictServerOptions>, ContractRestrictions>();
        services.AddHostedService<KeyRingRefresher>();
        services.AddSingleton<BackchannelLogoutSender>();
        if (settings.RunsBackgroundWork)
        {
            services.AddHostedService(sp => sp.GetRequiredService<BackchannelLogoutSender>());
        }

        services.AddHttpClient(BackchannelLogoutSender.HttpClientName, c => Limit(c, TimeSpan.FromSeconds(5), 1))
            .ConfigurePrimaryHttpMessageHandler(() => WithDevHosts(new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                // Conformance suite only (docs/00 D14): its back-channel endpoint has a self-signed certificate.
#pragma warning disable CA5359 // only when BID_CONFORMANCE_MODE=true, never in production (docs/00 D14)
                SslOptions = conformanceMode ? new System.Net.Security.SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true } : new(),
#pragma warning restore CA5359
            }, devHosts));
        // Customers' identity providers (PROMPT 6.9): discovery, JWKS and token requests.
        // URLs typed by tenant administrators: no internal addresses (SSRF guard, docs/00 D27).
        var allowedNetworks = Infrastructure.Net.OutboundGuard.ParseAllowed(settings.OutboundAllowedNetworks);
        services.AddHttpClient(Federation.OidcFederation.HttpClientName, c => Limit(c, TimeSpan.FromSeconds(10), 4))
            .ConfigurePrimaryHttpMessageHandler(() => Guarded(new SocketsHttpHandler { AllowAutoRedirect = false }, devHosts, allowedNetworks));
        services.AddSingleton<Federation.OidcFederation>();
        // Third-party applications (PROMPT 6.11): pushing assigned people into them over SCIM.
        services.AddHttpClient(Apps.OutboundScim.HttpClientName, c => Limit(c, TimeSpan.FromSeconds(30), 4))
            .ConfigurePrimaryHttpMessageHandler(() => Guarded(new SocketsHttpHandler { AllowAutoRedirect = false }, devHosts, allowedNetworks));
        services.AddSingleton<Apps.OutboundScim>();
        if (settings.RunsBackgroundWork)
        {
            services.AddHostedService(sp => sp.GetRequiredService<Apps.OutboundScim>());
        }

        // Log streams to the organisations' SIEM (docs/00 D101): addresses they type, so through the outbound guard.
        services.AddHttpClient(Monitoring.LogStreamPusher.HttpClientName, c => Limit(c, TimeSpan.FromSeconds(30), 1))
            .ConfigurePrimaryHttpMessageHandler(() => Guarded(new SocketsHttpHandler { AllowAutoRedirect = false }, devHosts, allowedNetworks));
        services.AddSingleton<Monitoring.LogStreamPusher>();
        if (settings.RunsBackgroundWork)
        {
            services.AddHostedService(sp => sp.GetRequiredService<Monitoring.LogStreamPusher>());
        }

        // Security events (PROMPT 2.4): pushed by the Web nodes, like back-channel logout.
        services.AddSingleton<Events.EventPusher>();
        if (settings.RunsBackgroundWork)
        {
            services.AddHostedService(sp => sp.GetRequiredService<Events.EventPusher>());
        }

        services.AddHttpClient(Events.EventPusher.HttpClientName, c => Limit(c, TimeSpan.FromSeconds(15), 1))
            .ConfigurePrimaryHttpMessageHandler(() => WithDevHosts(new SocketsHttpHandler { AllowAutoRedirect = false }, devHosts));
        return services;
    }

    /// <summary>Time and size of what the other side may answer: its answers are small, and an endless one must not fill BlueID's memory (BUG-178).</summary>
    private static void Limit(HttpClient client, TimeSpan timeout, int megabytes)
    {
        client.Timeout = timeout;
        client.MaxResponseContentBufferSize = megabytes * 1024L * 1024;
    }

    private static SocketsHttpHandler Guarded(SocketsHttpHandler h, string? devHosts, IReadOnlyList<System.Net.IPNetwork> allowed)
    {
        Infrastructure.Net.OutboundGuard.Apply(h, Infrastructure.Net.DevHosts.Parse(devHosts), allowed);
        return h;
    }

    private static SocketsHttpHandler WithDevHosts(SocketsHttpHandler h, string? devHosts)
    {
        Infrastructure.Net.DevHosts.Apply(h, Infrastructure.Net.DevHosts.Parse(devHosts));
        return h;
    }

    /// <summary>Removes what OpenIddict allows by default but the contract does not (docs/05 4).</summary>
    private sealed class ContractRestrictions : IPostConfigureOptions<OpenIddictServerOptions>
    {
        public void PostConfigure(string? name, OpenIddictServerOptions options)
        {
            options.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain);
            options.ClientAuthenticationMethods.Remove(ClientAuthenticationMethods.ClientSecretJwt);
            options.ResponseModes.Remove(ResponseModes.Fragment);
        }
    }
}
