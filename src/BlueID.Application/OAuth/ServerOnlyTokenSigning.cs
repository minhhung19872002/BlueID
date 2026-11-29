using BlueID.Infrastructure.Security;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// Tokens only BlueID itself ever reads — refresh tokens, authorization codes, device and user codes, pushed-request tokens —
/// are signed with HMAC-SHA256 under a 256-bit key derived from the master key (purpose <c>openiddict-signing-internal</c>)
/// instead of the RSA-3072 key (docs/00 D27): they are already encrypted with a master-derived key, nobody outside BlueID
/// verifies them, and an RSA signature was a third of the CPU of a refresh. Access and identity tokens are untouched (RS256 or
/// the client's ES256, verified by products and clients through JWKS); the HMAC key is never published and is not in
/// <see cref="OpenIddictServerOptions.SigningCredentials"/> (OpenIddict would prefer it for access tokens).
/// Tokens issued before this change stay valid: the asymmetric keys keep validating them.
/// </summary>
public sealed class ServerOnlyTokenSigning(MasterKey master)
{
    private static readonly HashSet<string> ServerOnly =
    [
        TokenTypeIdentifiers.RefreshToken,
        TokenTypeIdentifiers.Private.AuthorizationCode,
        TokenTypeIdentifiers.Private.DeviceCode,
        TokenTypeIdentifiers.Private.UserCode,
        TokenTypeIdentifiers.Private.RequestToken,
    ];

    private readonly SymmetricSecurityKey _key = new(master.Derive("openiddict-signing-internal", 32)) { KeyId = "int-1" };

    public static readonly OpenIddictServerHandlerDescriptor SignDescriptor = OpenIddictServerHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
        .UseSingletonHandler<Sign>()
        .SetOrder(OpenIddictServerHandlers.Protection.AttachSecurityCredentials.Descriptor.Order + 2)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    public static readonly OpenIddictServerHandlerDescriptor ValidateDescriptor = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
        .UseSingletonHandler<Validate>()
        .SetOrder(OpenIddictServerHandlers.Protection.ResolveTokenValidationParameters.Descriptor.Order + 1)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    public sealed class Sign(ServerOnlyTokenSigning signing) : IOpenIddictServerHandler<GenerateTokenContext>
    {
        public ValueTask HandleAsync(GenerateTokenContext context)
        {
            if (ServerOnly.Contains(context.TokenType))
            {
                context.SigningCredentials = new SigningCredentials(signing._key, SecurityAlgorithms.HmacSha256);
            }

            return ValueTask.CompletedTask;
        }
    }

    /// <summary>Accepts the HMAC key only where a server-only token may be presented.</summary>
    public sealed class Validate(ServerOnlyTokenSigning signing) : IOpenIddictServerHandler<ValidateTokenContext>
    {
        public ValueTask HandleAsync(ValidateTokenContext context)
        {
            if (context.ValidTokenTypes.Count != 0 && !context.ValidTokenTypes.Overlaps(ServerOnly))
            {
                return ValueTask.CompletedTask;
            }

            // A copy: the parameters may be shared by every validation of this node.
            var parameters = context.TokenValidationParameters.Clone();
            parameters.IssuerSigningKeys = [.. parameters.IssuerSigningKeys ?? [], signing._key];
            parameters.ValidAlgorithms = parameters.ValidAlgorithms is null ? null : [.. parameters.ValidAlgorithms, SecurityAlgorithms.HmacSha256];
            context.TokenValidationParameters = parameters;
            return ValueTask.CompletedTask;
        }
    }
}
