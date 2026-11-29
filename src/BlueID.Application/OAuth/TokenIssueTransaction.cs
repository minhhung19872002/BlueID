using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace BlueID.Application.OAuth;

/// <summary>
/// One database transaction for what OpenIddict writes while issuing tokens at the token endpoint: the redeemed entry of the
/// code / refresh token and the new access, identity and refresh token entries (docs/00 D27). Separately each is its own commit,
/// and a commit waits for the write-ahead log to reach the disk — that wait, not CPU, bounded token refresh. Together they are
/// also all-or-nothing: an old refresh token is never marked redeemed without its successor existing, nor the reverse.
/// The single-use gate (<c>auth.used_tokens</c>, <see cref="RefreshReuseEvents"/>) runs before sign-in and keeps its own commit,
/// so two parallel uses still race on that row, not on this transaction. Anything rejected or thrown before the end rolls back
/// when the request scope disposes the context.
/// </summary>
public sealed class TokenIssueTransaction
{
    private const string Key = "blueid:token-issue-transaction";

    public static readonly OpenIddictServerHandlerDescriptor BeginDescriptor = OpenIddictServerHandlerDescriptor.CreateBuilder<ProcessSignInContext>()
        .UseScopedHandler<Begin>()
        .SetOrder(OpenIddictServerHandlers.RedeemTokenEntry.Descriptor.Order - 1_000)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    /// <summary>Commits when the token response is about to be written: every token entry of the sign-in exists by then.</summary>
    public static readonly OpenIddictServerHandlerDescriptor CommitDescriptor = OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyTokenResponseContext>()
        .UseScopedHandler<Commit>()
        .SetOrder(int.MinValue + 1_000)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    public sealed class Begin(BlueIdDbContext db) : IOpenIddictServerHandler<ProcessSignInContext>
    {
        public async ValueTask HandleAsync(ProcessSignInContext context)
        {
            if (context.EndpointType != OpenIddictServerEndpointType.Token || db.Database.CurrentTransaction is not null)
            {
                return;
            }

            // No savepoint around each SaveChanges (two extra round trips each): any failure here must undo the whole issue anyway.
            db.Database.AutoSavepointsEnabled = false;
            context.Transaction.Properties[Key] = await db.Database.BeginTransactionAsync(context.CancellationToken);
        }
    }

    public sealed class Commit : IOpenIddictServerHandler<ApplyTokenResponseContext>
    {
        public async ValueTask HandleAsync(ApplyTokenResponseContext context)
        {
            if (context.Transaction.Properties.Remove(Key, out var value) && value is IDbContextTransaction tx)
            {
                await using (tx)
                {
                    await tx.CommitAsync(context.CancellationToken);
                }
            }
        }
    }
}

/// <summary>
/// Identity tokens get no token entry (docs/00 D27): an identity token is never presented to an API, cannot be revoked by
/// anybody and is only read back as <c>id_token_hint</c>, where its signature, audience and lifetime are what count. Its row
/// was one of three written by every refresh; access and refresh tokens keep theirs (revocation, single use, session end).
/// </summary>
public sealed class IdentityTokenWithoutEntry : IOpenIddictServerHandler<GenerateTokenContext>
{
    public static readonly OpenIddictServerHandlerDescriptor Descriptor = OpenIddictServerHandlerDescriptor.CreateBuilder<GenerateTokenContext>()
        .UseSingletonHandler<IdentityTokenWithoutEntry>()
        .SetOrder(OpenIddictServerHandlers.Protection.CreateTokenEntry.Descriptor.Order - 1)
        .SetType(OpenIddictServerHandlerType.Custom)
        .Build();

    public ValueTask HandleAsync(GenerateTokenContext context)
    {
        if (context.TokenType == OpenIddictConstants.TokenTypeIdentifiers.IdentityToken)
        {
            context.CreateTokenEntry = false;
        }

        return ValueTask.CompletedTask;
    }
}
