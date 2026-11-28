using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>
/// The client application of a client_id, read once per request (docs/00 D27): the token endpoint asked for it in four places
/// (secret expiry, secret_post guard, signing algorithm per token, the controller). Scoped, so every new request reads the
/// database again — a change on an administration screen applies at once (lesson 5), there is no cache across requests.
/// </summary>
public sealed class ClientLookup(BlueIdDbContext db)
{
    private readonly Dictionary<string, ClientApplication?> _byClientId = new(StringComparer.Ordinal);

    public async Task<ClientApplication?> ByClientIdAsync(string? clientId, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(clientId))
        {
            return null;
        }

        if (!_byClientId.TryGetValue(clientId, out var app))
        {
            app = await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(a => a.ClientId == clientId && a.DeletedAt == null, ct);
            _byClientId[clientId] = app;
        }

        return app;
    }
}
