using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace BlueID.Application.OAuth;

/// <summary>A refused target: the OAuth error code and a description for the client.</summary>
public sealed record TargetError(string Error, string Description);

/// <summary>
/// docs/05 3.2 (RFC 8707): at most one resource per token, a known one; every non-OIDC scope belongs to it. Unknown or
/// several resources are refused (invalid_target), scopes of another resource too (invalid_scope). Shared by the
/// authorize, token and device verification endpoints.
/// </summary>
public sealed class OAuthTargets(BlueIdDbContext db, IOpenIddictScopeManager scopeManager)
{
    public async Task<(string? Resource, TargetError? Error)> ValidateAsync(IEnumerable<string> scopes, IEnumerable<string> resources, CancellationToken ct)
    {
        var resourceList = resources.Distinct(StringComparer.Ordinal).ToList();
        if (resourceList.Count > 1)
        {
            return (null, new TargetError(Errors.InvalidTarget, "Request one resource per token."));
        }

        var resource = resourceList.FirstOrDefault();
        if (resource is not null && !await db.ApiResources.IgnoreQueryFilters().AnyAsync(r => r.Identifier == resource && r.DeletedAt == null, ct))
        {
            return (null, new TargetError(Errors.InvalidTarget, "Unknown resource."));
        }

        foreach (var scope in scopes.Where(s => !ApplicationRegistry.OidcScopes.Contains(s, StringComparer.Ordinal)))
        {
            var entity = await scopeManager.FindByNameAsync(scope, ct);
            if (entity is null)
            {
                return (null, new TargetError(Errors.InvalidScope, $"Unknown scope {scope}."));
            }

            if (resource is null)
            {
                return (null, new TargetError(Errors.InvalidTarget, "Resource scopes need the resource parameter (RFC 8707)."));
            }

            if (!(await scopeManager.GetResourcesAsync(entity, ct)).Contains(resource))
            {
                return (null, new TargetError(Errors.InvalidScope, $"Scope {scope} does not belong to the requested resource."));
            }
        }

        return (resource, null);
    }
}
