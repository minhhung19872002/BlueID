using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>What the directory adds to a token for one resource (docs/05 5.3): roles, lic, groups / hasgroups.</summary>
public sealed record ResourceFacts(IReadOnlyList<string> Roles, IReadOnlyList<string> Licenses, IReadOnlyList<string>? Groups, bool HasGroups)
{
    public static readonly ResourceFacts None = new([], [], null, false);
}

/// <summary>
/// Reads roles, licences and groups for the audience resource only: a token of BlueMail never carries BlueChat's
/// roles or SKUs. Roles come directly or through any group (nested); groups follow the resource's groupClaims setting
/// and switch to hasgroups above <see cref="MaxGroupsInToken"/>.
/// </summary>
public sealed class DirectoryClaims(BlueIdDbContext db, GroupGraph graph, Licensing licensing)
{
    public const int MaxGroupsInToken = 200;

    public async Task<ResourceFacts> ForUserAsync(User user, string? resourceIdentifier, CancellationToken ct)
    {
        if (resourceIdentifier is null)
        {
            return ResourceFacts.None;
        }

        var resource = await db.ApiResources.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(r => r.Identifier == resourceIdentifier && r.DeletedAt == null, ct);
        if (resource is null)
        {
            return ResourceFacts.None;
        }

        var groups = await graph.GroupsOfUserAsync(user.Id, ct);
        var roles = await db.AppRoleAssignments.IgnoreQueryFilters()
            .Where(a => a.ResourceId == resource.Id && a.TenantId == user.TenantId && a.DeletedAt == null &&
                        (a.UserId == user.Id || (a.GroupId != null && groups.Contains(a.GroupId.Value))))
            .Select(a => a.Role).Distinct().OrderBy(r => r).ToListAsync(ct);
        var skus = (JsonSerializer.Deserialize<string[]>(resource.LicenseSkus) ?? []).ToHashSet(StringComparer.Ordinal);
        var lic = (await licensing.EffectiveAsync([user.Id], ct))[user.Id].Where(skus.Contains).Order(StringComparer.Ordinal).ToList();

        IReadOnlyList<string>? groupClaim = null;
        var hasGroups = false;
        if (resource.GroupClaims != Domain.GroupClaims.None && groups.Count > 0)
        {
            var ids = resource.GroupClaims == Domain.GroupClaims.All
                ? groups
                : await db.Groups.IgnoreQueryFilters().Where(g => groups.Contains(g.Id) && g.DeletedAt == null && g.Type != GroupType.Distribution)
                    .Select(g => g.Id).ToListAsync(ct);
            if (ids.Count > MaxGroupsInToken)
            {
                hasGroups = true;
            }
            else if (ids.Count > 0)
            {
                groupClaim = ids.Select(i => i.ToString("D")).Order(StringComparer.Ordinal).ToList();
            }
        }

        return new ResourceFacts(roles, lic, groupClaim, hasGroups);
    }

    /// <summary>App roles given to an application acting as itself (client credentials) on a resource.</summary>
    public async Task<IReadOnlyList<string>> RolesForApplicationAsync(ClientApplication app, string resourceIdentifier, CancellationToken ct)
    {
        var resourceId = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == resourceIdentifier && r.DeletedAt == null)
            .Select(r => (Guid?)r.Id).FirstOrDefaultAsync(ct);
        return resourceId is null
            ? []
            : await db.AppRoleAssignments.IgnoreQueryFilters()
                .Where(a => a.ResourceId == resourceId && a.ApplicationId == app.Id && a.DeletedAt == null)
                .Select(a => a.Role).Distinct().OrderBy(r => r).ToListAsync(ct);
    }
}
