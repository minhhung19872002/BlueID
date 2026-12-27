using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.OAuth;

/// <summary>What the directory adds to a token for one resource (docs/05 5.3): roles, lic, groups / hasgroups.</summary>
/// <param name="AdminRoles">Contract 1.22: the person's tenant-wide BlueID admin role codes (claim <c>bid_admin_roles</c>), whatever the resource.</param>
public sealed record ResourceFacts(IReadOnlyList<string> Roles, IReadOnlyList<string> Licenses, IReadOnlyList<string>? Groups, bool HasGroups,
    string? LifetimeOverrides = null, IReadOnlyList<string>? AdminRoles = null, IReadOnlyList<string>? Plans = null)
{
    public static readonly ResourceFacts None = new([], [], null, false);
}

/// <summary>
/// Reads roles, licences and groups for the audience resource only: a token of BlueMail never carries BlueChat's
/// roles or SKUs. Roles come directly or through any group (nested); groups follow the resource's groupClaims setting
/// and switch to hasgroups above <see cref="MaxGroupsInToken"/>.
/// </summary>
public sealed class DirectoryClaims(BlueIdDbContext db, GroupGraph graph, Licensing licensing, LicenseAutoClaim autoClaim)
{
    public const int MaxGroupsInToken = 200;

    public async Task<ResourceFacts> ForUserAsync(User user, string? resourceIdentifier, CancellationToken ct)
    {
        // Contract 1.22: the admin roles go in every token, also one without a resource (an ID token of a plain sign-in); with a resource
        // they come with the groups and app roles in one round trip.
        var resource = resourceIdentifier is null ? null : await db.ApiResources.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(r => r.Identifier == resourceIdentifier && r.DeletedAt == null, ct);
        if (resource is null)
        {
            return ResourceFacts.None with { AdminRoles = await AdminRolesAsync(user, ct) };
        }

        var (groups, roles, adminRoles) = await graph.GroupsAndRolesOfUserAsync(user.Id, user.TenantId, resource.Id, ct);
        var skus = (JsonSerializer.Deserialize<string[]>(resource.LicenseSkus) ?? []).ToHashSet(StringComparer.Ordinal);
        // A resource without SKUs carries an empty lic whatever the user holds: no need to read the licences.
        var held = skus.Count == 0 ? [] : (await licensing.EffectiveAsync([user.Id], ct))[user.Id];
        var lic = held.Where(skus.Contains).Order(StringComparer.Ordinal).ToList();
        if (skus.Count > 0 && lic.Count == 0 && await autoClaim.TryAsync(user, skus, ct) is { } claimed)
        {
            // Contract 1.29 (B-23): the tenant's auto-claim policy gave the SKU just now; this very token carries it.
            lic = [claimed];
            held.Grant(claimed, null);
        }

        IReadOnlyList<string>? groupClaim = null;
        var hasGroups = false;
        if (resource.GroupClaims != Domain.GroupClaims.None && groups.Count > 0)
        {
            var ids = resource.GroupClaims == Domain.GroupClaims.All
                ? groups
                : await db.Groups.IgnoreQueryFilters().Where(g => groups.Contains(g.Id) && g.DeletedAt == null && (g.Type == GroupType.Security || g.Type == GroupType.MailSecurity))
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

        return new ResourceFacts(roles, lic, groupClaim, hasGroups, resource.TokenLifetimeOverrides, adminRoles, ServicePlans.Enabled(resource.ServicePlans, held));
    }

    /// <summary>
    /// Contract 1.22 (BlueAdmin B-05, B-07): tenant-wide admin role assignments of the person (as in GroupGraph.GroupsAndRolesOfUserAsync) — the same rows PermissionService reads
    /// (admin roles are held by people only, never by groups: docs/00 D56). PLATFORM_ADMIN is one of them in the platform tenant. Roles
    /// scoped to an organizational unit are not listed: a product cannot tell which people they cover.
    /// </summary>
    public async Task<IReadOnlyList<string>> AdminRolesAsync(User user, CancellationToken ct) =>
        await db.AdminRoleAssignments.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.TenantId == user.TenantId && a.DeletedAt == null && a.Scope == AdminScope.Tenant && a.UserId == user.Id &&
                        !a.RoleCode.StartsWith(Security.AdminRoles.CustomPrefix) && (a.ExpiresAt == null || a.ExpiresAt > DateTimeOffset.UtcNow))
            .Select(a => a.RoleCode).Distinct().OrderBy(r => r).ToListAsync(ct);

    /// <summary>App roles given to an application acting as itself (client credentials) on a resource.</summary>
    public async Task<IReadOnlyList<string>> RolesForApplicationAsync(ClientApplication app, string resourceIdentifier, CancellationToken ct,
        Guid? inTenant = null)
    {
        var resourceId = await db.ApiResources.IgnoreQueryFilters().Where(r => r.Identifier == resourceIdentifier && r.DeletedAt == null)
            .Select(r => (Guid?)r.Id).FirstOrDefaultAsync(ct);
        return resourceId is null
            ? []
            : await db.AppRoleAssignments.IgnoreQueryFilters()
                .Where(a => a.ResourceId == resourceId && a.ApplicationId == app.Id && a.DeletedAt == null && (inTenant == null || a.TenantId == inTenant))
                .Select(a => a.Role).Distinct().OrderBy(r => r).ToListAsync(ct);
    }
}
