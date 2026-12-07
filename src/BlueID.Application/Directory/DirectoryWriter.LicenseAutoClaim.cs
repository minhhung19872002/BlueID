using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Contract 1.29 (B-23, docs/00 D68): the tenant's licence auto-claim policy — at most one SKU per resource, 50 at most.</summary>
    Task<LicenseAutoClaimPolicy> SetLicenseAutoClaimPolicyAsync(Guid tenantId, bool enabled, IReadOnlyList<string> skus, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxAutoClaimRules = 50;

    public async Task<LicenseAutoClaimPolicy> SetLicenseAutoClaimPolicyAsync(Guid tenantId, bool enabled, IReadOnlyList<string> skus, Actor actor, CancellationToken ct)
    {
        var owners = await licensing.SkuOwnersAsync(ct);
        var errors = new List<FieldError>();
        for (var i = 0; i < skus.Count; i++)
        {
            if (!owners.ContainsKey(skus[i]))
            {
                errors.Add(new FieldError($"rules[{i}].sku", "license_sku_unknown"));
            }
        }

        if (skus.Count > MaxAutoClaimRules ||
            skus.Where(owners.ContainsKey).GroupBy(s => owners[s]).Any(g => g.Count() > 1))
        {
            errors.Add(new FieldError("rules", "policy_value_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            var row = await db.LicenseAutoClaimPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.Enabled, row.Skus };
            if (row is null)
            {
                row = new LicenseAutoClaimPolicy { TenantId = tenantId };
                db.LicenseAutoClaimPolicies.Add(row);
            }

            row.Enabled = enabled;
            row.Skus = [.. skus];
            await SaveUniqueAsync(ct, ("ux_license_auto_claim_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.license_auto_claim_changed", "license_auto_claim_policy", row.Id, before,
                new { row.Enabled, row.Skus }), ct);
            return row;
        }, ct);
    }
}

/// <summary>
/// Contract 1.29 (B-23, docs/00 D68): when BlueID issues a member a token for a resource they hold no licence of, the tenant's auto-claim policy may
/// assign that resource's SKU — through <see cref="IDirectoryWriter.AssignLicenseAsync"/> (seats, events, audit), once per person and SKU.
/// Runs in a scope of its own: a refused claim must not touch the change tracker or transaction of the token request around it.
/// </summary>
public sealed class LicenseAutoClaim(IServiceScopeFactory scopes)
{
    /// <summary>The SKU now held through auto-claim, or null (policy off, no rule, claimed before, no seat).</summary>
    public async Task<string?> TryAsync(User user, IReadOnlySet<string> resourceSkus, CancellationToken ct)
    {
        if (user.AccountType != AccountType.Member || resourceSkus.Count == 0)
        {
            return null;
        }

        await using var scope = scopes.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<Infrastructure.Persistence.BlueIdDbContext>();
        var policies = sp.GetRequiredService<Auth.PolicyReader>();
        var writer = sp.GetRequiredService<IDirectoryWriter>();
        var policy = await policies.LicenseAutoClaimAsync(user.TenantId, ct);
        var sku = policy.Enabled ? policy.Skus.FirstOrDefault(resourceSkus.Contains) : null;
        if (sku is null)
        {
            return null;
        }

        // Once per person and SKU: a licence an administrator removed does not come back by itself.
        if (await db.LicenseAssignments.IgnoreQueryFilters().AnyAsync(a => a.TenantId == user.TenantId && a.UserId == user.Id && a.ProductSku == sku, ct))
        {
            return null;
        }

        try
        {
            await writer.AssignLicenseAsync(user.TenantId, user.Id, null, sku, Actor.System, ct, "auto_claim");
            return sku;
        }
        catch (AppException e) when (e.Code == "license_already_assigned")
        {
            return sku; // another token request of the same person claimed it at the same moment
        }
        catch (AppException)
        {
            return null; // no seat, no live subscription: the token is issued without it, the next one tries again
        }
    }
}
