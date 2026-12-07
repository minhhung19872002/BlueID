using System.Net;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Text;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.28 (B-22, docs/00 D67): the tenant's group naming and expiry policy. <paramref name="ifMatch"/> (optional) must be the
    /// policy's current ETag (412 etag_mismatch otherwise), checked under the tenant lock.
    /// </summary>
    Task<GroupPolicy> SetGroupPolicyAsync(Guid tenantId, GroupPolicy values, string? ifMatch, Actor actor, CancellationToken ct);

    /// <summary>
    /// Contract 1.28: the group is renewed now (reminders start again); group.renewed carries the new expiry date when
    /// <paramref name="coveredBy"/> (the policy that makes it expire) is given, else null.
    /// </summary>
    Task<Group> RenewGroupAsync(Guid tenantId, Guid groupId, GroupPolicy? coveredBy, Actor actor, CancellationToken ct);

    /// <summary>Contract 1.28: products hear that a group expires soon (group.expiring).</summary>
    Task GroupExpiringAsync(Guid tenantId, Guid groupId, DateTimeOffset expiresAt, int daysLeft, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxExpirationGroups = 500;

    /// <summary>The ETag of a tenant's group policy (no row yet: a fixed value).</summary>
    public static string GroupPolicyETag(GroupPolicy? row) => row is null || row.Id == Guid.Empty ? "W/\"0\"" : DirectoryQueries.ETagOf(row.UpdatedAt);

    public async Task<GroupPolicy> SetGroupPolicyAsync(Guid tenantId, GroupPolicy values, string? ifMatch, Actor actor, CancellationToken ct)
    {
        var errors = new List<FieldError>();
        var prefix = Identifiers.CleanText(values.NamePrefix);
        var suffix = Identifiers.CleanText(values.NameSuffix);
        if (prefix.Length > GroupNaming.MaxAffix)
        {
            errors.Add(new FieldError("naming.prefix", "policy_value_invalid"));
        }

        if (suffix.Length > GroupNaming.MaxAffix)
        {
            errors.Add(new FieldError("naming.suffix", "policy_value_invalid"));
        }

        var words = values.BlockedWords.Select(Identifiers.CleanText).ToList();
        if (words.Count > GroupNaming.MaxBlockedWords || words.Any(w => w.Length is 0 or > GroupNaming.MaxBlockedWordLength || GroupNaming.Words(w).Count == 0))
        {
            errors.Add(new FieldError("naming.blockedWords", "policy_value_invalid"));
        }

        words = words.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var groups = values.ExpirationGroupIds.Distinct().ToList();
        if (values.ExpirationDays is < 30 or > 3650)
        {
            errors.Add(new FieldError("expiration.days", "policy_value_invalid"));
        }

        if (values.ExpirationAudience == ResetAudience.All && groups.Count > 0 ||
            values.ExpirationAudience == ResetAudience.Groups && groups.Count is 0 or > MaxExpirationGroups)
        {
            errors.Add(new FieldError("expiration.groupIds", "policy_value_invalid"));
        }
        else if (groups.Count > 0 &&
                 await db.Groups.IgnoreQueryFilters().CountAsync(g => g.TenantId == tenantId && g.DeletedAt == null && groups.Contains(g.Id), ct) != groups.Count)
        {
            errors.Add(new FieldError("expiration.groupIds", "group_not_found"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = await db.GroupPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            if (!string.IsNullOrEmpty(ifMatch) && ifMatch != "*" && ifMatch != GroupPolicyETag(row))
            {
                throw new AppException(HttpStatusCode.PreconditionFailed, "etag_mismatch");
            }

            object? before = row is null ? null : GroupPolicySnapshot(row);
            var expiryChanged = row is null || row.ExpirationEnabled != values.ExpirationEnabled || row.ExpirationDays != values.ExpirationDays ||
                                row.ExpirationAudience != values.ExpirationAudience || !row.ExpirationGroupIds.Order().SequenceEqual(groups.Order());
            if (row is null)
            {
                row = new GroupPolicy { TenantId = tenantId };
                db.GroupPolicies.Add(row);
            }

            row.NamePrefix = prefix;
            row.NameSuffix = suffix;
            row.BlockedWords = words;
            row.ExpirationEnabled = values.ExpirationEnabled;
            row.ExpirationDays = values.ExpirationDays;
            row.ExpirationAudience = values.ExpirationAudience;
            row.ExpirationGroupIds = groups;
            // No group expires sooner than 30 days after the expiry part changed (docs/00 D67).
            row.ExpirationSince = !values.ExpirationEnabled ? null : expiryChanged || row.ExpirationSince is null ? clock.GetUtcNow() : row.ExpirationSince;
            await SaveUniqueAsync(ct, ("ux_group_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.groups_changed", "group_policy", row.Id, before, GroupPolicySnapshot(row)), ct);
            return row;
        }, ct);
    }

    private static object GroupPolicySnapshot(GroupPolicy p) => new
    {
        p.NamePrefix, p.NameSuffix, BlockedWords = p.BlockedWords.Count, p.ExpirationEnabled, p.ExpirationDays, Audience = p.ExpirationAudience.ToString(),
        p.ExpirationGroupIds, p.ExpirationSince,
    };

    public async Task<Group> RenewGroupAsync(Guid tenantId, Guid groupId, GroupPolicy? coveredBy, Actor actor, CancellationToken ct)
    {
        var group = await FindGroupAsync(tenantId, groupId, ct);
        return await InTransactionAsync(async () =>
        {
            group.RenewedAt = clock.GetUtcNow();
            group.ExpiryNoticeFor = null;
            group.ExpiryNotices = 0;
            await db.SaveChangesAsync(ct);
            var expiresAt = coveredBy is null ? (DateTimeOffset?)null : GroupExpiry.ExpiresAt(coveredBy, group);
            await ChangeAsync(tenantId, "group", groupId, "renewed", new { expiresAt }, ct, "group.renewed");
            await audit.WriteAsync(Audit(actor, tenantId, "group.renewed", "group", groupId, null, new { group.DisplayName, expiresAt }), ct);
            return group;
        }, ct);
    }

    public async Task GroupExpiringAsync(Guid tenantId, Guid groupId, DateTimeOffset expiresAt, int daysLeft, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await ChangeAsync(tenantId, "group", groupId, "expiring", new { expiresAt, daysLeft }, ct, "group.expiring");
            return true;
        }, ct);
}
