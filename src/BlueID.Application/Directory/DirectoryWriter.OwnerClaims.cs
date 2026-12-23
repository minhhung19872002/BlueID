using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>A new link: who, and the hash of its token (the token itself is never stored).</summary>
public sealed record NewOwnerClaim(Guid UserId, byte[] TokenHash);

public partial interface IDirectoryWriter
{
    /// <summary>Contract 1.53 (B-45, docs/00 D131): links to take over a group without an owner; each replaces the person's waiting link. 409 <c>group_has_owner</c>.</summary>
    Task IssueOwnerClaimsAsync(Guid tenantId, Guid groupId, IReadOnlyList<NewOwnerClaim> claims, DateTimeOffset expiresAt, Actor actor, CancellationToken ct);

    /// <summary>
    /// The person says yes (becomes the owner) or no. 404 <c>owner_claim_invalid</c> for an unknown, spent, expired or somebody else's link, and
    /// when the person left the group; 409 <c>group_has_owner</c> when someone was faster.
    /// </summary>
    Task DecideOwnerClaimAsync(Guid tenantId, Guid userId, byte[] tokenHash, bool accept, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task IssueOwnerClaimsAsync(Guid tenantId, Guid groupId, IReadOnlyList<NewOwnerClaim> claims, DateTimeOffset expiresAt, Actor actor, CancellationToken ct)
    {
        await FindGroupAsync(tenantId, groupId, ct);
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            if (await HasOwnerAsync(groupId, ct))
            {
                throw AppException.Conflict("group_has_owner");
            }

            var people = claims.Select(c => c.UserId).ToList();
            var waiting = db.GroupOwnerClaims.IgnoreQueryFilters().Where(c => c.GroupId == groupId && people.Contains(c.UserId) && c.DecidedAt == null);
            await waiting.ExecuteDeleteAsync(ct);
            // Nobody needs a link long dead (a refusal counts for a while: OwnerClaims.RefusalHolds).
            var old = clock.GetUtcNow() - OwnerClaims.RefusalHolds;
            await db.GroupOwnerClaims.IgnoreQueryFilters().Where(c => c.TenantId == tenantId && c.ExpiresAt < old && (c.DecidedAt == null || c.DecidedAt < old)).ExecuteDeleteAsync(ct);
            db.GroupOwnerClaims.AddRange(claims.Select(c => new GroupOwnerClaim { TenantId = tenantId, GroupId = groupId, UserId = c.UserId, TokenHash = c.TokenHash, ExpiresAt = expiresAt }));
            await SaveUniqueAsync(ct, ("ux_group_owner_claims_waiting", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "group.owner_links_issued", "group", groupId, null, new { userIds = people, expiresAt }), ct);
            return true;
        }, ct);
    }

    public async Task DecideOwnerClaimAsync(Guid tenantId, Guid userId, byte[] tokenHash, bool accept, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            // The tenant's lock: of two members who say yes at the same moment, one becomes the owner.
            await LockTenantAsync(tenantId, ct);
            var now = clock.GetUtcNow();
            var claim = await db.GroupOwnerClaims.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.TokenHash == tokenHash && c.TenantId == tenantId && c.UserId == userId &&
                            c.DecidedAt == null && c.ExpiresAt > now && c.DeletedAt == null, ct) ?? throw AppException.NotFound("owner_claim_invalid");
            if (accept)
            {
                if (!await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == claim.GroupId && m.MemberUserId == userId && m.DeletedAt == null, ct))
                {
                    throw AppException.NotFound("owner_claim_invalid");
                }

                if (await HasOwnerAsync(claim.GroupId, ct))
                {
                    throw AppException.Conflict("group_has_owner");
                }

                db.GroupOwners.Add(new GroupOwner { TenantId = tenantId, GroupId = claim.GroupId, UserId = userId });
            }

            claim.DecidedAt = now;
            claim.Accepted = accept;
            await SaveUniqueAsync(ct, ("ux_group_owners", "group_has_owner"));
            if (accept)
            {
                await ChangeAsync(tenantId, "group", claim.GroupId, "updated", new { changed = ChangedOwners }, ct, "group.updated");
            }

            await audit.WriteAsync(Audit(actor, tenantId, accept ? "group.owner_added" : "group.owner_claim_declined", "group", claim.GroupId, null, new { userId, link = claim.Id }), ct);
            return true;
        }, ct);

    /// <summary>An owner whose account still exists (as the group's owner list shows).</summary>
    private Task<bool> HasOwnerAsync(Guid groupId, CancellationToken ct) =>
        (from o in db.GroupOwners.IgnoreQueryFilters()
         join u in db.Users.IgnoreQueryFilters() on o.UserId equals u.Id
         where o.GroupId == groupId && o.DeletedAt == null && u.DeletedAt == null
         select o.Id).AnyAsync(ct);
}
