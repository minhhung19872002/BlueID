using System.Security.Cryptography;
using System.Text;
using BlueID.Application.Common;
using BlueID.Domain;
using BlueID.Infrastructure.Configuration;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public sealed record OwnerClaimLink(Guid UserId, string Url, DateTimeOffset ExpiresAt);

/// <param name="Code">not_member, not_eligible (guest, resource account, disabled), declined (said no within 90 days), out_of_scope (another org unit).</param>
public sealed record OwnerClaimSkip(Guid UserId, string Code);

/// <summary>Contract 1.53 (B-45): the links, and who got none and why.</summary>
public sealed record OwnerClaimLinks(IReadOnlyList<OwnerClaimLink> Links, IReadOnlyList<OwnerClaimSkip> Skipped);

/// <summary>What the person with a link sees before saying yes.</summary>
/// <param name="HasOwner">Someone else was faster: nothing to take over any more.</param>
public sealed record OwnerClaimView(Guid GroupId, string GroupName, string? Description, DateTimeOffset ExpiresAt, bool HasOwner);

/// <param name="ExpiresInDays">1–30, 7 when left out.</param>
public sealed record OwnerClaimsBody(IReadOnlyList<Guid>? UserIds, int? ExpiresInDays = null);

/// <summary>
/// Groups without an owner (docs/00 D131): an administrator or the admin center makes links for members; the member, signed in, takes the group
/// over. BlueID sends no mail: who gets the links and when is the caller's policy.
/// </summary>
public sealed class OwnerClaims(BlueIdDbContext db, IDirectoryWriter writer, SelfServiceGroups groups, BidSettings settings, TimeProvider clock)
{
    public const int MaxPeople = 100;
    public static readonly TimeSpan RefusalHolds = TimeSpan.FromDays(90);

    /// <param name="reach">The people the caller may give a group to; null = everyone.</param>
    public async Task<OwnerClaimLinks> IssueAsync(Guid tenantId, Guid groupId, OwnerClaimsBody body, System.Linq.Expressions.Expression<Func<User, bool>>? reach, Actor actor,
        CancellationToken ct)
    {
        var ids = (body.UserIds ?? []).Distinct().ToList();
        var days = body.ExpiresInDays ?? 7;
        var errors = new List<FieldError>();
        if (ids.Count is 0 or > MaxPeople)
        {
            errors.Add(new FieldError("userIds", "owner_claim_people_invalid"));
        }

        if (days is < 1 or > 30)
        {
            errors.Add(new FieldError("expiresInDays", "owner_claim_days_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        // As for everything owners do themselves: no dynamic, synced or privileged group.
        await groups.ManageableAsync(tenantId, groupId, ct);
        var now = clock.GetUtcNow();
        var members = (await db.GroupMembers.IgnoreQueryFilters().Where(m => m.GroupId == groupId && m.MemberUserId != null && ids.Contains(m.MemberUserId.Value) && m.DeletedAt == null)
            .Select(m => m.MemberUserId!.Value).ToListAsync(ct)).ToHashSet();
        var people = db.Users.IgnoreQueryFilters().Where(u => u.TenantId == tenantId && members.Contains(u.Id) && u.DeletedAt == null);
        var eligible = (await people.Where(u => u.AccountType == AccountType.Member && u.Status == UserStatus.Active).Select(u => u.Id).ToListAsync(ct)).ToHashSet();
        var reachable = reach is null ? members : (await people.Where(reach).Select(u => u.Id).ToListAsync(ct)).ToHashSet();
        var since = now - RefusalHolds;
        var declined = (await db.GroupOwnerClaims.IgnoreQueryFilters().Where(c => c.GroupId == groupId && ids.Contains(c.UserId) && c.DecidedAt > since && !c.Accepted)
            .Select(c => c.UserId).ToListAsync(ct)).ToHashSet();

        var skipped = new List<OwnerClaimSkip>();
        var claims = new List<NewOwnerClaim>();
        var links = new List<OwnerClaimLink>();
        var expiresAt = now.AddDays(days);
        foreach (var id in ids)
        {
            var code = !members.Contains(id) ? "not_member" : !reachable.Contains(id) ? "out_of_scope" : !eligible.Contains(id) ? "not_eligible" : declined.Contains(id) ? "declined" : null;
            if (code is not null)
            {
                skipped.Add(new OwnerClaimSkip(id, code));
                continue;
            }

            var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            claims.Add(new NewOwnerClaim(id, Hash(token)));
            links.Add(new OwnerClaimLink(id, $"{settings.Issuer.TrimEnd('/')}/portal/claim-group?code={token}", expiresAt));
        }

        await writer.IssueOwnerClaimsAsync(tenantId, groupId, claims, expiresAt, actor, ct);
        return new OwnerClaimLinks(links, skipped);
    }

    public async Task<OwnerClaimView> ViewAsync(Guid tenantId, Guid userId, string? code, CancellationToken ct)
    {
        var claim = await FindAsync(tenantId, userId, code, ct);
        var target = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(g => g.Id == claim.GroupId && g.DeletedAt == null, ct)
                    ?? throw AppException.NotFound("owner_claim_invalid");
        var owned = await (from o in db.GroupOwners.IgnoreQueryFilters()
                           join u in db.Users.IgnoreQueryFilters() on o.UserId equals u.Id
                           where o.GroupId == target.Id && o.DeletedAt == null && u.DeletedAt == null
                           select o.Id).AnyAsync(ct);
        return new OwnerClaimView(target.Id, target.DisplayName, target.Description, claim.ExpiresAt, owned);
    }

    public async Task DecideAsync(Guid tenantId, Guid userId, string? code, bool accept, Actor actor, CancellationToken ct)
    {
        var claim = await FindAsync(tenantId, userId, code, ct);
        if (accept)
        {
            await groups.ManageableAsync(tenantId, claim.GroupId, ct);
        }

        await writer.DecideOwnerClaimAsync(tenantId, userId, claim.TokenHash, accept, actor, ct);
    }

    private async Task<GroupOwnerClaim> FindAsync(Guid tenantId, Guid userId, string? code, CancellationToken ct)
    {
        var hash = Hash(code ?? "");
        var now = clock.GetUtcNow();
        return await db.GroupOwnerClaims.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(c => c.TokenHash == hash && c.TenantId == tenantId && c.UserId == userId &&
                   c.DecidedAt == null && c.ExpiresAt > now && c.DeletedAt == null, ct) ?? throw AppException.NotFound("owner_claim_invalid");
    }

    private static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));
}
