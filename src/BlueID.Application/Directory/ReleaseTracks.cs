using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>Contract 1.83 (B-60): the track a product uses for one person: <c>STANDARD</c>, or <c>TARGETED</c> = new features early.</summary>
public sealed record PersonReleaseTrack(string Track);

/// <summary>Who gets new features early (docs/00 D166). BlueID only says it; every product decides what it opens early.</summary>
public sealed class ReleaseTracks(BlueIdDbContext db, GroupGraph graph)
{
    public const string Standard = "STANDARD";
    public const string Targeted = "TARGETED";

    public async Task<PersonReleaseTrack> ForUserAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var policy = await db.ReleaseTrackPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
        if (policy is null || policy.Track == ReleaseTrack.Standard)
        {
            return new PersonReleaseTrack(Standard);
        }

        var early = policy.Track == ReleaseTrack.TargetedAll || (await graph.GroupsOfUserAsync(userId, ct)).Any(policy.GroupIds.Contains);
        return new PersonReleaseTrack(early ? Targeted : Standard);
    }
}
