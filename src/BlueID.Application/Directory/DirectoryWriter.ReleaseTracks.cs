using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>Contract 1.83 (B-60, docs/00 D166): who gets new features early. Groups only, and at least one, with the track for selected people.</summary>
    Task<ReleaseTrackPolicy> SetReleaseTrackAsync(Guid tenantId, ReleaseTrack track, IReadOnlyList<Guid> groupIds, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxReleaseTrackGroups = 20;

    public async Task<ReleaseTrackPolicy> SetReleaseTrackAsync(Guid tenantId, ReleaseTrack track, IReadOnlyList<Guid> groupIds, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var groups = groupIds.Distinct().ToList();
            var countFits = track == ReleaseTrack.TargetedSelected ? groups.Count is > 0 and <= MaxReleaseTrackGroups : groups.Count == 0;
            if (!countFits || await db.Groups.IgnoreQueryFilters().CountAsync(g => groups.Contains(g.Id) && g.TenantId == tenantId && g.DeletedAt == null, ct) != groups.Count)
            {
                throw new ValidationFailedException([new FieldError("groupIds", "release_track_groups_invalid")]);
            }

            var row = await db.ReleaseTrackPolicies.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.TenantId == tenantId && p.DeletedAt == null, ct);
            object? before = row is null ? null : new { row.Track, row.GroupIds };
            if (row is null)
            {
                row = new ReleaseTrackPolicy { TenantId = tenantId };
                db.ReleaseTrackPolicies.Add(row);
            }

            (row.Track, row.GroupIds) = (track, groups);
            await SaveUniqueAsync(ct, ("ux_release_track_policies_tenant", "conflict"));
            await audit.WriteAsync(Audit(actor, tenantId, "policy.release_track_changed", "release_track_policy", row.Id, before, new { row.Track, row.GroupIds }), ct);
            return row;
        }, ct);
}
