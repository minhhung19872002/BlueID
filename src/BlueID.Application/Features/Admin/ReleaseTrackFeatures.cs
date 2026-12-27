using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>Contract 1.83 (B-60, docs/00 D166): STANDARD, TARGETED_ALL or TARGETED_SELECTED (then the groups whose people get new features early).</summary>
public sealed record ReleaseTrackPolicyDto(string Track, IReadOnlyList<Guid> GroupIds);

public sealed record GetReleaseTrackPolicy : IRequest<ReleaseTrackPolicyDto>;

public sealed record SetReleaseTrackPolicy(string? Track, IReadOnlyList<Guid>? GroupIds) : IRequest<ReleaseTrackPolicyDto>;

public sealed class ReleaseTrackHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer)
    : IRequestHandler<GetReleaseTrackPolicy, ReleaseTrackPolicyDto>, IRequestHandler<SetReleaseTrackPolicy, ReleaseTrackPolicyDto>
{
    private static readonly Dictionary<string, ReleaseTrack> Tracks = new(StringComparer.Ordinal)
    {
        ["STANDARD"] = ReleaseTrack.Standard, ["TARGETED_ALL"] = ReleaseTrack.TargetedAll, ["TARGETED_SELECTED"] = ReleaseTrack.TargetedSelected,
    };

    public async Task<ReleaseTrackPolicyDto> Handle(GetReleaseTrackPolicy r, CancellationToken ct)
    {
        var p = await db.ReleaseTrackPolicies.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.TenantId == me.TenantId && x.DeletedAt == null, ct);
        if (p is null)
        {
            return new ReleaseTrackPolicyDto("STANDARD", []);
        }

        // A deleted group is not shown (it counts again when it is restored).
        var live = await db.Groups.IgnoreQueryFilters().Where(g => p.GroupIds.Contains(g.Id) && g.TenantId == me.TenantId && g.DeletedAt == null).Select(g => g.Id).ToListAsync(ct);
        return Dto(p.Track, p.GroupIds.Where(live.Contains).ToList());
    }

    public async Task<ReleaseTrackPolicyDto> Handle(SetReleaseTrackPolicy r, CancellationToken ct)
    {
        if (!Tracks.TryGetValue(r.Track ?? "", out var track))
        {
            throw new ValidationFailedException([new FieldError("track", "release_track_invalid")]);
        }

        var p = await writer.SetReleaseTrackAsync(me.TenantId, track, r.GroupIds ?? [], me.Actor, ct);
        return Dto(p.Track, p.GroupIds);
    }

    private static ReleaseTrackPolicyDto Dto(ReleaseTrack track, IReadOnlyList<Guid> groups) => new(Tracks.First(t => t.Value == track).Key, groups);
}
