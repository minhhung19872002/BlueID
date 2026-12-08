using BlueID.Application.Directory;
using BlueID.Application.OAuth;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

// Contract 1.34 (BlueAdmin B-29, docs/00 D74): applications the organisation blocked.

public sealed record BlockedAppDto(Guid ApplicationId, string Application, string? Publisher, DateTimeOffset BlockedAt, Guid? BlockedBy, string? Reason);

/// <summary>Newest first.</summary>
public sealed record ListBlockedApps : IRequest<IReadOnlyList<BlockedAppDto>>;

/// <summary>Blocks (or updates the reason of a block); revokes the application's refresh tokens in the tenant.</summary>
public sealed record BlockApp(Guid ApplicationId, string? Reason) : IRequest<BlockedAppDto>;

public sealed record UnblockApp(Guid ApplicationId) : IRequest<Unit>;

public sealed class BlockedAppHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, ConsentTokens consentTokens)
    : IRequestHandler<ListBlockedApps, IReadOnlyList<BlockedAppDto>>, IRequestHandler<BlockApp, BlockedAppDto>, IRequestHandler<UnblockApp, Unit>
{
    public async Task<IReadOnlyList<BlockedAppDto>> Handle(ListBlockedApps r, CancellationToken ct) => await QueryAsync(null, ct);

    public async Task<BlockedAppDto> Handle(BlockApp r, CancellationToken ct)
    {
        await writer.BlockApplicationAsync(me.TenantId, r.ApplicationId, r.Reason, me.Actor, ct);
        // After the block is committed: a refresh racing it is refused by the block itself; what was issued before goes here.
        await consentTokens.RevokeTenantAsync(r.ApplicationId, me.TenantId, ct);
        return (await QueryAsync(r.ApplicationId, ct)).Single();
    }

    public async Task<Unit> Handle(UnblockApp r, CancellationToken ct)
    {
        await writer.UnblockApplicationAsync(me.TenantId, r.ApplicationId, me.Actor, ct);
        return Unit.Value;
    }

    private async Task<IReadOnlyList<BlockedAppDto>> QueryAsync(Guid? applicationId, CancellationToken ct) =>
        await (from b in db.BlockedApplications.IgnoreQueryFilters()
               join a in db.ClientApplications.IgnoreQueryFilters() on b.ApplicationId equals a.Id
               where b.TenantId == me.TenantId && b.DeletedAt == null && (applicationId == null || b.ApplicationId == applicationId)
               orderby b.BlockedAt descending, b.Id
               select new BlockedAppDto(b.ApplicationId, a.Name, a.Publisher, b.BlockedAt, b.BlockedBy, b.Reason)).AsNoTracking().ToListAsync(ct);
}
