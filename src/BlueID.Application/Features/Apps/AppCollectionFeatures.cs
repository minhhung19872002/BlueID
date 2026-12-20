using System.Text.Json;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Apps;

/// <summary>Contract 1.41 (docs/00 D109, docs/13 row 3b): a tab of the app launcher. Ids of removed applications are left out.</summary>
public sealed record AppCollectionDto(Guid Id, string Name, string? Description, int Position, IReadOnlyList<Guid> ApplicationIds);

public sealed record ListAppCollections : IRequest<IReadOnlyList<AppCollectionDto>>;

public sealed record SaveAppCollection(Guid? Id, string Name, string? Description, int Position, IReadOnlyList<Guid>? ApplicationIds) : IRequest<AppCollectionDto>;

public sealed record DeleteAppCollection(Guid Id) : IRequest<Unit>;

/// <summary>The collections as the signed-in person sees them: only applications they can open (<see cref="ListLaunchableApps"/>), no empty ones.</summary>
public sealed record ListMyAppCollections : IRequest<IReadOnlyList<AppCollectionDto>>;

public sealed class AppCollectionHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, ISender mediator)
    : IRequestHandler<ListAppCollections, IReadOnlyList<AppCollectionDto>>, IRequestHandler<SaveAppCollection, AppCollectionDto>,
      IRequestHandler<DeleteAppCollection, Unit>, IRequestHandler<ListMyAppCollections, IReadOnlyList<AppCollectionDto>>
{
    public async Task<IReadOnlyList<AppCollectionDto>> Handle(ListAppCollections r, CancellationToken ct)
    {
        var live = await db.SamlApplications.IgnoreQueryFilters().AsNoTracking().Where(a => a.TenantId == me.TenantId && a.DeletedAt == null).Select(a => a.Id)
            .Concat(db.ClientApplications.IgnoreQueryFilters().AsNoTracking().Where(a => a.TenantId == me.TenantId && a.DeletedAt == null && !a.FirstParty).Select(a => a.Id))
            .ToListAsync(ct);
        var known = live.ToHashSet();
        return [.. (await RowsAsync(ct)).Select(c => c with { ApplicationIds = [.. c.ApplicationIds.Where(known.Contains)] })];
    }

    public async Task<AppCollectionDto> Handle(SaveAppCollection r, CancellationToken ct) =>
        Dto(await writer.SaveAppCollectionAsync(me.TenantId, r.Id, r.Name, r.Description, r.Position, r.ApplicationIds ?? [], me.Actor, ct));

    public async Task<Unit> Handle(DeleteAppCollection r, CancellationToken ct)
    {
        await writer.DeleteAppCollectionAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<AppCollectionDto>> Handle(ListMyAppCollections r, CancellationToken ct)
    {
        var mine = (await mediator.Send(new ListLaunchableApps(), ct)).Select(a => a.Id).ToHashSet();
        return [.. (await RowsAsync(ct)).Select(c => c with { ApplicationIds = [.. c.ApplicationIds.Where(mine.Contains)] }).Where(c => c.ApplicationIds.Count > 0)];
    }

    private async Task<List<AppCollectionDto>> RowsAsync(CancellationToken ct) =>
        [.. (await db.AppCollections.IgnoreQueryFilters().AsNoTracking().Where(c => c.TenantId == me.TenantId && c.DeletedAt == null)
            .OrderBy(c => c.Position).ThenBy(c => c.Name).ThenBy(c => c.Id).ToListAsync(ct)).Select(Dto)];

    private static AppCollectionDto Dto(Domain.AppCollection c) =>
        new(c.Id, c.Name, c.Description, c.Position, JsonSerializer.Deserialize<Guid[]>(c.ApplicationIds) ?? []);
}
