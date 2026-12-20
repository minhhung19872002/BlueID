using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Directory;

/// <summary>Contract 1.41 (docs/00 D107, docs/13 row 7l): an attribute the organisation added to its people.</summary>
public sealed record ExtensionAttributeDto(string Name, string DisplayName, string Type, string? Description, int InUse);

public sealed record ListExtensionAttributes : IRequest<IReadOnlyList<ExtensionAttributeDto>>;

public sealed record SaveExtensionAttribute(string? Existing, string Name, string DisplayName, string Type, string? Description) : IRequest<ExtensionAttributeDto>;

public sealed record DeleteExtensionAttribute(string Name) : IRequest<Unit>;

public sealed class ExtensionAttributeHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me)
    : IRequestHandler<ListExtensionAttributes, IReadOnlyList<ExtensionAttributeDto>>, IRequestHandler<SaveExtensionAttribute, ExtensionAttributeDto>,
      IRequestHandler<DeleteExtensionAttribute, Unit>
{
    public async Task<IReadOnlyList<ExtensionAttributeDto>> Handle(ListExtensionAttributes r, CancellationToken ct)
    {
        var rows = await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == me.TenantId).OrderBy(x => x.Name).ToListAsync(ct);
        var list = new List<ExtensionAttributeDto>();
        foreach (var x in rows)
        {
            list.Add(new ExtensionAttributeDto(x.Name, x.DisplayName, x.Type, x.Description, await InUseAsync(x.Name, ct)));
        }

        return list;
    }

    public async Task<ExtensionAttributeDto> Handle(SaveExtensionAttribute r, CancellationToken ct)
    {
        var x = await writer.SaveExtensionAttributeAsync(me.TenantId, r.Existing, r.Name, r.DisplayName, r.Type, r.Description, me.Actor, ct);
        return new ExtensionAttributeDto(x.Name, x.DisplayName, x.Type, x.Description, await InUseAsync(x.Name, ct));
    }

    public async Task<Unit> Handle(DeleteExtensionAttribute r, CancellationToken ct)
    {
        await writer.DeleteExtensionAttributeAsync(me.TenantId, r.Name, me.Actor, ct);
        return Unit.Value;
    }

    /// <summary>People (not deleted) holding a value, so administrators see what deleting would erase.</summary>
    private async Task<int> InUseAsync(string name, CancellationToken ct) =>
        await db.Database.SqlQuery<int>(
            $"SELECT count(*)::int AS \"Value\" FROM directory.users WHERE tenant_id = {me.TenantId} AND deleted_at IS NULL AND extensions ? {name}").SingleAsync(ct);
}
