using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Directory;

/// <summary>Contract 1.41 (docs/00 D107, docs/13 row 7l): an attribute the organisation added to its people.</summary>
public sealed record ExtensionAttributeDto(string Name, string DisplayName, string Type, string? Description, int InUse);

public sealed record ListExtensionAttributes(bool Security = false) : IRequest<IReadOnlyList<ExtensionAttributeDto>>;

public sealed record SaveExtensionAttribute(string? Existing, string Name, string DisplayName, string Type, string? Description, bool Security = false) : IRequest<ExtensionAttributeDto>;

public sealed record DeleteExtensionAttribute(string Name, bool Security = false) : IRequest<Unit>;

/// <summary>Contract 1.41 (docs/00 D110): a person's custom security attribute values (attribute roles only).</summary>
public sealed record GetSecurityAttributeValues(Guid UserId) : IRequest<IReadOnlyDictionary<string, System.Text.Json.JsonElement>>;

public sealed record SetSecurityAttributeValues(Guid UserId, IReadOnlyDictionary<string, System.Text.Json.JsonElement>? Values)
    : IRequest<IReadOnlyDictionary<string, System.Text.Json.JsonElement>>;

public sealed class ExtensionAttributeHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me)
    : IRequestHandler<ListExtensionAttributes, IReadOnlyList<ExtensionAttributeDto>>, IRequestHandler<SaveExtensionAttribute, ExtensionAttributeDto>,
      IRequestHandler<DeleteExtensionAttribute, Unit>, IRequestHandler<GetSecurityAttributeValues, IReadOnlyDictionary<string, System.Text.Json.JsonElement>>,
      IRequestHandler<SetSecurityAttributeValues, IReadOnlyDictionary<string, System.Text.Json.JsonElement>>
{
    private static readonly IReadOnlyDictionary<string, System.Text.Json.JsonElement> None = new Dictionary<string, System.Text.Json.JsonElement>();

    public async Task<IReadOnlyDictionary<string, System.Text.Json.JsonElement>> Handle(GetSecurityAttributeValues r, CancellationToken ct)
    {
        var stored = await db.Users.IgnoreQueryFilters().AsNoTracking().Where(u => u.Id == r.UserId && u.TenantId == me.TenantId && u.DeletedAt == null)
            .Select(u => u.SecurityAttributes).FirstOrDefaultAsync(ct) ?? throw Common.AppException.NotFound("user_not_found");
        return ExtensionAttributes.Read(stored) ?? None;
    }

    public async Task<IReadOnlyDictionary<string, System.Text.Json.JsonElement>> Handle(SetSecurityAttributeValues r, CancellationToken ct)
    {
        var user = await writer.SetSecurityAttributesAsync(me.TenantId, r.UserId, r.Values ?? None, me.Actor, ct);
        return ExtensionAttributes.Read(user.SecurityAttributes) ?? None;
    }

    public async Task<IReadOnlyList<ExtensionAttributeDto>> Handle(ListExtensionAttributes r, CancellationToken ct)
    {
        var rows = await db.ExtensionAttributes.IgnoreQueryFilters().AsNoTracking().Where(x => x.TenantId == me.TenantId && x.Security == r.Security).OrderBy(x => x.Name).ToListAsync(ct);
        var list = new List<ExtensionAttributeDto>();
        foreach (var x in rows)
        {
            list.Add(new ExtensionAttributeDto(x.Name, x.DisplayName, x.Type, x.Description, await InUseAsync(x.Name, r.Security, ct)));
        }

        return list;
    }

    public async Task<ExtensionAttributeDto> Handle(SaveExtensionAttribute r, CancellationToken ct)
    {
        var x = await writer.SaveExtensionAttributeAsync(me.TenantId, r.Existing, r.Name, r.DisplayName, r.Type, r.Description, me.Actor, ct, r.Security);
        return new ExtensionAttributeDto(x.Name, x.DisplayName, x.Type, x.Description, await InUseAsync(x.Name, r.Security, ct));
    }

    public async Task<Unit> Handle(DeleteExtensionAttribute r, CancellationToken ct)
    {
        await writer.DeleteExtensionAttributeAsync(me.TenantId, r.Name, me.Actor, ct, r.Security);
        return Unit.Value;
    }

    /// <summary>People (not deleted) holding a value, so administrators see what deleting would erase.</summary>
    private async Task<int> InUseAsync(string name, bool security, CancellationToken ct) => security
        ? await db.Database.SqlQuery<int>(
            $"SELECT count(*)::int AS \"Value\" FROM directory.users WHERE tenant_id = {me.TenantId} AND deleted_at IS NULL AND security_attributes ? {name}").SingleAsync(ct)
        : await db.Database.SqlQuery<int>(
            $"SELECT count(*)::int AS \"Value\" FROM directory.users WHERE tenant_id = {me.TenantId} AND deleted_at IS NULL AND extensions ? {name}").SingleAsync(ct);
}
