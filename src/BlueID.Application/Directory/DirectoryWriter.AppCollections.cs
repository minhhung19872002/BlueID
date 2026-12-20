using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.41 (docs/00 D109): creates (<paramref name="id"/> null) or replaces an app collection of the tenant. Name 1–100 characters
    /// (<c>app_collection_name_invalid</c>, unique: 409 <c>app_collection_name_taken</c>); at most 50 collections (422 <c>app_collections_too_many</c>)
    /// and 100 applications each; every id must be a SAML application or an own OIDC application of the tenant (<c>app_collection_app_unknown</c>).
    /// </summary>
    Task<AppCollection> SaveAppCollectionAsync(Guid tenantId, Guid? id, string name, string? description, int position, IReadOnlyList<Guid> applicationIds,
        Actor actor, CancellationToken ct);

    /// <summary>Deletes a collection (404 <c>app_collection_not_found</c>); the applications are untouched.</summary>
    Task DeleteAppCollectionAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public const int MaxAppCollections = 50;
    public const int MaxAppsPerCollection = 100;

    public async Task<AppCollection> SaveAppCollectionAsync(Guid tenantId, Guid? id, string name, string? description, int position,
        IReadOnlyList<Guid> applicationIds, Actor actor, CancellationToken ct)
    {
        name = (name ?? "").Trim();
        description = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
        var errors = new List<FieldError>();
        if (name.Length is 0 or > 100)
        {
            errors.Add(new FieldError("name", "app_collection_name_invalid"));
        }

        if (description is { Length: > 500 })
        {
            errors.Add(new FieldError("description", "app_collection_name_invalid"));
        }

        var ids = applicationIds.Distinct().ToList();
        if (ids.Count > MaxAppsPerCollection)
        {
            errors.Add(new FieldError("applicationIds", "app_collections_too_many"));
        }
        else
        {
            var known = await db.SamlApplications.IgnoreQueryFilters().AsNoTracking().Where(a => a.TenantId == tenantId && a.DeletedAt == null && ids.Contains(a.Id))
                .Select(a => a.Id).ToListAsync(ct);
            known.AddRange(await db.ClientApplications.IgnoreQueryFilters().AsNoTracking()
                .Where(a => a.TenantId == tenantId && a.DeletedAt == null && !a.FirstParty && !a.ConformanceTestClient && ids.Contains(a.Id)).Select(a => a.Id).ToListAsync(ct));
            errors.AddRange(ids.Select((x, i) => (x, i)).Where(p => !known.Contains(p.x)).Select(p => new FieldError($"applicationIds[{p.i}]", "app_collection_app_unknown")));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            AppCollection row;
            object? before = null;
            if (id is { } existing)
            {
                row = await db.AppCollections.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == existing && c.TenantId == tenantId && c.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("app_collection_not_found");
                before = new { row.Name, row.Description, row.Position, ApplicationIds = JsonSerializer.Deserialize<Guid[]>(row.ApplicationIds) };
            }
            else
            {
                if (await db.AppCollections.IgnoreQueryFilters().CountAsync(c => c.TenantId == tenantId && c.DeletedAt == null, ct) >= MaxAppCollections)
                {
                    throw AppException.Unprocessable("app_collections_too_many");
                }

                row = new AppCollection { TenantId = tenantId, CreatedBy = actor.UserId };
                db.AppCollections.Add(row);
            }

            row.Name = name;
            row.Description = description;
            row.Position = position;
            row.ApplicationIds = JsonSerializer.Serialize(ids);
            await SaveUniqueAsync(ct, ("ux_app_collections_name", "app_collection_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, id is null ? "app_collection.created" : "app_collection.updated", "app_collection", row.Id, before,
                new { name, description, position, applicationIds = ids }), ct);
            return row;
        }, ct);
    }

    public async Task DeleteAppCollectionAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            var row = await db.AppCollections.IgnoreQueryFilters().FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId && c.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("app_collection_not_found");
            db.AppCollections.Remove(row);
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "app_collection.deleted", "app_collection", id, new { row.Name }, null), ct);
            return true;
        }, ct);
}
