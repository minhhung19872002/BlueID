using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.80 (docs/00 D161): the organisation's short name. Its former names stay its own for good; domains, sign-in names and mail
    /// addresses do not change. 409 <c>tenant_slug_taken</c> when the name is or ever was another organisation's. Idempotent.
    /// </summary>
    Task RenameSlugAsync(Guid tenantId, string slug, string? platformSuffix, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    private static readonly (string, string)[] SlugTaken = [("ux_tenants_slug", "tenant_slug_taken"), ("ux_tenant_slugs_slug", "tenant_slug_taken")];

    public async Task RenameSlugAsync(Guid tenantId, string slug, string? platformSuffix, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var tenant = await db.Tenants.IgnoreQueryFilters().FirstOrDefaultAsync(t => t.Id == tenantId && t.DeletedAt == null, ct)
                         ?? throw AppException.NotFound("tenant_not_found");
            await db.Entry(tenant).ReloadAsync(ct); // Behind the lock: a rename that has just finished counts.
            var before = tenant.Slug;
            if (before == slug)
            {
                return false;
            }

            await LockNameAsync(slug, ct);
            if (await PlatformDomains.TakenAsync(db, tenantId, slug, platformSuffix, ct))
            {
                throw AppException.Conflict("tenant_slug_taken");
            }

            tenant.Slug = slug;
            // The name it leaves too: an organisation created by a node still on the version before 1.80 has no row yet (BUG-207).
            var known = await db.TenantSlugs.IgnoreQueryFilters().Where(s => s.TenantId == tenantId).Select(s => s.Slug).ToListAsync(ct);
            db.TenantSlugs.AddRange(new[] { before, slug }.Except(known, StringComparer.Ordinal).Select(n => new TenantSlug { TenantId = tenantId, Slug = n }));

            await SaveUniqueAsync(ct, SlugTaken);
            await ChangeAsync(tenantId, "tenant", tenantId, "slug_changed", new { slug, previousSlug = before }, ct, "tenant.slug_changed");
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.slug_changed", "tenant", tenantId, new { slug = before }, new { slug }), ct);
            return true;
        }, ct);

    /// <summary>
    /// One name at a time: short names and names under the platform's domain live in two tables, and the same name must not go to two organisations
    /// that ask at the same moment.
    /// </summary>
    private Task LockNameAsync(string name, CancellationToken ct) =>
        db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock(hashtextextended('blueid:name:' || {name}, 0))", ct);
}
