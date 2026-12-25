using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

public partial interface IDirectoryWriter
{
    /// <summary>
    /// Contract 1.55 (B-48, docs/00 D133): one more name under the platform's domain, verified at once. 409 <c>domain_taken</c> when it is or was
    /// another organisation's, <c>domain_exists</c>, <c>platform_domain_limit</c>.
    /// </summary>
    Task<TenantDomain> AddPlatformDomainAsync(Guid tenantId, string name, string suffix, Actor actor, CancellationToken ct);

    /// <summary>The platform domain the organisation keeps. 422 <c>domain_not_platform</c> for a domain of its own.</summary>
    Task SetFallbackDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    public async Task<TenantDomain> AddPlatformDomainAsync(Guid tenantId, string name, string suffix, Actor actor, CancellationToken ct) =>
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            await LockNameAsync(name, ct);
            if (await PlatformDomains.TakenAsync(db, tenantId, name, suffix, ct))
            {
                throw AppException.Conflict("domain_taken");
            }

            // The unique index over all organisations would answer "taken" for the organisation's own name.
            var domain = $"{name}.{suffix}";
            if (await db.Domains.IgnoreQueryFilters().AnyAsync(d => d.TenantId == tenantId && d.Domain == domain && d.DeletedAt == null, ct))
            {
                throw AppException.Conflict("domain_exists");
            }

            if (await db.Domains.IgnoreQueryFilters().CountAsync(d => d.TenantId == tenantId && d.IsPlatform && d.DeletedAt == null, ct) >= PlatformDomains.Max)
            {
                throw AppException.Conflict("platform_domain_limit");
            }

            return await AddDomainAsync(tenantId, domain, verified: true, isDefault: false, actor, ct, platform: true);
        }, ct);

    public async Task SetFallbackDomainAsync(Guid tenantId, Guid domainId, Actor actor, CancellationToken ct)
    {
        var d = await FindDomainAsync(tenantId, domainId, ct);
        if (!d.IsPlatform)
        {
            throw AppException.Unprocessable("domain_not_platform");
        }

        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            await db.Domains.IgnoreQueryFilters().Where(x => x.TenantId == tenantId && x.IsFallback && x.Id != domainId)
                .ExecuteUpdateAsync(x => x.SetProperty(v => v.IsFallback, false), ct);
            d.IsFallback = true;
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "tenant.domain_fallback", "domain", d.Id, null, new { domain = d.Domain }), ct);
            return true;
        }, ct);
    }
}
