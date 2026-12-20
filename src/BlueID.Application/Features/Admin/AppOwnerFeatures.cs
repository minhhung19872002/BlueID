using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>docs/00 D105 (docs/13 row 9h): an owner of one of the tenant's registered applications.</summary>
public sealed record AppOwnerDto(Guid UserId, string UserPrincipalName, string DisplayName, DateTimeOffset AddedAt);

public sealed record ListAppOwners(Guid ApplicationId) : IRequest<IReadOnlyList<AppOwnerDto>>;

public sealed record AddAppOwner(Guid ApplicationId, Guid UserId) : IRequest<AppOwnerDto>;

public sealed record RemoveAppOwner(Guid ApplicationId, Guid UserId) : IRequest<Unit>;

/// <summary>The applications the signed-in person owns, as administrators see them.</summary>
public sealed record ListMyOwnedApps : IRequest<IReadOnlyList<TenantAppDto>>;

/// <summary>
/// Refuses (404 <c>application_not_found</c>) unless the signed-in person, still an enabled member, owns the application now. Every
/// <c>/me/v1/owned-applications/{id}</c> action sends this first, then the same command administrators use.
/// </summary>
public sealed record EnsureMyOwnedApp(Guid ApplicationId) : IRequest<Unit>;

public sealed class AppOwnerHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, ISender mediator)
    : IRequestHandler<ListAppOwners, IReadOnlyList<AppOwnerDto>>, IRequestHandler<AddAppOwner, AppOwnerDto>, IRequestHandler<RemoveAppOwner, Unit>,
      IRequestHandler<ListMyOwnedApps, IReadOnlyList<TenantAppDto>>, IRequestHandler<EnsureMyOwnedApp, Unit>
{
    public async Task<IReadOnlyList<AppOwnerDto>> Handle(ListAppOwners r, CancellationToken ct)
    {
        await AppOfTenantAsync(r.ApplicationId, ct);
        return await (from o in db.AppOwners.IgnoreQueryFilters().AsNoTracking()
                      join u in db.Users.IgnoreQueryFilters().AsNoTracking() on o.UserId equals u.Id
                      where o.TenantId == me.TenantId && o.ApplicationId == r.ApplicationId
                      orderby u.DisplayName, u.Id
                      select new AppOwnerDto(u.Id, u.UserPrincipalName, u.DisplayName, o.CreatedAt)).ToListAsync(ct);
    }

    public async Task<AppOwnerDto> Handle(AddAppOwner r, CancellationToken ct)
    {
        var row = await writer.AddAppOwnerAsync(me.TenantId, r.ApplicationId, r.UserId, me.Actor, ct);
        var u = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstAsync(x => x.Id == r.UserId, ct);
        return new AppOwnerDto(u.Id, u.UserPrincipalName, u.DisplayName, row.CreatedAt);
    }

    public async Task<Unit> Handle(RemoveAppOwner r, CancellationToken ct)
    {
        await writer.RemoveAppOwnerAsync(me.TenantId, r.ApplicationId, r.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<TenantAppDto>> Handle(ListMyOwnedApps r, CancellationToken ct)
    {
        var owned = await OwnedIdsAsync(ct);
        if (owned.Count == 0)
        {
            return [];
        }

        var all = await mediator.Send(new ListTenantApps(), ct);
        return [.. all.Where(a => owned.Contains(a.Id))];
    }

    public async Task<Unit> Handle(EnsureMyOwnedApp r, CancellationToken ct)
    {
        if (!(await OwnedIdsAsync(ct)).Contains(r.ApplicationId))
        {
            throw AppException.NotFound("application_not_found");
        }

        return Unit.Value;
    }

    /// <summary>Owned live applications of the tenant; none at all while the person is not an enabled member (D105).</summary>
    private async Task<List<Guid>> OwnedIdsAsync(CancellationToken ct)
    {
        var member = await db.Users.IgnoreQueryFilters().AsNoTracking()
            .AnyAsync(u => u.Id == me.UserId && u.TenantId == me.TenantId && u.DeletedAt == null && u.AccountType == AccountType.Member && u.Status == UserStatus.Active, ct);
        if (!member)
        {
            return [];
        }

        return await (from o in db.AppOwners.IgnoreQueryFilters().AsNoTracking()
                      join a in db.ClientApplications.IgnoreQueryFilters().AsNoTracking() on o.ApplicationId equals a.Id
                      where o.TenantId == me.TenantId && o.UserId == me.UserId && a.TenantId == me.TenantId && a.DeletedAt == null && !a.FirstParty
                      select a.Id).ToListAsync(ct);
    }

    private async Task AppOfTenantAsync(Guid id, CancellationToken ct)
    {
        if (!await db.ClientApplications.IgnoreQueryFilters().AsNoTracking().AnyAsync(a => a.Id == id && a.TenantId == me.TenantId && a.DeletedAt == null, ct))
        {
            throw AppException.NotFound("application_not_found");
        }
    }
}
