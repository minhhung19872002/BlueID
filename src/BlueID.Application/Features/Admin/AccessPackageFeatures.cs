using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Mail;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Admin;

/// <summary>docs/00 D104 (docs/13 rows 18f, 3c, 10g): an access package as administrators see it.</summary>
public sealed record AccessPackageDto(Guid Id, string Name, string? Description, IReadOnlyList<Guid> GroupIds, IReadOnlyList<Guid> AppIds, bool Requestable,
    IReadOnlyList<Guid> RequestorGroupIds, bool ApprovalRequired, string Approvers, IReadOnlyList<Guid> ApproverIds, bool RequireJustification, int DurationDays,
    int Delivered, int Pending, bool SecondApprovalRequired = false, IReadOnlyList<Guid>? SecondApproverIds = null);

public sealed record AccessPackageAssignmentDto(Guid Id, Guid PackageId, Guid UserId, string? UserPrincipalName, string? DisplayName, string Status,
    string? Justification, string? DecidedBy, DateTimeOffset? DecidedAt, string? DecisionNote, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt,
    string? FirstDecidedBy = null, DateTimeOffset? FirstDecidedAt = null, string? FirstDecisionNote = null);

public sealed record ListAccessPackages : IRequest<IReadOnlyList<AccessPackageDto>>;

/// <remarks>SecondApproverIds (contract 1.62): people who approve after the first approval; left out = unchanged, empty = one approval.</remarks>
public sealed record SaveAccessPackage(Guid? Id, string Name, string? Description, IReadOnlyList<Guid>? GroupIds, IReadOnlyList<Guid>? AppIds, bool Requestable,
    IReadOnlyList<Guid>? RequestorGroupIds, bool ApprovalRequired, string Approvers, IReadOnlyList<Guid>? ApproverIds, bool RequireJustification, int DurationDays,
    IReadOnlyList<Guid>? SecondApproverIds = null)
    : IRequest<AccessPackageDto>;

public sealed record DeleteAccessPackage(Guid Id) : IRequest<Unit>;

public sealed record ListAccessPackageAssignments(Guid PackageId) : IRequest<IReadOnlyList<AccessPackageAssignmentDto>>;

public sealed record AssignAccessPackage(Guid PackageId, Guid UserId) : IRequest<AccessPackageAssignmentDto>;

public sealed record EndAccessPackageAssignment(Guid AssignmentId) : IRequest<Unit>;

/// <summary>
/// A package the signed-in person may ask for (or holds), with what it gives. Contract 1.62: how many approvals it takes, and which one a waiting request
/// waits for.
/// </summary>
public sealed record MyAccessPackageDto(Guid Id, string Name, string? Description, IReadOnlyList<string> Groups, IReadOnlyList<string> Applications,
    bool ApprovalRequired, bool RequireJustification, int DurationDays, Guid? AssignmentId, string? Status, DateTimeOffset? ExpiresAt,
    int ApprovalSteps = 0, int? WaitingStep = null);

/// <remarks>Contract 1.62: Step 2 = someone (FirstApprovedBy) already approved, with FirstNote.</remarks>
public sealed record MyApprovalDto(Guid AssignmentId, Guid PackageId, string PackageName, Guid UserId, string UserPrincipalName, string DisplayName,
    string? Justification, DateTimeOffset RequestedAt, int Step = 1, string? FirstApprovedBy = null, string? FirstNote = null);

public sealed record GetMyAccessPackages : IRequest<IReadOnlyList<MyAccessPackageDto>>;

public sealed record RequestMyAccessPackage(Guid PackageId, string? Justification) : IRequest<MyAccessPackageDto>;

public sealed record EndMyAccessPackage(Guid AssignmentId) : IRequest<Unit>;

public sealed record GetMyApprovals : IRequest<IReadOnlyList<MyApprovalDto>>;

public sealed record DecideMyApproval(Guid AssignmentId, bool Approve, string? Note) : IRequest<Unit>;

public sealed class AccessPackageHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, PermissionService permissions, PrivilegedGroups privileged,
    SecurityNotices notices)
    : IRequestHandler<ListAccessPackages, IReadOnlyList<AccessPackageDto>>, IRequestHandler<SaveAccessPackage, AccessPackageDto>,
      IRequestHandler<DeleteAccessPackage, Unit>, IRequestHandler<ListAccessPackageAssignments, IReadOnlyList<AccessPackageAssignmentDto>>,
      IRequestHandler<AssignAccessPackage, AccessPackageAssignmentDto>, IRequestHandler<EndAccessPackageAssignment, Unit>,
      IRequestHandler<GetMyAccessPackages, IReadOnlyList<MyAccessPackageDto>>, IRequestHandler<RequestMyAccessPackage, MyAccessPackageDto>,
      IRequestHandler<EndMyAccessPackage, Unit>, IRequestHandler<GetMyApprovals, IReadOnlyList<MyApprovalDto>>, IRequestHandler<DecideMyApproval, Unit>
{
    private static readonly string[] Live = ["PENDING", "DELIVERED"];

    public async Task<IReadOnlyList<AccessPackageDto>> Handle(ListAccessPackages r, CancellationToken ct) => await DtosAsync(null, ct);

    public async Task<AccessPackageDto> Handle(SaveAccessPackage r, CancellationToken ct)
    {
        // Handing out a package adds members and application assignments: its author must be allowed to do that by hand.
        var mine = await permissions.TenantWideAsync(me.UserId, ct);
        if (((r.GroupIds?.Count ?? 0) > 0 && !mine.Contains(Permissions.GroupsWrite)) || ((r.AppIds?.Count ?? 0) > 0 && !mine.Contains(Permissions.AppsWrite)))
        {
            throw AppException.Forbidden("access_package_permission");
        }

        // A group that grants application roles or admin rights is never handed out by request (docs/00 D67 privileged groups).
        foreach (var g in r.GroupIds ?? [])
        {
            if (await privileged.IsPrivilegedAsync(me.TenantId, g, ct))
            {
                throw new ValidationFailedException([new FieldError("groupIds", "access_package_resources_invalid")]);
            }
        }

        var row = await writer.SaveAccessPackageAsync(me.TenantId, r.Id, new AccessPackageInput(r.Name, r.Description, r.GroupIds, r.AppIds, r.Requestable,
            r.RequestorGroupIds, r.ApprovalRequired, r.Approvers, r.ApproverIds, r.RequireJustification, r.DurationDays, r.SecondApproverIds), me.Actor, ct);
        return (await DtosAsync(row.Id, ct))[0];
    }

    public async Task<Unit> Handle(DeleteAccessPackage r, CancellationToken ct)
    {
        await writer.DeleteAccessPackageAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<AccessPackageAssignmentDto>> Handle(ListAccessPackageAssignments r, CancellationToken ct) =>
        await (from a in db.AccessPackageAssignments.AsNoTracking()
               join u in db.Users.IgnoreQueryFilters() on a.UserId equals u.Id into us
               from u in us.DefaultIfEmpty()
               join d in db.Users.IgnoreQueryFilters() on a.DecidedBy equals d.Id into ds
               from d in ds.DefaultIfEmpty()
               join f in db.Users.IgnoreQueryFilters() on a.FirstDecidedBy equals f.Id into fs
               from f in fs.DefaultIfEmpty()
               where a.PackageId == r.PackageId && a.TenantId == me.TenantId && a.DeletedAt == null
               orderby a.CreatedAt descending
               select new AccessPackageAssignmentDto(a.Id, a.PackageId, a.UserId, u != null ? u.UserPrincipalName : null, u != null ? u.DisplayName : null, a.Status,
                   a.Justification, d != null ? d.UserPrincipalName : null, a.DecidedAt, a.DecisionNote, a.CreatedAt, a.ExpiresAt,
                   f != null ? f.UserPrincipalName : null, a.FirstDecidedAt, a.FirstDecisionNote)).Take(1000).ToListAsync(ct);

    public async Task<AccessPackageAssignmentDto> Handle(AssignAccessPackage r, CancellationToken ct)
    {
        var row = await writer.AssignAccessPackageAsync(me.TenantId, r.PackageId, r.UserId, me.Actor, ct);
        return (await Handle(new ListAccessPackageAssignments(r.PackageId), ct)).First(a => a.Id == row.Id);
    }

    public async Task<Unit> Handle(EndAccessPackageAssignment r, CancellationToken ct)
    {
        await writer.EndAccessPackageAssignmentAsync(me.TenantId, r.AssignmentId, null, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<MyAccessPackageDto>> Handle(GetMyAccessPackages r, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
        var direct = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == me.UserId && m.DeletedAt == null).Select(m => m.GroupId).ToListAsync(ct);
        var mine = await db.AccessPackageAssignments.AsNoTracking().Where(a => a.UserId == me.UserId && Live.Contains(a.Status)).ToListAsync(ct);
        var packages = await db.AccessPackages.AsNoTracking().Where(p => p.TenantId == me.TenantId).OrderBy(p => p.Name).ToListAsync(ct);
        var shown = packages.Where(p => mine.Any(a => a.PackageId == p.Id) || AccessPackageRules.MayRequest(p, user, direct)).ToList();
        var groupIds = shown.SelectMany(p => p.GroupIds).Distinct().ToList();
        var appIds = shown.SelectMany(p => p.AppIds).Distinct().ToList();
        var groupNames = await db.Groups.IgnoreQueryFilters().Where(g => groupIds.Contains(g.Id) && g.DeletedAt == null).ToDictionaryAsync(g => g.Id, g => g.DisplayName, ct);
        var appNames = (await db.ClientApplications.IgnoreQueryFilters().Where(a => appIds.Contains(a.Id)).Select(a => new { a.Id, a.Name }).ToListAsync(ct))
            .Concat(await db.SamlApplications.IgnoreQueryFilters().Where(a => appIds.Contains(a.Id)).Select(a => new { a.Id, a.Name }).ToListAsync(ct))
            .ToDictionary(a => a.Id, a => a.Name);
        return shown.Select(p =>
        {
            var a = mine.FirstOrDefault(x => x.PackageId == p.Id);
            return new MyAccessPackageDto(p.Id, p.Name, p.Description, p.GroupIds.Where(groupNames.ContainsKey).Select(g => groupNames[g]).ToList(),
                p.AppIds.Where(appNames.ContainsKey).Select(x => appNames[x]).ToList(), p.ApprovalRequired, p.RequireJustification, p.DurationDays, a?.Id, a?.Status,
                a?.ExpiresAt, !p.ApprovalRequired ? 0 : p.SecondApprovalRequired ? 2 : 1,
                a?.Status != "PENDING" ? null : AccessPackageRules.AtSecondStep(p, a) ? 2 : 1);
        }).ToList();
    }

    public async Task<MyAccessPackageDto> Handle(RequestMyAccessPackage r, CancellationToken ct)
    {
        var row = await writer.RequestAccessPackageAsync(me.TenantId, r.PackageId, me.UserId, r.Justification, me.Actor, ct);
        var package = await db.AccessPackages.AsNoTracking().FirstAsync(p => p.Id == r.PackageId, ct);
        if (row.Status == "PENDING")
        {
            var requester = await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
            var approvers = package.Approvers == AccessPackageRules.Manager && requester.ManagerId is { } m ? [m] : package.ApproverIds;
            await notices.AccessPackageRequestedAsync(package, requester, row.Justification, approvers.Where(a => a != me.UserId).ToList(), ct);
        }

        return (await Handle(new GetMyAccessPackages(), ct)).First(p => p.Id == r.PackageId);
    }

    public async Task<Unit> Handle(EndMyAccessPackage r, CancellationToken ct)
    {
        await writer.EndAccessPackageAssignmentAsync(me.TenantId, r.AssignmentId, me.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<MyApprovalDto>> Handle(GetMyApprovals r, CancellationToken ct)
    {
        var pending = await (from a in db.AccessPackageAssignments.AsNoTracking()
                             join p in db.AccessPackages.AsNoTracking() on a.PackageId equals p.Id
                             join u in db.Users.AsNoTracking() on a.UserId equals u.Id
                             join f in db.Users.IgnoreQueryFilters() on a.FirstDecidedBy equals f.Id into fs
                             from f in fs.DefaultIfEmpty()
                             where a.TenantId == me.TenantId && a.Status == "PENDING" && a.DeletedAt == null && p.DeletedAt == null && u.DeletedAt == null
                             orderby a.CreatedAt
                             select new { a, p, u.UserPrincipalName, u.DisplayName, u.ManagerId, First = f != null ? f.DisplayName : null }).Take(1000).ToListAsync(ct);
        return pending.Where(x => AccessPackageRules.MayApprove(x.p, x.a, x.ManagerId, me.UserId))
            .Select(x => new MyApprovalDto(x.a.Id, x.p.Id, x.p.Name, x.a.UserId, x.UserPrincipalName, x.DisplayName, x.a.Justification, x.a.CreatedAt,
                AccessPackageRules.AtSecondStep(x.p, x.a) ? 2 : 1, x.First, x.a.FirstDecisionNote)).ToList();
    }

    public async Task<Unit> Handle(DecideMyApproval r, CancellationToken ct)
    {
        var row = await writer.DecideAccessPackageRequestAsync(me.TenantId, r.AssignmentId, me.UserId, r.Approve, r.Note, me.Actor, ct);
        var package = await db.AccessPackages.IgnoreQueryFilters().AsNoTracking().FirstAsync(p => p.Id == row.PackageId, ct);
        if (row.Status == "PENDING")
        {
            // Contract 1.62: the first approval; the second approvers hear of the request now, the person once it is settled.
            var requester = await db.Users.AsNoTracking().FirstAsync(u => u.Id == row.UserId, ct);
            await notices.AccessPackageRequestedAsync(package, requester, row.Justification,
                package.SecondApproverIds.Where(a => a != row.UserId && a != me.UserId).ToList(), ct);
            return Unit.Value;
        }

        await notices.AccessPackageDecidedAsync(package, row, ct);
        return Unit.Value;
    }

    private async Task<List<AccessPackageDto>> DtosAsync(Guid? id, CancellationToken ct)
    {
        var packages = await db.AccessPackages.AsNoTracking().Where(p => p.TenantId == me.TenantId && (id == null || p.Id == id)).OrderBy(p => p.Name).ToListAsync(ct);
        var ids = packages.Select(p => p.Id).ToList();
        var counts = await db.AccessPackageAssignments.AsNoTracking().Where(a => ids.Contains(a.PackageId) && Live.Contains(a.Status)).GroupBy(a => a.PackageId)
            .Select(g => new { g.Key, Delivered = g.Count(a => a.Status == "DELIVERED"), Pending = g.Count(a => a.Status == "PENDING") }).ToDictionaryAsync(x => x.Key, ct);
        return packages.Select(p =>
        {
            var c = counts.GetValueOrDefault(p.Id);
            return new AccessPackageDto(p.Id, p.Name, p.Description, p.GroupIds, p.AppIds, p.Requestable, p.RequestorGroupIds, p.ApprovalRequired, p.Approvers,
                p.ApproverIds, p.RequireJustification, p.DurationDays, c?.Delivered ?? 0, c?.Pending ?? 0, p.SecondApprovalRequired, p.SecondApproverIds);
        }).ToList();
    }
}
