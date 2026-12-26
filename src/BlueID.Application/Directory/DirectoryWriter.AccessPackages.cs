using BlueID.Application.Common;
using BlueID.Domain;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Directory;

/// <summary>
/// What an administrator sets on an access package (docs/00 D104). SecondApproverIds (contract 1.62): null keeps what the package has, empty = one approval.
/// </summary>
public sealed record AccessPackageInput(string Name, string? Description, IReadOnlyList<Guid>? GroupIds, IReadOnlyList<Guid>? AppIds, bool Requestable,
    IReadOnlyList<Guid>? RequestorGroupIds, bool ApprovalRequired, string Approvers, IReadOnlyList<Guid>? ApproverIds, bool RequireJustification, int DurationDays,
    IReadOnlyList<Guid>? SecondApproverIds = null);

/// <summary>docs/00 D104: who may ask for a package and who may decide a request. One rule for the writer and the queries.</summary>
public static class AccessPackageRules
{
    public const string Manager = "MANAGER";
    public const string Selected = "SELECTED";
    public const int MaxResources = 20;
    public const int MaxPeople = 20;
    /// <summary>A request nobody decided ends after this many days (as in Entra); the second approval has its own.</summary>
    public const int PendingDays = 14;

    /// <summary>Members only (never guests or resource accounts), and, when the package names groups, direct members of one of them.</summary>
    public static bool MayRequest(AccessPackage package, User user, IReadOnlyCollection<Guid> directGroups) =>
        package.Requestable && user.AccountType == AccountType.Member && user.Status == UserStatus.Active && user.DeletedAt == null &&
        (package.RequestorGroupIds.Count == 0 || package.RequestorGroupIds.Any(directGroups.Contains));

    /// <summary>Contract 1.62: the request has its first approval and waits for the second.</summary>
    public static bool AtSecondStep(AccessPackage package, AccessPackageAssignment request) => package.SecondApprovalRequired && request.FirstDecidedAt is not null;

    /// <summary>
    /// Nobody approves their own request; the manager decides, or the chosen approvers (also for people without a manager). The second step (contract
    /// 1.62) belongs to its own approvers, without the person who gave the first approval.
    /// </summary>
    public static bool MayApprove(AccessPackage package, AccessPackageAssignment request, Guid? requesterManager, Guid approverId) =>
        approverId != request.UserId && (AtSecondStep(package, request)
            ? approverId != request.FirstDecidedBy && package.SecondApproverIds.Contains(approverId)
            : package.Approvers == Manager && requesterManager is { } m ? m == approverId : package.ApproverIds.Contains(approverId));
}

public partial interface IDirectoryWriter
{
    /// <summary>docs/00 D104: creates (id null) or changes an access package. Changes apply to later deliveries.</summary>
    Task<AccessPackage> SaveAccessPackageAsync(Guid tenantId, Guid? id, AccessPackageInput input, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D104: deletes a package nobody holds or waits for.</summary>
    Task DeleteAccessPackageAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D104: a member asks for a package; delivered at once when it needs no approval.</summary>
    Task<AccessPackageAssignment> RequestAccessPackageAsync(Guid tenantId, Guid packageId, Guid userId, string? justification, Actor actor, CancellationToken ct);

    /// <summary>
    /// docs/00 D104: an approver approves (delivers) or denies a pending request. Contract 1.62: with two steps the first approval leaves it PENDING for
    /// the second approvers; 409 <c>access_package_second_approver_missing</c> when nobody else could give that one.
    /// </summary>
    Task<AccessPackageAssignment> DecideAccessPackageRequestAsync(Guid tenantId, Guid assignmentId, Guid approverId, bool approve, string? note, Actor actor,
        CancellationToken ct);

    /// <summary>docs/00 D104: an administrator gives a package directly (no request, no approval).</summary>
    Task<AccessPackageAssignment> AssignAccessPackageAsync(Guid tenantId, Guid packageId, Guid userId, Actor actor, CancellationToken ct);

    /// <summary>
    /// docs/00 D104: ends a pending request (CANCELLED) or a delivered assignment (REMOVED, access taken back). <paramref name="userId"/> set = the person
    /// acting on their own assignment.
    /// </summary>
    Task EndAccessPackageAssignmentAsync(Guid tenantId, Guid assignmentId, Guid? userId, Actor actor, CancellationToken ct);

    /// <summary>docs/00 D104: ends assignments whose time is over and requests nobody decided (background monitor; tests call it).</summary>
    Task<int> ExpireAccessPackagesAsync(CancellationToken ct);
}

public sealed partial class DirectoryWriter
{
    private static readonly string[] LiveStatuses = ["PENDING", "DELIVERED"];

    public async Task<AccessPackage> SaveAccessPackageAsync(Guid tenantId, Guid? id, AccessPackageInput input, Actor actor, CancellationToken ct)
    {
        var name = Infrastructure.Text.Identifiers.CleanText(input.Name ?? "");
        var description = Infrastructure.Text.Identifiers.CleanText(input.Description ?? "");
        var groupIds = (input.GroupIds ?? []).Distinct().ToList();
        var appIds = (input.AppIds ?? []).Distinct().ToList();
        var requestorGroups = (input.RequestorGroupIds ?? []).Distinct().ToList();
        var approverIds = (input.ApproverIds ?? []).Distinct().ToList();
        var secondIds = input.ApprovalRequired ? input.SecondApproverIds?.Distinct().ToList() : [];
        var errors = new List<FieldError>();
        if (name.Length is 0 or > 200)
        {
            errors.Add(new FieldError("name", "access_package_name_invalid"));
        }

        if (description.Length > 1000)
        {
            errors.Add(new FieldError("description", "access_package_name_invalid"));
        }

        if (groupIds.Count + appIds.Count == 0 || groupIds.Count > AccessPackageRules.MaxResources || appIds.Count > AccessPackageRules.MaxResources)
        {
            errors.Add(new FieldError("groupIds", "access_package_resources_invalid"));
        }

        if (input.Approvers is not (AccessPackageRules.Manager or AccessPackageRules.Selected) || approverIds.Count > AccessPackageRules.MaxPeople ||
            secondIds?.Count > AccessPackageRules.MaxPeople ||
            (input.ApprovalRequired && input.Approvers == AccessPackageRules.Selected && approverIds.Count == 0) ||
            requestorGroups.Count > AccessPackageRules.MaxResources)
        {
            errors.Add(new FieldError("approvers", "access_package_approvers_invalid"));
        }

        if (input.DurationDays is < 1 or > 365)
        {
            errors.Add(new FieldError("durationDays", "access_package_duration_invalid"));
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        // Groups a package hands out are plain assigned groups of this tenant: rules or a source directory own the others.
        var usable = await db.Groups.IgnoreQueryFilters().CountAsync(g => groupIds.Contains(g.Id) && g.TenantId == tenantId && g.DeletedAt == null &&
                                                                         g.Membership == GroupMembership.Assigned && g.Source != UserSource.Scim &&
                                                                         g.Source != UserSource.LdapSync, ct);
        if (usable != groupIds.Count ||
            await db.Groups.IgnoreQueryFilters().CountAsync(g => requestorGroups.Contains(g.Id) && g.TenantId == tenantId && g.DeletedAt == null, ct) != requestorGroups.Count)
        {
            throw new ValidationFailedException([new FieldError("groupIds", "access_package_resources_invalid")]);
        }

        foreach (var app in appIds)
        {
            await AppOfTenantAsync(tenantId, app, ct);
        }

        if (await db.Users.IgnoreQueryFilters().CountAsync(u => approverIds.Contains(u.Id) && u.TenantId == tenantId && u.DeletedAt == null &&
                                                                u.Status == UserStatus.Active && u.AccountType == AccountType.Member, ct) != approverIds.Count)
        {
            throw new ValidationFailedException([new FieldError("approverIds", "access_package_approvers_invalid")]);
        }

        if (secondIds is { Count: > 0 } &&
            await db.Users.IgnoreQueryFilters().CountAsync(u => secondIds.Contains(u.Id) && u.TenantId == tenantId && u.DeletedAt == null &&
                                                                u.Status == UserStatus.Active && u.AccountType == AccountType.Member, ct) != secondIds.Count)
        {
            throw new ValidationFailedException([new FieldError("secondApproverIds", "access_package_approvers_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            AccessPackage row;
            object? before = null;
            if (id is { } existing)
            {
                row = await db.AccessPackages.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == existing && p.TenantId == tenantId && p.DeletedAt == null, ct)
                      ?? throw AppException.NotFound("access_package_not_found");
                before = Snapshot(row);
            }
            else
            {
                row = new AccessPackage { TenantId = tenantId };
                db.AccessPackages.Add(row);
            }

            row.Name = name;
            row.Description = description.Length == 0 ? null : description;
            row.GroupIds = groupIds;
            row.AppIds = appIds;
            row.Requestable = input.Requestable;
            row.RequestorGroupIds = requestorGroups;
            row.ApprovalRequired = input.ApprovalRequired;
            row.Approvers = input.Approvers;
            row.ApproverIds = approverIds;
            if (secondIds is not null)
            {
                row.SecondApprovalRequired = secondIds.Count > 0;
                row.SecondApproverIds = secondIds;
            }

            row.RequireJustification = input.RequireJustification;
            row.DurationDays = input.DurationDays;
            await SaveUniqueAsync(ct, ("ux_access_packages_name", "access_package_name_taken"));
            await audit.WriteAsync(Audit(actor, tenantId, id is null ? "access_package.created" : "access_package.updated", "access_package", row.Id, before,
                Snapshot(row)), ct);
            return row;
        }, ct);
    }

    public async Task DeleteAccessPackageAsync(Guid tenantId, Guid id, Actor actor, CancellationToken ct)
    {
        var row = await db.AccessPackages.IgnoreQueryFilters().FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId && p.DeletedAt == null, ct)
                  ?? throw AppException.NotFound("access_package_not_found");
        if (await db.AccessPackageAssignments.IgnoreQueryFilters().AnyAsync(a => a.PackageId == id && a.DeletedAt == null && LiveStatuses.Contains(a.Status), ct))
        {
            throw AppException.Conflict("access_package_in_use");
        }

        await InTransactionAsync(async () =>
        {
            row.DeletedAt = clock.GetUtcNow();
            await db.SaveChangesAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, "access_package.deleted", "access_package", id, Snapshot(row), null), ct);
            return true;
        }, ct);
    }

    public async Task<AccessPackageAssignment> RequestAccessPackageAsync(Guid tenantId, Guid packageId, Guid userId, string? justification, Actor actor,
        CancellationToken ct)
    {
        var package = await LivePackageAsync(tenantId, packageId, ct);
        var user = await FindUserAsync(tenantId, userId, ct);
        var direct = await db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == userId && m.DeletedAt == null).Select(m => m.GroupId).ToListAsync(ct);
        if (!AccessPackageRules.MayRequest(package, user, direct))
        {
            // Same answer as a missing package: people only learn about packages they may ask for.
            throw AppException.NotFound("access_package_not_found");
        }

        var reason = Infrastructure.Text.Identifiers.CleanText(justification ?? "");
        if (reason.Length > 500 || (package.RequireJustification && reason.Length == 0))
        {
            throw new ValidationFailedException([new FieldError("justification", "access_package_justification_required")]);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = new AccessPackageAssignment { TenantId = tenantId, PackageId = packageId, UserId = userId, Justification = reason.Length == 0 ? null : reason };
            db.AccessPackageAssignments.Add(row);
            await SaveUniqueAsync(ct, ("ux_access_package_assignments_live", "access_package_already_requested"));
            await audit.WriteAsync(Audit(actor, tenantId, "access_package.requested", "access_package", packageId, null,
                new { assignment = row.Id, userId, justification = row.Justification }), ct);
            if (!package.ApprovalRequired)
            {
                await DeliverAsync(package, row, Actor.System, ct);
            }

            return row;
        }, ct);
    }

    public async Task<AccessPackageAssignment> DecideAccessPackageRequestAsync(Guid tenantId, Guid assignmentId, Guid approverId, bool approve, string? note,
        Actor actor, CancellationToken ct)
    {
        var row = await db.AccessPackageAssignments.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(a => a.Id == assignmentId && a.TenantId == tenantId && a.DeletedAt == null && a.Status == "PENDING", ct)
                  ?? throw AppException.NotFound("access_package_request_not_found");
        var package = await LivePackageAsync(tenantId, row.PackageId, ct);
        var manager = await db.Users.IgnoreQueryFilters().Where(u => u.Id == row.UserId).Select(u => u.ManagerId).FirstOrDefaultAsync(ct);
        if (!AccessPackageRules.MayApprove(package, row, manager, approverId))
        {
            throw AppException.NotFound("access_package_request_not_found");
        }

        var text = Infrastructure.Text.Identifiers.CleanText(note ?? "");
        if (text.Length > 500)
        {
            throw new ValidationFailedException([new FieldError("note", "access_package_justification_required")]);
        }

        if (approve && package.SecondApprovalRequired && !AccessPackageRules.AtSecondStep(package, row))
        {
            return await ApproveFirstStepAsync(package, row, approverId, text.Length == 0 ? null : text, actor, ct);
        }

        var step = row.FirstDecidedAt;
        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            // Re-read under the lock: two approvers may answer at once; the first one decides. The same step as the one checked above.
            var changed = await db.AccessPackageAssignments.IgnoreQueryFilters().Where(a => a.Id == assignmentId && a.Status == "PENDING" && a.FirstDecidedAt == step)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, approve ? "APPROVED" : "DENIED").SetProperty(a => a.DecidedBy, approverId)
                    .SetProperty(a => a.DecidedAt, clock.GetUtcNow()).SetProperty(a => a.DecisionNote, text.Length == 0 ? null : text), ct);
            if (changed == 0)
            {
                throw AppException.NotFound("access_package_request_not_found");
            }

            await db.Entry(row).ReloadAsync(ct);
            await audit.WriteAsync(Audit(actor, tenantId, approve ? "access_package.approved" : "access_package.denied", "access_package", package.Id, null,
                new { assignment = row.Id, row.UserId, note = row.DecisionNote }), ct);
            if (approve)
            {
                await DeliverAsync(package, row, Actor.System, ct);
            }
            else if (row.Status != "DENIED")
            {
                row.Status = "DENIED";
                await db.SaveChangesAsync(ct);
            }

            return row;
        }, ct);
    }

    /// <summary>Contract 1.62: the first of two approvals; nothing is given yet.</summary>
    private async Task<AccessPackageAssignment> ApproveFirstStepAsync(AccessPackage package, AccessPackageAssignment row, Guid approverId, string? note, Actor actor,
        CancellationToken ct)
    {
        // Better told now than a request that waits for nobody.
        if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => package.SecondApproverIds.Contains(u.Id) && u.Id != approverId && u.Id != row.UserId &&
                                                               u.TenantId == package.TenantId && u.DeletedAt == null && u.Status == UserStatus.Active, ct))
        {
            throw AppException.Conflict("access_package_second_approver_missing");
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(package.TenantId, ct);
            var now = clock.GetUtcNow();
            var changed = await db.AccessPackageAssignments.IgnoreQueryFilters().Where(a => a.Id == row.Id && a.Status == "PENDING" && a.FirstDecidedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.FirstDecidedBy, approverId).SetProperty(a => a.FirstDecidedAt, now).SetProperty(a => a.FirstDecisionNote, note), ct);
            if (changed == 0)
            {
                throw AppException.NotFound("access_package_request_not_found");
            }

            await db.Entry(row).ReloadAsync(ct);
            await audit.WriteAsync(Audit(actor, package.TenantId, "access_package.first_approved", "access_package", package.Id, null,
                new { assignment = row.Id, row.UserId, note }), ct);
            return row;
        }, ct);
    }

    public async Task<AccessPackageAssignment> AssignAccessPackageAsync(Guid tenantId, Guid packageId, Guid userId, Actor actor, CancellationToken ct)
    {
        var package = await LivePackageAsync(tenantId, packageId, ct);
        var user = await FindUserAsync(tenantId, userId, ct);
        if (user.AccountType == AccountType.Resource)
        {
            throw new ValidationFailedException([new FieldError("userId", "access_package_user_invalid")]);
        }

        return await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            var row = new AccessPackageAssignment { TenantId = tenantId, PackageId = packageId, UserId = userId, DecidedBy = actor.UserId, DecidedAt = clock.GetUtcNow() };
            db.AccessPackageAssignments.Add(row);
            await SaveUniqueAsync(ct, ("ux_access_package_assignments_live", "access_package_already_requested"));
            await audit.WriteAsync(Audit(actor, tenantId, "access_package.assigned", "access_package", packageId, null, new { assignment = row.Id, userId }), ct);
            await DeliverAsync(package, row, actor, ct);
            return row;
        }, ct);
    }

    public async Task EndAccessPackageAssignmentAsync(Guid tenantId, Guid assignmentId, Guid? userId, Actor actor, CancellationToken ct)
    {
        var row = await db.AccessPackageAssignments.IgnoreQueryFilters()
                      .FirstOrDefaultAsync(a => a.Id == assignmentId && a.TenantId == tenantId && a.DeletedAt == null && LiveStatuses.Contains(a.Status) &&
                                                (userId == null || a.UserId == userId), ct)
                  ?? throw AppException.NotFound("access_package_assignment_not_found");
        await InTransactionAsync(async () =>
        {
            await LockTenantAsync(tenantId, ct);
            await EndAsync(row, row.Status == "PENDING" ? "CANCELLED" : "REMOVED", actor, ct);
            return true;
        }, ct);
    }

    public async Task<int> ExpireAccessPackagesAsync(CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var staleBefore = now.AddDays(-AccessPackageRules.PendingDays);
        var due = await db.AccessPackageAssignments.IgnoreQueryFilters().AsNoTracking()
            .Where(a => a.DeletedAt == null && ((a.Status == "DELIVERED" && a.ExpiresAt <= now) || (a.Status == "PENDING" && (a.FirstDecidedAt ?? a.CreatedAt) <= staleBefore)))
            .OrderBy(a => a.Id).Select(a => new { a.Id, a.TenantId }).Take(500).ToListAsync(ct);
        foreach (var x in due)
        {
            await DueItemAsync("Access package assignment", x.TenantId, x.Id, () => InTransactionAsync(async () =>
            {
                await LockTenantAsync(x.TenantId, ct);
                var row = await db.AccessPackageAssignments.IgnoreQueryFilters().FirstAsync(a => a.Id == x.Id, ct);
                if (LiveStatuses.Contains(row.Status))
                {
                    await EndAsync(row, "EXPIRED", Actor.System, ct);
                }

                return true;
            }, ct), ct);
            db.ChangeTracker.Clear();
        }

        return due.Count;
    }

    private async Task<AccessPackage> LivePackageAsync(Guid tenantId, Guid packageId, CancellationToken ct) =>
        await db.AccessPackages.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(p => p.Id == packageId && p.TenantId == tenantId && p.DeletedAt == null, ct)
        ?? throw AppException.NotFound("access_package_not_found");

    /// <summary>
    /// Adds what the person does not have yet (checked first: a unique-index failure would abort the surrounding transaction) and records it, so that
    /// the end of the assignment takes back exactly that. Runs inside the caller's transaction, under the tenant directory lock.
    /// </summary>
    private async Task DeliverAsync(AccessPackage package, AccessPackageAssignment row, Actor actor, CancellationToken ct)
    {
        var added = new List<Guid>();
        foreach (var groupId in package.GroupIds)
        {
            var group = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(g => g.Id == groupId && g.TenantId == row.TenantId && g.DeletedAt == null, ct);
            if (group is null || group.Membership != GroupMembership.Assigned ||
                await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == groupId && m.MemberUserId == row.UserId && m.DeletedAt == null, ct))
            {
                continue;
            }

            await AddMemberAsync(row.TenantId, groupId, row.UserId, null, actor, ct);
            added.Add(groupId);
        }

        var apps = new List<Guid>();
        foreach (var appId in package.AppIds)
        {
            if (await db.AppAssignments.IgnoreQueryFilters().AnyAsync(a => a.AppId == appId && a.UserId == row.UserId && a.DeletedAt == null, ct) ||
                !(await db.SamlApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == appId && a.DeletedAt == null, ct) ||
                  await db.ClientApplications.IgnoreQueryFilters().AnyAsync(a => a.Id == appId && a.DeletedAt == null, ct)))
            {
                continue;
            }

            await AssignAppAsync(row.TenantId, appId, row.UserId, null, actor, ct);
            apps.Add(appId);
        }

        var now = clock.GetUtcNow();
        var tracked = await db.AccessPackageAssignments.IgnoreQueryFilters().FirstAsync(a => a.Id == row.Id, ct);
        tracked.Status = "DELIVERED";
        tracked.DeliveredAt = now;
        tracked.ExpiresAt = now.AddDays(package.DurationDays);
        tracked.AddedGroupIds = added;
        tracked.AddedAppIds = apps;
        await db.SaveChangesAsync(ct);
        row.Status = tracked.Status;
        row.DeliveredAt = tracked.DeliveredAt;
        row.ExpiresAt = tracked.ExpiresAt;
        await audit.WriteAsync(Audit(actor, row.TenantId, "access_package.delivered", "access_package", package.Id, null,
            new { assignment = row.Id, row.UserId, groups = added, apps, row.ExpiresAt }), ct);
    }

    /// <summary>
    /// Takes back what this assignment added. Something another live package of the person also hands out stays, and that assignment takes it over
    /// (so it goes when the last package holding it ends).
    /// </summary>
    private async Task EndAsync(AccessPackageAssignment row, string status, Actor actor, CancellationToken ct)
    {
        var others = await (from a in db.AccessPackageAssignments.IgnoreQueryFilters()
                            join p in db.AccessPackages.IgnoreQueryFilters() on a.PackageId equals p.Id
                            where a.UserId == row.UserId && a.Id != row.Id && a.Status == "DELIVERED" && a.DeletedAt == null && p.DeletedAt == null
                            select new { a, p }).ToListAsync(ct);
        foreach (var groupId in row.AddedGroupIds)
        {
            var heir = others.FirstOrDefault(o => o.p.GroupIds.Contains(groupId));
            if (heir is not null)
            {
                heir.a.AddedGroupIds = [.. heir.a.AddedGroupIds.Append(groupId).Distinct()];
                continue;
            }

            if (await db.GroupMembers.IgnoreQueryFilters().AnyAsync(m => m.GroupId == groupId && m.MemberUserId == row.UserId && m.DeletedAt == null, ct) &&
                await db.Groups.IgnoreQueryFilters().AnyAsync(g => g.Id == groupId && g.DeletedAt == null && g.Membership == GroupMembership.Assigned, ct))
            {
                await RemoveMemberAsync(row.TenantId, groupId, row.UserId, actor, ct);
            }
        }

        foreach (var appId in row.AddedAppIds)
        {
            var heir = others.FirstOrDefault(o => o.p.AppIds.Contains(appId));
            if (heir is not null)
            {
                heir.a.AddedAppIds = [.. heir.a.AddedAppIds.Append(appId).Distinct()];
                continue;
            }

            var assignment = await db.AppAssignments.IgnoreQueryFilters().AsNoTracking()
                .FirstOrDefaultAsync(a => a.AppId == appId && a.UserId == row.UserId && a.DeletedAt == null, ct);
            if (assignment is not null)
            {
                await UnassignAppAsync(row.TenantId, assignment.Id, actor, ct);
            }
        }

        var tracked = await db.AccessPackageAssignments.IgnoreQueryFilters().FirstAsync(a => a.Id == row.Id, ct);
        tracked.Status = status;
        tracked.EndedAt = clock.GetUtcNow();
        tracked.AddedGroupIds = [];
        tracked.AddedAppIds = [];
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(Audit(actor, row.TenantId, "access_package." + status.ToLowerInvariant(), "access_package", row.PackageId, null,
            new { assignment = row.Id, row.UserId }), ct);
    }

    private static object Snapshot(AccessPackage p) => new
    {
        p.Name, p.Description, p.GroupIds, p.AppIds, p.Requestable, p.RequestorGroupIds, p.ApprovalRequired, p.Approvers, p.ApproverIds, p.SecondApprovalRequired,
        p.SecondApproverIds, p.RequireJustification,
        p.DurationDays,
    };
}
