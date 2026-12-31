using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Directory;

// ---------------- People (PROMPT 6.3) ----------------

public sealed record RenameUser(Guid Id, string UserPrincipalName) : IRequest<DirectoryUserDto>;
public sealed record AddAlias(Guid Id, string Address) : IRequest<DirectoryUserDto>;
public sealed record RemoveAlias(Guid Id, string Address) : IRequest<DirectoryUserDto>;
public sealed record SetManager(Guid Id, Guid? ManagerId) : IRequest<DirectoryUserDto>;
public sealed record SetUserOrgUnit(Guid Id, Guid? OrgUnitId) : IRequest<DirectoryUserDto>;
public sealed record DeleteUser(Guid Id) : IRequest<Unit>;
public sealed record ListDeletedUsers : IRequest<IReadOnlyList<DirectoryUserDto>>;
public sealed record RestoreUser(Guid Id) : IRequest<DirectoryUserDto>;
public sealed record PurgeUser(Guid Id) : IRequest<Unit>;
public sealed record ResetUserMfa(Guid Id) : IRequest<Unit>;
/// <summary>Contract 1.23 (B-03): no password = BlueID makes one and answers it once (never mailed, never logged).</summary>
public sealed record ResetUserPassword(Guid Id, string? Password, bool MustChange) : IRequest<ResetPasswordResult>;

/// <param name="Password">The password BlueID made; null when the administrator chose it.</param>
public sealed record ResetPasswordResult(string? Password);
public sealed record UserMemberOf(Guid Id) : IRequest<IReadOnlyList<DirectoryGroupDto>>;
/// <summary>Contract 1.88 (docs/05 13.61): the person's manager and direct reports, as far as the administrator reaches.</summary>
public sealed record UserManager(Guid Id) : IRequest<DirectoryUserDto>;
public sealed record UserDirectReports(Guid Id) : IRequest<IReadOnlyList<DirectoryUserDto>>;
public sealed record UserLicenses(Guid Id) : IRequest<IReadOnlyList<LicenseDto>>;
/// <summary>Contract 1.54 (B-46): the plans a licence does not give, replaced as a whole.</summary>
public sealed record SetUserLicensePlans(Guid Id, string Sku, IReadOnlyList<string>? DisabledPlans) : IRequest<IReadOnlyList<LicenseDto>>;
public sealed record AssignUserLicense(Guid Id, string Sku, IReadOnlyList<string>? DisabledPlans = null) : IRequest<IReadOnlyList<LicenseDto>>;
public sealed record RemoveUserLicense(Guid Id, string Sku) : IRequest<IReadOnlyList<LicenseDto>>;

public sealed class PeopleHandlers(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, DirectoryQueries queries, BlueIdDbContext db) :
    IRequestHandler<RenameUser, DirectoryUserDto>, IRequestHandler<AddAlias, DirectoryUserDto>, IRequestHandler<RemoveAlias, DirectoryUserDto>,
    IRequestHandler<SetManager, DirectoryUserDto>, IRequestHandler<SetUserOrgUnit, DirectoryUserDto>, IRequestHandler<DeleteUser, Unit>,
    IRequestHandler<ListDeletedUsers, IReadOnlyList<DirectoryUserDto>>, IRequestHandler<RestoreUser, DirectoryUserDto>, IRequestHandler<PurgeUser, Unit>,
    IRequestHandler<ResetUserMfa, Unit>, IRequestHandler<ResetUserPassword, ResetPasswordResult>, IRequestHandler<UserMemberOf, IReadOnlyList<DirectoryGroupDto>>,
    IRequestHandler<UserManager, DirectoryUserDto>, IRequestHandler<UserDirectReports, IReadOnlyList<DirectoryUserDto>>,
    IRequestHandler<UserLicenses, IReadOnlyList<LicenseDto>>, IRequestHandler<AssignUserLicense, IReadOnlyList<LicenseDto>>,
    IRequestHandler<RemoveUserLicense, IReadOnlyList<LicenseDto>>, IRequestHandler<SetUserLicensePlans, IReadOnlyList<LicenseDto>>
{
    public async Task<DirectoryUserDto> Handle(RenameUser r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        await writer.RenameUserAsync(me.TenantId, r.Id, r.UserPrincipalName ?? "", me.Actor, ct);
        return await Fresh(r.Id, ct);
    }

    public async Task<DirectoryUserDto> Handle(AddAlias r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        await writer.AddAliasAsync(me.TenantId, r.Id, r.Address ?? "", me.Actor, ct);
        return await Fresh(r.Id, ct);
    }

    public async Task<DirectoryUserDto> Handle(RemoveAlias r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        await writer.RemoveAliasAsync(me.TenantId, r.Id, r.Address ?? "", me.Actor, ct);
        return await Fresh(r.Id, ct);
    }

    public async Task<DirectoryUserDto> Handle(SetManager r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        if (r.ManagerId is { } manager)
        {
            // The manager must be someone this administrator can see (an org-unit administrator links only within reach).
            await reach.UserAsync(Permissions.UsersRead, manager, ct);
        }

        await writer.SetManagerAsync(me.TenantId, r.Id, r.ManagerId, me.Actor, ct);
        return await Fresh(r.Id, ct);
    }

    public async Task<DirectoryUserDto> Handle(SetUserOrgUnit r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        // An org-unit administrator can move people only between their own units.
        if (!await reach.TenantWideAsync(Permissions.UsersWrite, ct) && (r.OrgUnitId is not { } ou || !(await reach.UnitsAsync(Permissions.UsersWrite, ct)).Contains(ou)))
        {
            throw AppException.Forbidden("org_unit_outside_scope");
        }

        await writer.SetOrgUnitAsync(me.TenantId, r.Id, r.OrgUnitId, me.Actor, ct);
        return await Fresh(r.Id, ct);
    }

    public async Task<Unit> Handle(DeleteUser r, CancellationToken ct)
    {
        if (r.Id == me.UserId)
        {
            throw AppException.Unprocessable("cannot_disable_self");
        }

        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        await writer.DeleteUserAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<DirectoryUserDto>> Handle(ListDeletedUsers r, CancellationToken ct)
    {
        var all = await queries.DeletedUsersAsync(me.TenantId, ct);
        if (await reach.TenantWideAsync(Permissions.UsersWrite, ct))
        {
            return all;
        }

        var units = await reach.UnitsAsync(Permissions.UsersWrite, ct);
        return all.Where(u => u.OrgUnitId is { } ou && units.Contains(ou)).ToList();
    }

    public async Task<DirectoryUserDto> Handle(RestoreUser r, CancellationToken ct)
    {
        await EnsureDeletedInReachAsync(r.Id, ct);
        await writer.RestoreUserAsync(me.TenantId, r.Id, me.Actor, ct);
        return await Fresh(r.Id, ct);
    }

    public async Task<Unit> Handle(PurgeUser r, CancellationToken ct)
    {
        await EnsureDeletedInReachAsync(r.Id, ct);
        await writer.PurgeUserAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(ResetUserMfa r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersSecurity, r.Id, ct);
        await writer.ResetMfaAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<ResetPasswordResult> Handle(ResetUserPassword r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersSecurity, r.Id, ct);
        var generated = r.Password is null
            ? GeneratedPasswords.New(await db.PasswordPolicies.Where(p => p.TenantId == me.TenantId).Select(p => (int?)p.MinLength).FirstOrDefaultAsync(ct) ?? 0)
            : null;
        await writer.ChangePasswordAsync(me.TenantId, r.Id, generated ?? r.Password!, r.MustChange, "admin_reset", me.Actor, ct);
        return new ResetPasswordResult(generated);
    }

    public async Task<IReadOnlyList<DirectoryGroupDto>> Handle(UserMemberOf r, CancellationToken ct) =>
        await queries.MemberOfAsync(await reach.UserAsync(Permissions.UsersRead, r.Id, ct), false, ct);

    public async Task<DirectoryUserDto> Handle(UserManager r, CancellationToken ct)
    {
        var user = await reach.UserAsync(Permissions.UsersRead, r.Id, ct);
        return await queries.ManagerAsync(user, ct, await reach.UsersAsync(Permissions.UsersRead, ct)) ?? throw AppException.NotFound("manager_not_found");
    }

    public async Task<IReadOnlyList<DirectoryUserDto>> Handle(UserDirectReports r, CancellationToken ct)
    {
        var user = await reach.UserAsync(Permissions.UsersRead, r.Id, ct);
        return await queries.DirectReportsAsync(user, ct, await reach.UsersAsync(Permissions.UsersRead, ct));
    }

    public async Task<IReadOnlyList<LicenseDto>> Handle(UserLicenses r, CancellationToken ct) =>
        await queries.LicensesAsync(await reach.UserAsync(Permissions.UsersRead, r.Id, ct), ct);

    public async Task<IReadOnlyList<LicenseDto>> Handle(AssignUserLicense r, CancellationToken ct)
    {
        var u = await reach.UserAsync(Permissions.UsersRead, r.Id, ct);
        await writer.AssignLicenseAsync(me.TenantId, r.Id, null, r.Sku ?? "", me.Actor, ct, disabledPlans: r.DisabledPlans);
        return await queries.LicensesAsync(u, ct);
    }

    public async Task<IReadOnlyList<LicenseDto>> Handle(SetUserLicensePlans r, CancellationToken ct)
    {
        var u = await reach.UserAsync(Permissions.UsersRead, r.Id, ct);
        await writer.SetLicensePlansAsync(me.TenantId, r.Id, null, r.Sku, r.DisabledPlans ?? [], me.Actor, ct);
        return await queries.LicensesAsync(u, ct);
    }

    public async Task<IReadOnlyList<LicenseDto>> Handle(RemoveUserLicense r, CancellationToken ct)
    {
        var u = await reach.UserAsync(Permissions.UsersRead, r.Id, ct);
        await writer.RemoveLicenseAsync(me.TenantId, r.Id, null, r.Sku ?? "", me.Actor, ct);
        return await queries.LicensesAsync(u, ct);
    }

    private async Task<DirectoryUserDto> Fresh(Guid id, CancellationToken ct) =>
        await queries.UserDtoAsync(await queries.FindUserAsync(me.TenantId, id.ToString(), ct) ?? throw AppException.NotFound("user_not_found"), ct);

    private async Task EnsureDeletedInReachAsync(Guid id, CancellationToken ct)
    {
        var u = await db.Users.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == id && x.TenantId == me.TenantId && x.DeletedAt != null, ct)
                ?? throw AppException.NotFound("user_not_found");
        if (!await reach.TenantWideAsync(Permissions.UsersWrite, ct) && (u.OrgUnitId is not { } ou || !(await reach.UnitsAsync(Permissions.UsersWrite, ct)).Contains(ou)))
        {
            throw AppException.NotFound("user_not_found");
        }

        await reach.EnsureMayManageAsync(id, ct);
    }
}

// ---------------- Groups ----------------

public sealed record ListGroups(string? Search, string? Filter, int Top, string? Cursor, bool Count, bool? HasOwner = null) : IRequest<Page<DirectoryGroupDto>>;
public sealed record GetGroup(Guid Id) : IRequest<DirectoryGroupDto>;
public sealed record CreateGroup(string DisplayName, GroupType Type, string? Description, string? Mail, GroupMembership Membership, string? DynamicRule,
    GroupVisibility Visibility, Guid? OrgUnitId = null, bool? AllowGuests = null, bool IsAssignableToRole = false) : IRequest<DirectoryGroupDto>;
/// <summary>Contract 1.48 (B-40): null takes the group out of its unit.</summary>
public sealed record SetGroupOrgUnit(Guid Id, Guid? OrgUnitId) : IRequest<DirectoryGroupDto>;
public sealed record UpdateGroup(Guid Id, GroupPatch Patch) : IRequest<DirectoryGroupDto>;
public sealed record AddGroupAlias(Guid Id, string Address) : IRequest<DirectoryGroupDto>;
public sealed record RemoveGroupAlias(Guid Id, string Address) : IRequest<DirectoryGroupDto>;
public sealed record DeleteGroup(Guid Id) : IRequest<Unit>;
public sealed record ListDeletedGroups : IRequest<IReadOnlyList<DeletedGroupDto>>;
/// <param name="SkippedNestings">Contract 1.25: groups whose nesting with this one did not come back (it would now close a cycle or go too deep).</param>
public sealed record RestoredGroupDto(DirectoryGroupDto Group, IReadOnlyList<Guid> SkippedNestings);
public sealed record RestoreGroup(Guid Id) : IRequest<RestoredGroupDto>;
public sealed record PurgeGroup(Guid Id) : IRequest<Unit>;
public sealed record GroupMembers(Guid Id, bool Transitive) : IRequest<IReadOnlyList<MemberDto>>;
public sealed record AddGroupMember(Guid Id, Guid? UserId, Guid? GroupId) : IRequest<Unit>;
public sealed record RemoveGroupMember(Guid Id, Guid MemberId) : IRequest<Unit>;
public sealed record GroupOwners(Guid Id) : IRequest<IReadOnlyList<MemberDto>>;
public sealed record AddGroupOwner(Guid Id, Guid UserId) : IRequest<Unit>;
public sealed record RemoveGroupOwner(Guid Id, Guid UserId) : IRequest<Unit>;
public sealed record GroupLicenses(Guid Id) : IRequest<IReadOnlyList<string>>;
/// <summary>Contract 1.54 (B-46): the group's licences with their service plans.</summary>
public sealed record GroupLicensePlans(Guid Id) : IRequest<IReadOnlyList<GroupLicenseDto>>;
public sealed record SetGroupLicensePlans(Guid Id, string Sku, IReadOnlyList<string>? DisabledPlans) : IRequest<IReadOnlyList<GroupLicenseDto>>;
public sealed record AssignGroupLicense(Guid Id, string Sku, IReadOnlyList<string>? DisabledPlans = null) : IRequest<Unit>;
public sealed record RemoveGroupLicense(Guid Id, string Sku) : IRequest<Unit>;

public sealed class GroupHandlers(IDirectoryWriter writer, ICurrentUser me, DirectoryQueries queries, BlueIdDbContext db, Security.PrivilegedGroups privileged, AdminReach reach) :
    IRequestHandler<ListGroups, Page<DirectoryGroupDto>>, IRequestHandler<GetGroup, DirectoryGroupDto>, IRequestHandler<CreateGroup, DirectoryGroupDto>,
    IRequestHandler<UpdateGroup, DirectoryGroupDto>, IRequestHandler<DeleteGroup, Unit>, IRequestHandler<GroupMembers, IReadOnlyList<MemberDto>>,
    IRequestHandler<AddGroupMember, Unit>, IRequestHandler<RemoveGroupMember, Unit>, IRequestHandler<GroupOwners, IReadOnlyList<MemberDto>>,
    IRequestHandler<AddGroupOwner, Unit>, IRequestHandler<RemoveGroupOwner, Unit>, IRequestHandler<GroupLicenses, IReadOnlyList<string>>,
    IRequestHandler<GroupLicensePlans, IReadOnlyList<GroupLicenseDto>>, IRequestHandler<SetGroupLicensePlans, IReadOnlyList<GroupLicenseDto>>,
    IRequestHandler<AssignGroupLicense, Unit>, IRequestHandler<RemoveGroupLicense, Unit>, IRequestHandler<ListDeletedGroups, IReadOnlyList<DeletedGroupDto>>,
    IRequestHandler<RestoreGroup, RestoredGroupDto>, IRequestHandler<PurgeGroup, Unit>, IRequestHandler<AddGroupAlias, DirectoryGroupDto>,
    IRequestHandler<RemoveGroupAlias, DirectoryGroupDto>, IRequestHandler<SetGroupOrgUnit, DirectoryGroupDto>
{
    public async Task<IReadOnlyList<DeletedGroupDto>> Handle(ListDeletedGroups r, CancellationToken ct) =>
        await queries.DeletedGroupsAsync(me.TenantId, await reach.GroupsAsync(Permissions.GroupsWrite, ct), ct);

    public async Task<DirectoryGroupDto> Handle(SetGroupOrgUnit r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        await reach.EnsureMayPlaceGroupAsync(r.OrgUnitId, ct);
        return await queries.GroupDtoAsync(await writer.SetGroupOrgUnitAsync(me.TenantId, r.Id, r.OrgUnitId, me.Actor, ct), ct);
    }

    public async Task<RestoredGroupDto> Handle(RestoreGroup r, CancellationToken ct)
    {
        await reach.GroupAsync(Permissions.GroupsWrite, r.Id, ct, deleted: true);
        // Bringing back product roles, or a place in a privileged group or policy, gives rights back: global administrators only (BUG-095).
        await privileged.EnsureMayRestoreAsync(me.TenantId, r.Id, me.UserId, ct);
        var (group, skipped) = await writer.RestoreGroupAsync(me.TenantId, r.Id, me.Actor, ct);
        return new RestoredGroupDto(await queries.GroupDtoAsync(group, ct), skipped);
    }

    public async Task<Unit> Handle(PurgeGroup r, CancellationToken ct)
    {
        await reach.GroupAsync(Permissions.GroupsWrite, r.Id, ct, deleted: true);
        await writer.PurgeGroupAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Page<DirectoryGroupDto>> Handle(ListGroups r, CancellationToken ct) =>
        await queries.GroupsAsync(me.TenantId, r.Filter, r.Search, r.Top, r.Cursor, r.Count, await reach.GroupsAsync(Permissions.GroupsRead, ct), ct, r.HasOwner);

    public async Task<DirectoryGroupDto> Handle(GetGroup r, CancellationToken ct) => await queries.GroupDtoAsync(await Find(r.Id, ct), ct);

    public async Task<DirectoryGroupDto> Handle(CreateGroup r, CancellationToken ct)
    {
        await reach.EnsureMayPlaceGroupAsync(r.OrgUnitId, ct);
        if (r.Membership == GroupMembership.Dynamic)
        {
            await reach.EnsureMayUseRuleAsync(ct);
        }

        if (r.IsAssignableToRole)
        {
            await privileged.EnsureMayCreateAssignableAsync(me.UserId, ct);
        }

        return await queries.GroupDtoAsync(await writer.CreateGroupAsync(me.TenantId,
            new NewGroup(r.DisplayName ?? "", r.Type, r.Description, r.Mail, r.Membership, r.DynamicRule, r.Visibility, OrgUnitId: r.OrgUnitId, AllowGuests: r.AllowGuests, AssignableToRoles: r.IsAssignableToRole), me.Actor, ct), ct);
    }

    public async Task<DirectoryGroupDto> Handle(UpdateGroup r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        if (r.Patch.DynamicRule is not null)
        {
            await reach.EnsureMayUseRuleAsync(ct);
        }

        return await queries.GroupDtoAsync(await writer.UpdateGroupAsync(me.TenantId, r.Id, r.Patch, me.Actor, ct), ct);
    }

    public async Task<DirectoryGroupDto> Handle(AddGroupAlias r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        return await queries.GroupDtoAsync(await writer.AddGroupAliasAsync(me.TenantId, r.Id, r.Address, me.Actor, ct), ct);
    }

    public async Task<DirectoryGroupDto> Handle(RemoveGroupAlias r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        return await queries.GroupDtoAsync(await writer.RemoveGroupAliasAsync(me.TenantId, r.Id, r.Address, me.Actor, ct), ct);
    }

    public async Task<Unit> Handle(DeleteGroup r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        await writer.DeleteGroupAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<MemberDto>> Handle(GroupMembers r, CancellationToken ct) => await queries.MembersAsync(await Find(r.Id, ct), r.Transitive, ct);

    public async Task<Unit> Handle(AddGroupMember r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        // The new member must be someone, or a group, this administrator reaches (contract 1.48); removing one needs only the group.
        if (r.UserId is { } user)
        {
            await reach.UserAsync(Permissions.UsersRead, user, ct);
        }

        if (r.GroupId is { } nested)
        {
            await reach.GroupAsync(Permissions.GroupsRead, nested, ct);
        }

        await writer.AddMemberAsync(me.TenantId, r.Id, r.UserId, r.GroupId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveGroupMember r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        await writer.RemoveMemberAsync(me.TenantId, r.Id, r.MemberId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<MemberDto>> Handle(GroupOwners r, CancellationToken ct) => await queries.OwnersAsync(await Find(r.Id, ct), ct);

    public async Task<Unit> Handle(AddGroupOwner r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        await reach.UserAsync(Permissions.UsersRead, r.UserId, ct);
        await writer.AddOwnerAsync(me.TenantId, r.Id, r.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveGroupOwner r, CancellationToken ct)
    {
        await EnsureMayChangeAsync(r.Id, ct);
        await writer.RemoveOwnerAsync(me.TenantId, r.Id, r.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<string>> Handle(GroupLicenses r, CancellationToken ct)
    {
        await Find(r.Id, ct);
        return await db.LicenseAssignments.Where(a => a.GroupId == r.Id).Select(a => a.ProductSku).OrderBy(s => s).ToListAsync(ct);
    }

    public async Task<IReadOnlyList<GroupLicenseDto>> Handle(GroupLicensePlans r, CancellationToken ct) => await queries.GroupLicensesAsync(await Find(r.Id, ct), ct);

    public async Task<IReadOnlyList<GroupLicenseDto>> Handle(SetGroupLicensePlans r, CancellationToken ct)
    {
        var group = await Find(r.Id, ct);
        await writer.SetLicensePlansAsync(me.TenantId, null, r.Id, r.Sku, r.DisabledPlans ?? [], me.Actor, ct);
        return await queries.GroupLicensesAsync(group, ct);
    }

    public async Task<Unit> Handle(AssignGroupLicense r, CancellationToken ct)
    {
        await writer.AssignLicenseAsync(me.TenantId, null, r.Id, r.Sku ?? "", me.Actor, ct, disabledPlans: r.DisabledPlans);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveGroupLicense r, CancellationToken ct)
    {
        await writer.RemoveLicenseAsync(me.TenantId, null, r.Id, r.Sku ?? "", me.Actor, ct);
        return Unit.Value;
    }

    private Task<Group> Find(Guid id, CancellationToken ct) => reach.GroupAsync(Permissions.GroupsRead, id, ct);

    /// <summary>Within reach, and not a privileged group unless a global administrator asks.</summary>
    private async Task EnsureMayChangeAsync(Guid id, CancellationToken ct)
    {
        await reach.GroupAsync(Permissions.GroupsWrite, id, ct);
        await privileged.EnsureMayChangeAsync(me.TenantId, id, me.UserId, ct);
    }
}

// ---------------- Org units, domains ----------------

public sealed record ListOrgUnits : IRequest<IReadOnlyList<OrgUnitDto>>;
public sealed record CreateOrgUnit(string Name, Guid? ParentId) : IRequest<OrgUnitDto>;
public sealed record UpdateOrgUnit(Guid Id, string? Name, Guid? ParentId, bool MoveToRoot) : IRequest<OrgUnitDto>;
public sealed record DeleteOrgUnit(Guid Id) : IRequest<Unit>;
public sealed record ListDomains : IRequest<IReadOnlyList<DomainDto>>;
public sealed record AddDomain(string Domain, bool ConfirmMixedScript = false, IReadOnlyList<string>? SupportedServices = null) : IRequest<DomainDto>;
/// <summary>Contract 1.21 (D53): <c>PATCH /admin/v1/domains/{id}</c> <c>{ supportedServices }</c>.</summary>
public sealed record UpdateDomain(Guid Id, IReadOnlyList<string>? SupportedServices) : IRequest<DomainDto>;
public sealed record VerifyDomain(Guid Id) : IRequest<DomainDto>;
public sealed record SetDefaultDomain(Guid Id) : IRequest<Unit>;
public sealed record RemoveDomain(Guid Id, bool UseFallback = false) : IRequest<Unit>;

/// <summary>Contract 1.55 (B-48): names under the platform's domain.</summary>
public sealed record GetPlatformDomainInfo : IRequest<PlatformDomainInfoDto>;
public sealed record AddPlatformDomain(string? Name) : IRequest<DomainDto>;
public sealed record SetFallbackDomain(Guid Id) : IRequest<Unit>;

public sealed class PlatformDomainHandlers(BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me, DirectoryQueries queries, Microsoft.Extensions.Configuration.IConfiguration config) :
    IRequestHandler<GetPlatformDomainInfo, PlatformDomainInfoDto>, IRequestHandler<AddPlatformDomain, DomainDto>, IRequestHandler<SetFallbackDomain, Unit>
{
    public async Task<PlatformDomainInfoDto> Handle(GetPlatformDomainInfo r, CancellationToken ct) =>
        new(PlatformDomains.Suffix(config), PlatformDomains.Max,
            await db.Domains.IgnoreQueryFilters().CountAsync(d => d.TenantId == me.TenantId && d.IsPlatform && d.DeletedAt == null, ct));

    public async Task<DomainDto> Handle(AddPlatformDomain r, CancellationToken ct)
    {
        var suffix = PlatformDomains.Suffix(config) ?? throw AppException.Unprocessable("platform_domain_unavailable");
        var name = (r.Name ?? "").Trim().ToLowerInvariant();
        if (!PlatformDomains.IsLabel(name))
        {
            throw new ValidationFailedException([new FieldError("name", "slug_invalid")]);
        }

        if (PlatformDomains.IsReserved(config, name))
        {
            throw new ValidationFailedException([new FieldError("name", "slug_reserved")]);
        }

        var d = await writer.AddPlatformDomainAsync(me.TenantId, name, suffix, me.Actor, ct);
        return (await queries.DomainsAsync(me.TenantId, false, ct)).First(x => x.Id == d.Id);
    }

    public async Task<Unit> Handle(SetFallbackDomain r, CancellationToken ct)
    {
        await writer.SetFallbackDomainAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }
}

/// <summary>Contract 1.23 (B-03): who still holds a domain (nothing = it can be removed, unless it is the default).</summary>
public sealed record DomainUsageDto(Guid Id, string Name, int Users, int Addresses);
public sealed record GetDomainUsage(Guid Id) : IRequest<DomainUsageDto>;

public sealed class DomainUsageHandler(BlueIdDbContext db, ICurrentUser me, TimeProvider clock) : IRequestHandler<GetDomainUsage, DomainUsageDto>
{
    public async Task<DomainUsageDto> Handle(GetDomainUsage r, CancellationToken ct)
    {
        var d = await db.Domains.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == r.Id && x.TenantId == me.TenantId && x.DeletedAt == null, ct)
                ?? throw AppException.NotFound("domain_not_found");
        var (users, addresses) = await DirectoryWriter.DomainUsageAsync(db, me.TenantId, d.Domain, clock.GetUtcNow(), ct);
        return new DomainUsageDto(d.Id, d.Domain, users, addresses);
    }
}

public sealed class TenantStructureHandlers(IDirectoryWriter writer, ICurrentUser me, DirectoryQueries queries) :
    IRequestHandler<ListOrgUnits, IReadOnlyList<OrgUnitDto>>, IRequestHandler<CreateOrgUnit, OrgUnitDto>, IRequestHandler<UpdateOrgUnit, OrgUnitDto>,
    IRequestHandler<DeleteOrgUnit, Unit>, IRequestHandler<ListDomains, IReadOnlyList<DomainDto>>, IRequestHandler<AddDomain, DomainDto>,
    IRequestHandler<VerifyDomain, DomainDto>, IRequestHandler<SetDefaultDomain, Unit>, IRequestHandler<RemoveDomain, Unit>, IRequestHandler<UpdateDomain, DomainDto>
{
    public async Task<DomainDto> Handle(UpdateDomain r, CancellationToken ct)
    {
        if (r.SupportedServices is { } services)
        {
            await writer.SetDomainServicesAsync(me.TenantId, r.Id, services, me.Actor, ct);
        }

        return (await queries.DomainsAsync(me.TenantId, false, ct)).FirstOrDefault(x => x.Id == r.Id) ?? throw AppException.NotFound("domain_not_found");
    }

    public Task<IReadOnlyList<OrgUnitDto>> Handle(ListOrgUnits r, CancellationToken ct) => queries.OrgUnitsAsync(me.TenantId, ct);

    public async Task<OrgUnitDto> Handle(CreateOrgUnit r, CancellationToken ct)
    {
        var o = await writer.CreateOrgUnitAsync(me.TenantId, r.Name ?? "", r.ParentId, me.Actor, ct);
        return new OrgUnitDto(o.Id, o.ParentId, o.Name);
    }

    public async Task<OrgUnitDto> Handle(UpdateOrgUnit r, CancellationToken ct)
    {
        var o = await writer.UpdateOrgUnitAsync(me.TenantId, r.Id, r.Name, r.ParentId, r.MoveToRoot, me.Actor, ct);
        return new OrgUnitDto(o.Id, o.ParentId, o.Name);
    }

    public async Task<Unit> Handle(DeleteOrgUnit r, CancellationToken ct)
    {
        await writer.DeleteOrgUnitAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public Task<IReadOnlyList<DomainDto>> Handle(ListDomains r, CancellationToken ct) => queries.DomainsAsync(me.TenantId, false, ct);

    public async Task<DomainDto> Handle(AddDomain r, CancellationToken ct)
    {
        var d = await writer.AddDomainAsync(me.TenantId, r.Domain ?? "", false, false, me.Actor, ct, r.ConfirmMixedScript, r.SupportedServices);
        return (await queries.DomainsAsync(me.TenantId, false, ct)).First(x => x.Id == d.Id);
    }

    public async Task<DomainDto> Handle(VerifyDomain r, CancellationToken ct)
    {
        await writer.VerifyDomainAsync(me.TenantId, r.Id, me.Actor, ct);
        return (await queries.DomainsAsync(me.TenantId, false, ct)).First(x => x.Id == r.Id);
    }

    public async Task<Unit> Handle(SetDefaultDomain r, CancellationToken ct)
    {
        await writer.SetDefaultDomainAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveDomain r, CancellationToken ct)
    {
        await writer.RemoveDomainAsync(me.TenantId, r.Id, me.Actor, ct, r.UseFallback);
        return Unit.Value;
    }
}

// ---------------- Licences, roles ----------------

public sealed record SubscriptionDto(string Sku, string? Resource, int Seats, int Used, DateTimeOffset? ValidTo, SubscriptionStatus Status, bool IsTrial = false,
    bool ExpiresSoon = false, IReadOnlyDictionary<string, long>? Limits = null, DateTimeOffset? ValidFrom = null,
    IReadOnlyList<ScheduledSubscriptionChangeDto>? ScheduledChanges = null, IReadOnlyList<ServicePlan>? ServicePlans = null);

/// <summary>
/// Contract 1.50 (B-41): what happens to a subscription later. <c>kind</c> SEATS (<c>seats</c>), SKU (<c>toSku</c>, <c>seats</c> null =
/// unchanged) or END (the subscription's <c>validTo</c>: no id, nothing to cancel). <c>status</c> PENDING, or FAILED with <c>failureCode</c>.
/// </summary>
public sealed record ScheduledSubscriptionChangeDto(Guid? Id, string Kind, DateTimeOffset EffectiveAt, int? Seats, string? ToSku, string Status, string? FailureCode)
{
    public static ScheduledSubscriptionChangeDto From(SubscriptionChange c) =>
        new(c.Id, c.ToSku is null ? "SEATS" : "SKU", c.EffectiveAt, c.Seats, c.ToSku, EnumConversions.ToUpperName(c.Status), c.FailureCode);
}

public sealed record ScheduleSubscriptionChange(Guid TenantId, string Sku, DateTimeOffset EffectiveAt, int? Seats, string? ToSku) : IRequest<ScheduledSubscriptionChangeDto>;
public sealed record CancelSubscriptionChange(Guid TenantId, Guid ChangeId) : IRequest<Unit>;
public sealed record ListSubscriptions : IRequest<IReadOnlyList<SubscriptionDto>>;
public sealed record ListLicenseErrors(string? Sku, Guid? UserId, Guid? GroupId, int Top, string? Cursor, bool Count) : IRequest<Page<LicenseErrorDto>>;
public sealed record SetTenantSubscription(Guid TenantId, string Sku, int Seats, DateTimeOffset? ValidTo, bool IsTrial = false,
    Dictionary<string, long>? Limits = null) : IRequest<SubscriptionDto>;

public sealed record AppRoleDto(string Value, string DisplayName);
public sealed record ResourceDto(Guid Id, string Identifier, string Name, IReadOnlyList<AppRoleDto> AppRoles, IReadOnlyList<string> LicenseSkus);
public sealed record ListResources : IRequest<IReadOnlyList<ResourceDto>>;
public sealed record AppRoleAssignmentDto(Guid Id, Guid ResourceId, string Role, Guid? UserId, Guid? GroupId, Guid? ApplicationId, string? PrincipalName);
public sealed record ListAppRoleAssignments(Guid? ResourceId) : IRequest<IReadOnlyList<AppRoleAssignmentDto>>;
public sealed record AssignAppRole(Guid ResourceId, string Role, Guid? UserId, Guid? GroupId, Guid? ApplicationId) : IRequest<Unit>;
public sealed record RemoveAppRole(Guid ResourceId, string Role, Guid? UserId, Guid? GroupId, Guid? ApplicationId) : IRequest<Unit>;

/// <summary><c>expiresAt</c> (1.40, docs/00 D102): set on an activation of an eligible role; null = permanent.
/// Contract 1.86 (B-57): <c>groupId</c> without <c>userId</c> = held by the group; with both = the person has it through that group.
/// Contract 1.87 (B-58): <c>partnershipId</c>/<c>partnerName</c> = held by a person of that partner through the relationship; removed there only.</summary>
public sealed record AdminRoleAssignmentDto(Guid Id, string Role, Guid? UserId, string? UserPrincipalName, AdminScope Scope, Guid? OrgUnitId,
    DateTimeOffset? ExpiresAt = null, Guid? GroupId = null, string? GroupName = null, Guid? PartnershipId = null, string? PartnerName = null);
public sealed record ListAdminRoleAssignments : IRequest<IReadOnlyList<AdminRoleAssignmentDto>>;
/// <summary>Exactly one of <c>userId</c> and (contract 1.86) <c>groupId</c>.</summary>
public sealed record AssignAdminRole(Guid? UserId, string Role, AdminScope Scope, Guid? OrgUnitId, Guid? GroupId = null) : IRequest<Unit>;
public sealed record RemoveAdminRole(Guid Id) : IRequest<Unit>;

public sealed class EntitlementHandlers(IDirectoryWriter writer, ICurrentUser me, BlueIdDbContext db, Licensing licensing, TimeProvider clock) :
    IRequestHandler<ListSubscriptions, IReadOnlyList<SubscriptionDto>>, IRequestHandler<ListLicenseErrors, Page<LicenseErrorDto>>, IRequestHandler<SetTenantSubscription, SubscriptionDto>,
    IRequestHandler<ScheduleSubscriptionChange, ScheduledSubscriptionChangeDto>, IRequestHandler<CancelSubscriptionChange, Unit>,
    IRequestHandler<ListResources, IReadOnlyList<ResourceDto>>, IRequestHandler<ListAppRoleAssignments, IReadOnlyList<AppRoleAssignmentDto>>,
    IRequestHandler<AssignAppRole, Unit>, IRequestHandler<RemoveAppRole, Unit>, IRequestHandler<ListAdminRoleAssignments, IReadOnlyList<AdminRoleAssignmentDto>>,
    IRequestHandler<AssignAdminRole, Unit>, IRequestHandler<RemoveAdminRole, Unit>
{
    public async Task<IReadOnlyList<SubscriptionDto>> Handle(ListSubscriptions r, CancellationToken ct) => await SubscriptionsAsync(me.TenantId, ct);

    public Task<Page<LicenseErrorDto>> Handle(ListLicenseErrors r, CancellationToken ct) =>
        licensing.ErrorsAsync(me.TenantId, string.IsNullOrWhiteSpace(r.Sku) ? null : r.Sku.Trim(), r.UserId, r.GroupId, r.Top, r.Cursor, r.Count, ct);

    public async Task<SubscriptionDto> Handle(SetTenantSubscription r, CancellationToken ct)
    {
        if (!await db.Tenants.IgnoreQueryFilters().AnyAsync(t => t.Id == r.TenantId && t.DeletedAt == null, ct))
        {
            throw AppException.NotFound("tenant_not_found");
        }

        await writer.SetSubscriptionAsync(r.TenantId, r.Sku ?? "", r.Seats, r.ValidTo, me.Actor, ct, r.IsTrial, r.Limits);
        return (await SubscriptionsAsync(r.TenantId, ct)).First(s => s.Sku == r.Sku);
    }

    public async Task<ScheduledSubscriptionChangeDto> Handle(ScheduleSubscriptionChange r, CancellationToken ct)
    {
        await Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        return ScheduledSubscriptionChangeDto.From(await writer.ScheduleSubscriptionChangeAsync(r.TenantId, r.Sku, r.EffectiveAt, r.Seats,
            string.IsNullOrWhiteSpace(r.ToSku) ? null : r.ToSku.Trim(), me.Actor, ct));
    }

    public async Task<Unit> Handle(CancelSubscriptionChange r, CancellationToken ct)
    {
        await Tenants.PlatformGuard.EnsureAsync(db, me, ct);
        await writer.CancelSubscriptionChangeAsync(r.TenantId, r.ChangeId, me.Actor, ct);
        return Unit.Value;
    }

    private Task<List<SubscriptionDto>> SubscriptionsAsync(Guid tenantId, CancellationToken ct) => ForTenantAsync(db, licensing, clock, tenantId, ct);

    /// <summary>Subscriptions of a tenant as administrators see them ("expires soon" = within <see cref="SubscriptionMonitor.WarnBefore"/>).</summary>
    public static async Task<List<SubscriptionDto>> ForTenantAsync(BlueIdDbContext db, Licensing licensing, TimeProvider clock, Guid tenantId, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var owners = await licensing.SkuOwnersAsync(ct);
        var resourceRows = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Select(x => new { x.Id, x.Identifier, x.SkuLimits, x.ServicePlans }).ToListAsync(ct);
        var resources = resourceRows.ToDictionary(x => x.Id, x => x.Identifier);
        var skuLimits = resourceRows.ToDictionary(x => x.Id, x => x.SkuLimits);
        var plans = resourceRows.ToDictionary(x => x.Id, x => x.ServicePlans);
        var rows = await db.Subscriptions.IgnoreQueryFilters().AsNoTracking().Where(s => s.TenantId == tenantId && s.DeletedAt == null)
            .OrderBy(s => s.ProductSku).ToListAsync(ct);
        var changes = (await db.SubscriptionChanges.IgnoreQueryFilters().AsNoTracking().Where(c => c.TenantId == tenantId && c.DeletedAt == null &&
                (c.Status == SubscriptionChangeStatus.Pending || c.Status == SubscriptionChangeStatus.Failed)).ToListAsync(ct))
            .ToLookup(c => c.ProductSku, ScheduledSubscriptionChangeDto.From, StringComparer.Ordinal);
        var result = new List<SubscriptionDto>();
        foreach (var s in rows)
        {
            result.Add(new SubscriptionDto(s.ProductSku, owners.TryGetValue(s.ProductSku, out var rid) ? resources.GetValueOrDefault(rid) : null, s.Seats,
                await licensing.SeatsUsedAsync(tenantId, s.ProductSku, ct), s.ValidTo,
                s.ValidTo is { } to && to <= now ? SubscriptionStatus.Expired : s.Status, s.IsTrial,
                s.Status == SubscriptionStatus.Active && s.ValidTo is { } end && end > now && end - now <= SubscriptionMonitor.WarnBefore,
                SkuLimits.Effective(rid != Guid.Empty ? skuLimits.GetValueOrDefault(rid) : null, s.ProductSku, s.Limits), s.ValidFrom,
                [.. changes[s.ProductSku].Concat(s.Status == SubscriptionStatus.Active && s.ValidTo is { } last && last > now
                    ? [new ScheduledSubscriptionChangeDto(null, "END", last, null, null, "PENDING", null)] : Array.Empty<ScheduledSubscriptionChangeDto>())
                    .OrderBy(c => c.EffectiveAt)], ServicePlans.Of(rid != Guid.Empty ? plans.GetValueOrDefault(rid) : null, s.ProductSku)));
        }

        return result;
    }

    public async Task<IReadOnlyList<ResourceDto>> Handle(ListResources r, CancellationToken ct) =>
        (await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => x.DeletedAt == null).OrderBy(x => x.Name).ToListAsync(ct))
        .Select(x => new ResourceDto(x.Id, x.Identifier, x.Name,
            (JsonSerializer.Deserialize<JsonElement[]>(x.AppRoles) ?? []).Select(e => new AppRoleDto(e.GetProperty("value").GetString()!, e.GetProperty("displayName").GetString()!)).ToList(),
            JsonSerializer.Deserialize<string[]>(x.LicenseSkus) ?? [])).ToList();

    public async Task<IReadOnlyList<AppRoleAssignmentDto>> Handle(ListAppRoleAssignments r, CancellationToken ct) =>
        await (from a in db.AppRoleAssignments
               join u in db.Users on a.UserId equals u.Id into us
               from u in us.DefaultIfEmpty()
               join g in db.Groups on a.GroupId equals g.Id into gs
               from g in gs.DefaultIfEmpty()
               where r.ResourceId == null || a.ResourceId == r.ResourceId
               orderby a.Role, a.Id
               select new AppRoleAssignmentDto(a.Id, a.ResourceId, a.Role, a.UserId, a.GroupId, a.ApplicationId, u != null ? u.UserPrincipalName : g != null ? g.DisplayName : null))
            .ToListAsync(ct);

    public async Task<Unit> Handle(AssignAppRole r, CancellationToken ct)
    {
        await writer.AssignAppRoleAsync(me.TenantId, r.ResourceId, r.Role ?? "", new RoleHolder(r.UserId, r.GroupId, r.ApplicationId), me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveAppRole r, CancellationToken ct)
    {
        await writer.RemoveAppRoleAsync(me.TenantId, r.ResourceId, r.Role ?? "", new RoleHolder(r.UserId, r.GroupId, r.ApplicationId), me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<AdminRoleAssignmentDto>> Handle(ListAdminRoleAssignments r, CancellationToken ct)
    {
        // The partners' names in a query of their own: IgnoreQueryFilters anywhere in a query switches the tenant filter off for all of it (BUG-217).
        var partners = await (from p in db.PartnerRelationships.IgnoreQueryFilters()
                              join t in db.Tenants.IgnoreQueryFilters() on p.TenantId equals t.Id
                              where p.CustomerTenantId == me.TenantId
                              select new { p.Id, t.Name }).ToDictionaryAsync(p => p.Id, p => p.Name, ct);
        var rows = await (from a in db.AdminRoleAssignments
               join u in db.Users on a.UserId equals u.Id into us
               from u in us.DefaultIfEmpty()
               join g in db.Groups on a.GroupId equals g.Id into gs
               from g in gs.DefaultIfEmpty()
               orderby a.RoleCode, a.Id
               select new AdminRoleAssignmentDto(a.Id, a.RoleCode, a.UserId, u != null ? u.UserPrincipalName : null, a.Scope, a.ScopeId, a.ExpiresAt,
                   a.GroupId, g != null ? g.DisplayName : null, a.PartnershipId, null)).ToListAsync(ct);
        return [.. rows.Select(a => a.PartnershipId is { } p ? a with { PartnerName = partners.GetValueOrDefault(p) } : a)];
    }

    public async Task<Unit> Handle(AssignAdminRole r, CancellationToken ct)
    {
        switch (r)
        {
            case { UserId: { } user, GroupId: null }:
                await writer.AssignAdminRoleAsync(me.TenantId, user, r.Role ?? "", r.Scope, r.OrgUnitId, me.Actor, ct);
                break;
            case { UserId: null, GroupId: { } group }:
                await writer.AssignAdminRoleToGroupAsync(me.TenantId, group, r.Role ?? "", r.Scope, r.OrgUnitId, me.Actor, ct);
                break;
            default:
                throw new ValidationFailedException([new FieldError("principal", "member_invalid")]);
        }

        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveAdminRole r, CancellationToken ct)
    {
        await writer.RemoveAdminRoleAsync(me.TenantId, r.Id, me.Actor, ct);
        return Unit.Value;
    }
}

// ---------------- Photos ----------------

/// <summary>Sizes "48", "96", "240" as base64 PNG/JPEG (the portal scales the picture); null removes the photo.</summary>
public sealed record SetUserPhoto(Guid? Id, Dictionary<string, string>? Sizes) : IRequest<Unit>;

/// <summary>A photo for the portal (admin: anyone in reach; Id null: the caller's own).</summary>
public sealed record GetUserPhoto(Guid? Id, int Size) : IRequest<UserPhoto?>;

public sealed class PhotoHandlers(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, BlueIdDbContext db) :
    IRequestHandler<SetUserPhoto, Unit>, IRequestHandler<GetUserPhoto, UserPhoto?>
{
    public async Task<Unit> Handle(SetUserPhoto r, CancellationToken ct)
    {
        var id = r.Id ?? me.UserId;
        if (r.Id is { } other)
        {
            await reach.UserAsync(Permissions.UsersWrite, other, ct);
        }

        Dictionary<int, byte[]>? sizes = null;
        if (r.Sizes is not null)
        {
            sizes = [];
            foreach (var (k, v) in r.Sizes)
            {
                // Only the exact keys of the contract (docs/05 8.7): "+48", "048" or a number too long for an int is not a size.
                if (Array.Find(DirectoryWriter.PhotoSizes, x => x.ToString(System.Globalization.CultureInfo.InvariantCulture) == k) is not (> 0 and var size))
                {
                    throw new ValidationFailedException([new FieldError("sizes", "photo_sizes_required")]);
                }

                try
                {
                    sizes[size] = Convert.FromBase64String(v ?? "");
                }
                catch (FormatException)
                {
                    throw new ValidationFailedException([new FieldError("sizes." + k, "photo_invalid", new Dictionary<string, object?> { ["size"] = k })]);
                }
            }
        }

        await writer.SetPhotoAsync(me.TenantId, id, sizes, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<UserPhoto?> Handle(GetUserPhoto r, CancellationToken ct)
    {
        var id = r.Id ?? me.UserId;
        if (r.Id is { } other)
        {
            await reach.UserAsync(Permissions.UsersRead, other, ct);
        }

        return await db.UserPhotos.AsNoTracking().FirstOrDefaultAsync(p => p.UserId == id && p.Size == r.Size, ct);
    }
}
