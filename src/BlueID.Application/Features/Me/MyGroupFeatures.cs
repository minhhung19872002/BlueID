using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Me;

/// <summary>docs/00 D93 (docs/13 row 3d): a group a member may join by themselves.</summary>
public sealed record JoinableGroupDto(Guid Id, string DisplayName, string? Description, string? Mail);

/// <summary>A person in a group the caller owns.</summary>
public sealed record OwnedGroupMemberDto(Guid UserId, string DisplayName, string UserPrincipalName);

public sealed record ListJoinableGroups(string? Search = null) : IRequest<IReadOnlyList<JoinableGroupDto>>;

public sealed record JoinGroup(Guid Id) : IRequest<Unit>;

public sealed record LeaveGroup(Guid Id) : IRequest<Unit>;

public sealed record ListOwnedGroupMembers(Guid Id) : IRequest<IReadOnlyList<OwnedGroupMemberDto>>;

/// <summary>The person by id or by sign-in name (owners have no directory search on the account portal).</summary>
public sealed record AddOwnedGroupMember(Guid Id, Guid? UserId, string? UserPrincipalName = null) : IRequest<Unit>;

public sealed record RemoveOwnedGroupMember(Guid Id, Guid UserId) : IRequest<Unit>;

/// <summary>Contract 1.49 (B-42): the guest invited into the group; <c>existing</c> = the address was a guest here already (no mail sent).</summary>
public sealed record OwnedGroupGuestDto(Guid Id, string? Mail, string DisplayName, string? InvitationState, DateTimeOffset? ExpiresAt, bool Existing);

/// <summary>An owner invites a guest into their group, when the tenant's guest invitation policy lets owners (or this person) invite.</summary>
public sealed record InviteGuestToOwnedGroup(Guid Id, string? Email, string? DisplayName, int? ExpiresInDays) : IRequest<OwnedGroupGuestDto>;

/// <summary>
/// My Groups (docs/00 D93): members join public groups and leave groups they are in; owners manage the people of their groups. Only
/// assigned groups that BlueID itself keeps (not dynamic, not SCIM/LDAP) and that grant no role or application role (privileged groups stay
/// with administrators: joining or adding someone there would hand out a role).
/// </summary>
public sealed class MyGroupHandlers(BlueIdDbContext db, ICurrentUser me, IDirectoryWriter writer, PrivilegedGroups privileged, SelfServiceGroups ownGroups,
    Application.Guests.Invitations invitations) :
    IRequestHandler<ListJoinableGroups, IReadOnlyList<JoinableGroupDto>>, IRequestHandler<JoinGroup, Unit>, IRequestHandler<LeaveGroup, Unit>,
    IRequestHandler<ListOwnedGroupMembers, IReadOnlyList<OwnedGroupMemberDto>>, IRequestHandler<AddOwnedGroupMember, Unit>,
    IRequestHandler<RemoveOwnedGroupMember, Unit>, IRequestHandler<InviteGuestToOwnedGroup, OwnedGroupGuestDto>
{
    public async Task<IReadOnlyList<JoinableGroupDto>> Handle(ListJoinableGroups r, CancellationToken ct)
    {
        await MemberAsync(ct);
        var mine = db.GroupMembers.IgnoreQueryFilters().Where(m => m.MemberUserId == me.UserId && m.DeletedAt == null).Select(m => m.GroupId);
        var q = db.Groups.IgnoreQueryFilters().AsNoTracking().Where(g => g.TenantId == me.TenantId && g.DeletedAt == null &&
            g.Visibility == GroupVisibility.Public && g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local && !mine.Contains(g.Id));
        if (r.Search is { Length: > 0 } s)
        {
            var pattern = "%" + s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal) + "%";
            q = q.Where(g => EF.Functions.ILike(g.DisplayName, pattern));
        }

        var groups = await q.OrderBy(g => g.DisplayName).ThenBy(g => g.Id).Take(100).ToListAsync(ct);
        var result = new List<JoinableGroupDto>();
        foreach (var g in groups)
        {
            if (!await privileged.IsPrivilegedAsync(me.TenantId, g.Id, ct))
            {
                result.Add(new JoinableGroupDto(g.Id, g.DisplayName, g.Description, g.Mail));
            }
        }

        return result;
    }

    public async Task<Unit> Handle(JoinGroup r, CancellationToken ct)
    {
        await MemberAsync(ct);
        var g = await SelfServiceGroupAsync(r.Id, ct);
        if (g.Visibility != GroupVisibility.Public)
        {
            throw AppException.Unprocessable("group_not_joinable");
        }

        await writer.AddMemberAsync(me.TenantId, g.Id, me.UserId, null, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(LeaveGroup r, CancellationToken ct)
    {
        var g = await db.Groups.IgnoreQueryFilters().AsNoTracking().FirstOrDefaultAsync(x => x.Id == r.Id && x.TenantId == me.TenantId && x.DeletedAt == null, ct)
                ?? throw AppException.NotFound("group_not_found");
        // Leaving only ever takes something away, so privileged groups may be left; groups kept elsewhere may not.
        if (g.Membership != GroupMembership.Assigned || g.Source != UserSource.Local)
        {
            throw AppException.Unprocessable("group_managed_elsewhere");
        }

        await writer.RemoveMemberAsync(me.TenantId, g.Id, me.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<IReadOnlyList<OwnedGroupMemberDto>> Handle(ListOwnedGroupMembers r, CancellationToken ct)
    {
        await OwnedAsync(r.Id, ct);
        return await (from m in db.GroupMembers.IgnoreQueryFilters()
                      join u in db.Users.IgnoreQueryFilters() on m.MemberUserId equals u.Id
                      where m.GroupId == r.Id && m.DeletedAt == null && u.DeletedAt == null
                      orderby u.DisplayName, u.Id
                      select new OwnedGroupMemberDto(u.Id, u.DisplayName, u.UserPrincipalName)).AsNoTracking().Take(1000).ToListAsync(ct);
    }

    public async Task<Unit> Handle(AddOwnedGroupMember r, CancellationToken ct)
    {
        await OwnedAsync(r.Id, ct);
        var g = await SelfServiceGroupAsync(r.Id, ct);
        var userId = r.UserId;
        if (userId is null && r.UserPrincipalName is { } name && Infrastructure.Text.Identifiers.TryNormalizeAddress(name, out var upn))
        {
            userId = await db.Users.IgnoreQueryFilters().Where(u => u.UserPrincipalName == upn && u.TenantId == me.TenantId && u.DeletedAt == null)
                .Select(u => (Guid?)u.Id).FirstOrDefaultAsync(ct);
        }

        await writer.AddMemberAsync(me.TenantId, g.Id, userId ?? throw AppException.NotFound("user_not_found"), null, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<Unit> Handle(RemoveOwnedGroupMember r, CancellationToken ct)
    {
        await OwnedAsync(r.Id, ct);
        var g = await SelfServiceGroupAsync(r.Id, ct);
        await writer.RemoveMemberAsync(me.TenantId, g.Id, r.UserId, me.Actor, ct);
        return Unit.Value;
    }

    public async Task<OwnedGroupGuestDto> Handle(InviteGuestToOwnedGroup r, CancellationToken ct)
    {
        var (g, existing) = await invitations.InviteForPersonAsync(me.TenantId, me.UserId, r.Email ?? "", r.DisplayName, r.ExpiresInDays ?? 180, me.Actor, ct, r.Id);
        return new OwnedGroupGuestDto(g.Id, g.Mail, g.DisplayName, g.InvitationState, g.GuestExpiresAt, existing);
    }

    /// <summary>Guests and resource accounts do not join groups by themselves.</summary>
    private async Task MemberAsync(CancellationToken ct)
    {
        if (!await db.Users.IgnoreQueryFilters().AnyAsync(u => u.Id == me.UserId && u.AccountType == AccountType.Member && u.DeletedAt == null, ct))
        {
            throw AppException.Forbidden("members_only");
        }
    }

    private Task OwnedAsync(Guid groupId, CancellationToken ct) => ownGroups.EnsureOwnerAsync(me.TenantId, groupId, me.UserId, ct);

    private Task<Group> SelfServiceGroupAsync(Guid groupId, CancellationToken ct) => ownGroups.ManageableAsync(me.TenantId, groupId, ct);
}
