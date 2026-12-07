using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Domain;
using MediatR;

namespace BlueID.Application.Features.Users;

public sealed record UserDto(
    Guid Id, Guid TenantId, string UserPrincipalName, string DisplayName, string? GivenName, string? FamilyName, string? Mail,
    string? JobTitle, string? Department, string? Office, AccountType AccountType, UserSource Source, UserStatus Status,
    string? Locale, string? TimeZone, string? HourCycle, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, DateTimeOffset? LastSignInAt,
    string? Pronouns = null, string? NamePronunciation = null)
{
    public static UserDto From(User u) => new(u.Id, u.TenantId, u.UserPrincipalName, u.DisplayName, u.GivenName, u.FamilyName, u.Mail,
        u.JobTitle, u.Department, u.Office, u.AccountType, u.Source, u.Status, u.Locale, u.TimeZone, u.HourCycle, u.CreatedAt, u.UpdatedAt, u.LastSignInAt);

    /// <summary>Contract 1.30: with the optional profile fields the tenant has on.</summary>
    public static UserDto From(User u, ProfileFieldPolicy fields) => From(u) with
    {
        Pronouns = fields.Pronouns ? u.Pronouns : null, NamePronunciation = fields.NamePronunciation ? u.NamePronunciation : null,
    };
}

/// <summary>
/// People the administrator can reach (tenant-wide or their org units), ordered by display name then id; search by
/// prefix of name or sign-in name, or a filter expression (docs/05 8.2).
/// </summary>
public sealed record ListUsers(string? Search, int Top, string? Cursor, bool Count, string? Filter = null, bool? IsAdmin = null, bool? Licensed = null)
    : IRequest<Page<DirectoryUserDto>>;

public sealed class ListUsersHandler(DirectoryQueries queries, AdminReach reach, ICurrentUser me) : IRequestHandler<ListUsers, Page<DirectoryUserDto>>
{
    public async Task<Page<DirectoryUserDto>> Handle(ListUsers r, CancellationToken ct) =>
        await queries.UsersAsync(me.TenantId, r.Filter, r.Search, "displayName", r.Top, r.Cursor, r.Count, await reach.UsersAsync(Permissions.UsersRead, ct), ct,
            r.IsAdmin, r.Licensed);
}

public sealed record GetUser(Guid Id) : IRequest<DirectoryUserDto>;

public sealed class GetUserHandler(DirectoryQueries queries, AdminReach reach) : IRequestHandler<GetUser, DirectoryUserDto>
{
    public async Task<DirectoryUserDto> Handle(GetUser r, CancellationToken ct) =>
        await queries.UserDtoAsync(await reach.UserAsync(Permissions.UsersRead, r.Id, ct), ct);
}

public sealed record CreateUser(string UserPrincipalName, string DisplayName, string? GivenName, string? FamilyName, string? JobTitle,
    string? Department, string? Locale, string? TimeZone, string Password, bool MustChangePassword, Guid? OrgUnitId = null) : IRequest<DirectoryUserDto>;

public sealed class CreateUserHandler(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, DirectoryQueries queries) : IRequestHandler<CreateUser, DirectoryUserDto>
{
    public async Task<DirectoryUserDto> Handle(CreateUser r, CancellationToken ct)
    {
        // An org-unit administrator creates people only inside their units.
        if (!await reach.TenantWideAsync(Permissions.UsersWrite, ct) &&
            (r.OrgUnitId is not { } ou || !(await reach.UnitsAsync(Permissions.UsersWrite, ct)).Contains(ou)))
        {
            throw AppException.Forbidden("org_unit_outside_scope");
        }

        var user = await writer.CreateUserAsync(me.TenantId,
            new NewUser(r.UserPrincipalName, r.DisplayName, r.GivenName, r.FamilyName, r.JobTitle, r.Department, r.Locale, r.TimeZone, r.Password, r.MustChangePassword),
            me.Actor, ct);
        if (r.OrgUnitId is { } unit)
        {
            await writer.SetOrgUnitAsync(me.TenantId, user.Id, unit, me.Actor, ct);
        }

        return await queries.UserDtoAsync((await queries.FindUserAsync(me.TenantId, user.Id.ToString(), ct))!, ct);
    }
}

/// <summary>
/// Contract 1.19: a resource account — shared mailbox, room or equipment. An identity with addresses in the tenant's one address space,
/// never a sign-in, no licence; the manager is its owner. Tenant-wide administrators only (it belongs to no org unit).
/// </summary>
public sealed record CreateResourceAccount(ResourceKind? Kind, string? UserPrincipalName, string? DisplayName, int? Capacity, string? Location, Guid? ManagerId)
    : IRequest<DirectoryUserDto>;

public sealed class CreateResourceAccountHandler(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, DirectoryQueries queries)
    : IRequestHandler<CreateResourceAccount, DirectoryUserDto>
{
    public async Task<DirectoryUserDto> Handle(CreateResourceAccount r, CancellationToken ct)
    {
        if (!await reach.TenantWideAsync(Permissions.UsersWrite, ct))
        {
            throw AppException.Forbidden("org_unit_outside_scope");
        }

        var id = await writer.CreateResourceAccountAsync(me.TenantId, new NewUser(r.UserPrincipalName ?? "", r.DisplayName ?? "",
            AccountType: AccountType.Resource, ResourceKind: r.Kind, Capacity: r.Capacity, Location: r.Location), r.ManagerId, me.Actor, ct);
        return await queries.UserDtoAsync((await queries.FindUserAsync(me.TenantId, id.ToString(), ct))!, ct);
    }
}

/// <summary>
/// Contract 1.24 (docs/00 D57, BlueMail R10): a person who left becomes a shared mailbox, same id and addresses. Tenant-wide administrators
/// only, as for creating a resource account; never oneself.
/// </summary>
public sealed record ConvertToSharedMailbox(Guid Id, Guid? ManagerId) : IRequest<DirectoryUserDto>;

public sealed class ConvertToSharedMailboxHandler(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, DirectoryQueries queries)
    : IRequestHandler<ConvertToSharedMailbox, DirectoryUserDto>
{
    public async Task<DirectoryUserDto> Handle(ConvertToSharedMailbox r, CancellationToken ct)
    {
        if (!await reach.TenantWideAsync(Permissions.UsersWrite, ct))
        {
            throw AppException.Forbidden("org_unit_outside_scope");
        }

        if (r.Id == me.UserId)
        {
            throw AppException.Unprocessable("cannot_convert_self");
        }

        return await queries.UserDtoAsync(await writer.ConvertToSharedMailboxAsync(me.TenantId, r.Id, r.ManagerId, me.Actor, ct), ct);
    }
}

public sealed record UpdateUser(Guid Id, UserPatch Patch) : IRequest<DirectoryUserDto>;

public sealed class UpdateUserHandler(IDirectoryWriter writer, ICurrentUser me, AdminReach reach, DirectoryQueries queries) : IRequestHandler<UpdateUser, DirectoryUserDto>
{
    public async Task<DirectoryUserDto> Handle(UpdateUser r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        return await queries.UserDtoAsync(await writer.UpdateUserAsync(me.TenantId, r.Id, r.Patch, me.Actor, ct), ct);
    }
}

public sealed record SetUserEnabled(Guid Id, bool Enabled) : IRequest<Unit>;

public sealed class SetUserEnabledHandler(IDirectoryWriter writer, ICurrentUser me, AdminReach reach) : IRequestHandler<SetUserEnabled, Unit>
{
    public async Task<Unit> Handle(SetUserEnabled r, CancellationToken ct)
    {
        if (!r.Enabled && r.Id == me.UserId)
        {
            // An administrator cannot lock themselves out from this screen.
            throw AppException.Unprocessable("cannot_disable_self");
        }

        await reach.UserAsync(Permissions.UsersWrite, r.Id, ct);
        await writer.SetUserEnabledAsync(me.TenantId, r.Id, r.Enabled, "admin_action", me.Actor, ct);
        return Unit.Value;
    }
}

public sealed record RevokeUserSessions(Guid Id) : IRequest<int>;

public sealed class RevokeUserSessionsHandler(IDirectoryWriter writer, ICurrentUser me, AdminReach reach) : IRequestHandler<RevokeUserSessions, int>
{
    public async Task<int> Handle(RevokeUserSessions r, CancellationToken ct)
    {
        await reach.UserAsync(Permissions.UsersSecurity, r.Id, ct);
        return await writer.RevokeSessionsAsync(me.TenantId, r.Id, null, "admin_action", me.Actor, ct);
    }
}
