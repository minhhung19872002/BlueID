using System.Text.Json;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Features.Users;
using BlueID.Application.Security;
using BlueID.Application.Web;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Me;

/// <param name="ProfileFields">Contract 1.30 (B-24): which optional profile fields the tenant uses (the portal shows only those).</param>
/// <param name="PartnerHomeTenantId">Contract 1.87 (B-58): set for a person of a partner working here: the organisation they came from (/switch leads back).</param>
public sealed record MeDto(UserDto User, string TenantName, string TenantDefaultLocale, bool IsPlatform, IReadOnlyList<string> Permissions,
    ProfileFieldsDto? ProfileFields = null, Guid? PartnerHomeTenantId = null);

/// <summary>Contract 1.30 (B-24): the tenant's optional profile fields.</summary>
public sealed record ProfileFieldsDto(bool Pronouns, bool NamePronunciation);

public sealed record GetMe : IRequest<MeDto>;

public sealed class GetMeHandler(BlueIdDbContext db, ICurrentUser me, PermissionService permissions, Auth.PolicyReader policies) : IRequestHandler<GetMe, MeDto>
{
    public async Task<MeDto> Handle(GetMe r, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == me.UserId, ct) ?? throw AppException.NotFound("user_not_found");
        var tenant = await db.Tenants.AsNoTracking().FirstAsync(t => t.Id == me.TenantId, ct);
        var perms = await permissions.GetAsync(me.UserId, ct);
        var fields = await policies.ProfileFieldsAsync(me.TenantId, ct);
        return new MeDto(UserDto.From(user, fields), tenant.Name, tenant.DefaultLocale, tenant.Type == Domain.TenantType.Platform, perms.Order(StringComparer.Ordinal).ToList(),
            new ProfileFieldsDto(fields.Pronouns, fields.NamePronunciation), user.AccountType == Domain.AccountType.Partner ? user.HomeTenantId : null);
    }
}

/// <summary>What a person may change about themselves in Phase 1: display settings shared by every product (PROMPT 6.7).</summary>
/// <remarks>Contract 1.30 (B-24): also the person's pronouns and name pronunciation, when the tenant uses them ("" clears).</remarks>
public sealed record UpdateMySettings(string? Locale, string? TimeZone, string? HourCycle, string? Pronouns = null, string? NamePronunciation = null) : IRequest<UserDto>;

public sealed class UpdateMySettingsHandler(IDirectoryWriter writer, ICurrentUser me, Auth.PolicyReader policies) : IRequestHandler<UpdateMySettings, UserDto>
{
    public async Task<UserDto> Handle(UpdateMySettings r, CancellationToken ct) =>
        UserDto.From(await writer.UpdateUserAsync(me.TenantId, me.UserId,
            new UserPatch(Locale: r.Locale, TimeZone: r.TimeZone, HourCycle: r.HourCycle, Pronouns: r.Pronouns, NamePronunciation: r.NamePronunciation), me.Actor, ct),
            await policies.ProfileFieldsAsync(me.TenantId, ct));
}

public sealed record SessionDto(Guid Id, DateTimeOffset CreatedAt, DateTimeOffset LastSeenAt, string? Ip, string? UserAgent, IReadOnlyList<string> Amr, bool Current);

public sealed record ListMySessions : IRequest<IReadOnlyList<SessionDto>>;

public sealed class ListMySessionsHandler(BlueIdDbContext db, ICurrentUser me, TimeProvider clock) : IRequestHandler<ListMySessions, IReadOnlyList<SessionDto>>
{
    public async Task<IReadOnlyList<SessionDto>> Handle(ListMySessions r, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var rows = await db.Sessions.AsNoTracking().Where(s => s.UserId == me.UserId && s.RevokedAt == null && s.ExpiresAt > now)
            .OrderByDescending(s => s.LastSeenAt).ThenBy(s => s.Id).ToListAsync(ct);
        return rows.Select(s => new SessionDto(s.Id, s.CreatedAt, s.LastSeenAt, s.Ip, s.UserAgent,
            JsonSerializer.Deserialize<string[]>(s.Amr) ?? [], s.Id == me.SessionId)).ToList();
    }
}

public sealed record RevokeMySession(Guid SessionId) : IRequest<int>;

public sealed class RevokeMySessionHandler(IDirectoryWriter writer, ICurrentUser me) : IRequestHandler<RevokeMySession, int>
{
    public async Task<int> Handle(RevokeMySession r, CancellationToken ct)
    {
        var n = await writer.RevokeSessionsAsync(me.TenantId, me.UserId, [r.SessionId], "user_action", me.Actor, ct);
        return n == 0 ? throw AppException.NotFound("session_not_found") : n;
    }
}

/// <summary>The person's place in the organisation (PROMPT 6.3 org chart): manager, direct reports, unit.</summary>
public sealed record MyOrgDto(BlueID.Application.Directory.DirectoryUserDto? Manager, IReadOnlyList<BlueID.Application.Directory.DirectoryUserDto> DirectReports, string? OrgUnit,
    bool HasPhoto);

public sealed record GetMyOrg : IRequest<MyOrgDto>;

public sealed class GetMyOrgHandler(BlueIdDbContext db, ICurrentUser me, BlueID.Application.Directory.DirectoryQueries queries) : IRequestHandler<GetMyOrg, MyOrgDto>
{
    public async Task<MyOrgDto> Handle(GetMyOrg r, CancellationToken ct)
    {
        var user = await db.Users.AsNoTracking().FirstAsync(u => u.Id == me.UserId, ct);
        var unit = user.OrgUnitId is { } ou ? await db.OrgUnits.Where(o => o.Id == ou).Select(o => o.Name).FirstOrDefaultAsync(ct) : null;
        return new MyOrgDto(await queries.ManagerAsync(user, ct), await queries.DirectReportsAsync(user, ct), unit, user.PhotoKey is not null);
    }
}
