using BlueID.Application.Auth;
using BlueID.Application.Common;
using BlueID.Application.Directory;
using BlueID.Application.Web;
using BlueID.Domain;
using BlueID.Infrastructure.Persistence;
using MediatR;
using Microsoft.EntityFrameworkCore;

namespace BlueID.Application.Features.Policies;

/// <summary>Contract 1.28 (B-22): the naming part of the tenant's group policy.</summary>
public sealed record GroupNamingDto(string Prefix, string Suffix, IReadOnlyList<string> BlockedWords);

/// <summary>Contract 1.28: the expiry part; <paramref name="Since"/> (read-only) = when it last changed while on.</summary>
public sealed record GroupExpirationPolicyDto(bool Enabled, int Days, string AppliesTo, IReadOnlyList<Guid> GroupIds, DateTimeOffset? Since);

/// <summary>Contract 1.28 (B-22, docs/00 D67): group naming and expiry policy of the tenant.</summary>
public sealed record GroupPolicyDto(GroupNamingDto Naming, GroupExpirationPolicyDto Expiration)
{
    public static GroupPolicyDto From(GroupPolicy p) => new(
        new GroupNamingDto(p.NamePrefix, p.NameSuffix, p.BlockedWords),
        new GroupExpirationPolicyDto(p.ExpirationEnabled, p.ExpirationDays, p.ExpirationAudience == ResetAudience.Groups ? "GROUPS" : "ALL", p.ExpirationGroupIds,
            p.ExpirationSince));
}

/// <summary>The policy with its ETag (the controller sends it as a header).</summary>
public sealed record GroupPolicyResult(GroupPolicyDto Policy, string ETag);

public sealed record GetGroupPolicy : IRequest<GroupPolicyResult>;

public sealed record GroupNamingBody(string? Prefix, string? Suffix, IReadOnlyList<string>? BlockedWords);

public sealed record GroupExpirationBody(bool Enabled, int? Days, string? AppliesTo, IReadOnlyList<Guid>? GroupIds);

/// <summary>The whole policy is sent; left-out parts take the defaults (no naming rules; expiry off, 365 days, ALL).</summary>
public sealed record SetGroupPolicyBody(GroupNamingBody? Naming, GroupExpirationBody? Expiration);

public sealed record SetGroupPolicy(SetGroupPolicyBody Body, string? IfMatch) : IRequest<GroupPolicyResult>;

public sealed class GroupPolicyHandlers(PolicyReader policies, IDirectoryWriter writer, ICurrentUser me) :
    IRequestHandler<GetGroupPolicy, GroupPolicyResult>, IRequestHandler<SetGroupPolicy, GroupPolicyResult>
{
    public async Task<GroupPolicyResult> Handle(GetGroupPolicy r, CancellationToken ct)
    {
        var p = await policies.GroupAsync(me.TenantId, ct);
        return new GroupPolicyResult(GroupPolicyDto.From(p), DirectoryWriter.GroupPolicyETag(p));
    }

    public async Task<GroupPolicyResult> Handle(SetGroupPolicy r, CancellationToken ct)
    {
        var naming = r.Body.Naming ?? new GroupNamingBody(null, null, null);
        var expiration = r.Body.Expiration ?? new GroupExpirationBody(false, null, null, null);
        var audience = (expiration.AppliesTo ?? "ALL") switch
        {
            "ALL" => ResetAudience.All,
            "GROUPS" => ResetAudience.Groups,
            _ => throw new ValidationFailedException([new FieldError("expiration.appliesTo", "policy_value_invalid")]),
        };
        var saved = await writer.SetGroupPolicyAsync(me.TenantId, new GroupPolicy
        {
            NamePrefix = naming.Prefix ?? "",
            NameSuffix = naming.Suffix ?? "",
            BlockedWords = [.. naming.BlockedWords ?? []],
            ExpirationEnabled = expiration.Enabled,
            ExpirationDays = expiration.Days ?? 365,
            ExpirationAudience = audience,
            ExpirationGroupIds = [.. expiration.GroupIds ?? []],
        }, r.IfMatch, me.Actor, ct);
        return new GroupPolicyResult(GroupPolicyDto.From(saved), DirectoryWriter.GroupPolicyETag(saved));
    }
}

/// <summary>Contract 1.28: whether a group expires and when.</summary>
public sealed record GetGroupExpiration(Guid Id) : IRequest<GroupExpirationDto>;

/// <summary>Contract 1.28: an administrator renews a group.</summary>
public sealed record RenewGroup(Guid Id) : IRequest<GroupExpirationDto>;

/// <summary>Contract 1.28: a group the signed-in person owns, with its expiry date (null: it does not expire).</summary>
public sealed record MyOwnedGroupDto(Guid Id, string DisplayName, string? Mail, DateTimeOffset? ExpiresAt, DateTimeOffset? RenewedAt);

public sealed record ListMyOwnedGroups : IRequest<IReadOnlyList<MyOwnedGroupDto>>;

/// <summary>Contract 1.28: an owner renews their group.</summary>
public sealed record RenewMyGroup(Guid Id) : IRequest<GroupExpirationDto>;

public sealed class GroupExpiryHandlers(BlueIdDbContext db, GroupExpiry expiry, ICurrentUser me) :
    IRequestHandler<GetGroupExpiration, GroupExpirationDto>, IRequestHandler<RenewGroup, GroupExpirationDto>,
    IRequestHandler<ListMyOwnedGroups, IReadOnlyList<MyOwnedGroupDto>>, IRequestHandler<RenewMyGroup, GroupExpirationDto>
{
    public Task<GroupExpirationDto> Handle(GetGroupExpiration r, CancellationToken ct) => expiry.OfAsync(me.TenantId, r.Id, ct);

    public Task<GroupExpirationDto> Handle(RenewGroup r, CancellationToken ct) => expiry.RenewAsync(me.TenantId, r.Id, me.Actor, ct);

    public async Task<IReadOnlyList<MyOwnedGroupDto>> Handle(ListMyOwnedGroups r, CancellationToken ct)
    {
        var groups = await (from o in db.GroupOwners.IgnoreQueryFilters()
                            join g in db.Groups.IgnoreQueryFilters() on o.GroupId equals g.Id
                            where o.UserId == me.UserId && o.TenantId == me.TenantId && o.DeletedAt == null && g.DeletedAt == null
                            select g).AsNoTracking().Distinct().ToListAsync(ct);
        var result = new List<MyOwnedGroupDto>();
        foreach (var g in groups.OrderBy(g => g.DisplayName, StringComparer.CurrentCulture).ThenBy(g => g.Id))
        {
            var (e, _) = await expiry.OfAsync(me.TenantId, g, ct);
            result.Add(new MyOwnedGroupDto(g.Id, g.DisplayName, g.Mail, e.ExpiresAt, g.RenewedAt));
        }

        return result;
    }

    public async Task<GroupExpirationDto> Handle(RenewMyGroup r, CancellationToken ct)
    {
        if (!await db.GroupOwners.IgnoreQueryFilters().AnyAsync(o => o.GroupId == r.Id && o.UserId == me.UserId && o.TenantId == me.TenantId && o.DeletedAt == null, ct))
        {
            throw AppException.NotFound("group_not_found");
        }

        return await expiry.RenewAsync(me.TenantId, r.Id, me.Actor, ct);
    }
}
