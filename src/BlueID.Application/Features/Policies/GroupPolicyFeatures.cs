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
/// <remarks>
/// <c>mayInviteGuests</c> (contract 1.49): the tenant's policy lets this owner invite guests into the group. Contract 1.61: whether members may ask to join
/// it, and how many requests wait for an answer.
/// </remarks>
public sealed record MyOwnedGroupDto(Guid Id, string DisplayName, string? Mail, DateTimeOffset? ExpiresAt, DateTimeOffset? RenewedAt, bool MayInviteGuests,
    bool AcceptsJoinRequests = false, int WaitingJoinRequests = 0);

public sealed record ListMyOwnedGroups : IRequest<IReadOnlyList<MyOwnedGroupDto>>;

/// <summary>Contract 1.28: an owner renews their group.</summary>
public sealed record RenewMyGroup(Guid Id) : IRequest<GroupExpirationDto>;

public sealed class GroupExpiryHandlers(BlueIdDbContext db, GroupExpiry expiry, ICurrentUser me, Security.AdminReach reach,
    Application.Guests.GuestInvitationRules guestRules, Security.PrivilegedGroups privileged) :
    IRequestHandler<GetGroupExpiration, GroupExpirationDto>, IRequestHandler<RenewGroup, GroupExpirationDto>,
    IRequestHandler<ListMyOwnedGroups, IReadOnlyList<MyOwnedGroupDto>>, IRequestHandler<RenewMyGroup, GroupExpirationDto>
{
    public async Task<GroupExpirationDto> Handle(GetGroupExpiration r, CancellationToken ct)
    {
        await reach.GroupAsync(Security.Permissions.GroupsRead, r.Id, ct);
        return await expiry.OfAsync(me.TenantId, r.Id, ct);
    }

    public async Task<GroupExpirationDto> Handle(RenewGroup r, CancellationToken ct)
    {
        await reach.GroupAsync(Security.Permissions.GroupsWrite, r.Id, ct);
        return await expiry.RenewAsync(me.TenantId, r.Id, me.Actor, ct);
    }

    public async Task<IReadOnlyList<MyOwnedGroupDto>> Handle(ListMyOwnedGroups r, CancellationToken ct)
    {
        var groups = await (from o in db.GroupOwners.IgnoreQueryFilters()
                            join g in db.Groups.IgnoreQueryFilters() on o.GroupId equals g.Id
                            where o.UserId == me.UserId && o.TenantId == me.TenantId && o.DeletedAt == null && g.DeletedAt == null
                            select g).AsNoTracking().Distinct().ToListAsync(ct);
        var result = new List<MyOwnedGroupDto>();
        var invite = groups.Count > 0 && await guestRules.OwnerMayInviteAsync(me.TenantId, me.UserId, ct);
        var groupIds = groups.Select(g => g.Id).ToList();
        var waiting = await GroupJoinRequests.Waiting(db, DateTimeOffset.UtcNow).Where(x => groupIds.Contains(x.GroupId)).GroupBy(x => x.GroupId)
            .Select(x => new { x.Key, Count = x.Count() }).ToDictionaryAsync(x => x.Key, x => x.Count, ct);
        foreach (var g in groups.OrderBy(g => g.DisplayName, StringComparer.CurrentCulture).ThenBy(g => g.Id))
        {
            var (e, _) = await expiry.OfAsync(me.TenantId, g, ct);
            var mayInvite = invite && g.Membership == GroupMembership.Assigned && g.Source == UserSource.Local && !await privileged.IsPrivilegedAsync(me.TenantId, g.Id, ct);
            result.Add(new MyOwnedGroupDto(g.Id, g.DisplayName, g.Mail, e.ExpiresAt, g.RenewedAt, mayInvite, g.AcceptsJoinRequests, waiting.GetValueOrDefault(g.Id)));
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

/// <summary>Contract 1.29 (B-23): one auto-claim rule — the resource (its identifier) and the SKU of it a member gets.</summary>
public sealed record AutoClaimRuleDto(string Resource, string Sku);

/// <summary>Contract 1.29 (B-23, docs/00 D68): licence auto-claim policy of the tenant.</summary>
public sealed record LicenseAutoClaimPolicyDto(bool Enabled, IReadOnlyList<AutoClaimRuleDto> Rules);

public sealed record GetLicenseAutoClaimPolicy : IRequest<LicenseAutoClaimPolicyDto>;

/// <summary><paramref name="Resource"/> is optional; when given it must be the resource of <paramref name="Sku"/>.</summary>
public sealed record AutoClaimRuleBody(string? Resource, string? Sku);

/// <summary>The whole policy is sent; left-out rules = none.</summary>
public sealed record SetLicenseAutoClaimPolicy(bool Enabled, IReadOnlyList<AutoClaimRuleBody>? Rules) : IRequest<LicenseAutoClaimPolicyDto>;

public sealed class LicenseAutoClaimPolicyHandlers(PolicyReader policies, IDirectoryWriter writer, Licensing licensing, BlueIdDbContext db, ICurrentUser me) :
    IRequestHandler<GetLicenseAutoClaimPolicy, LicenseAutoClaimPolicyDto>, IRequestHandler<SetLicenseAutoClaimPolicy, LicenseAutoClaimPolicyDto>
{
    public async Task<LicenseAutoClaimPolicyDto> Handle(GetLicenseAutoClaimPolicy r, CancellationToken ct) =>
        await DtoAsync(await policies.LicenseAutoClaimAsync(me.TenantId, ct), ct);

    public async Task<LicenseAutoClaimPolicyDto> Handle(SetLicenseAutoClaimPolicy r, CancellationToken ct)
    {
        var rules = r.Rules ?? [];
        var resources = await ResourcesBySkuAsync(ct);
        var errors = new List<FieldError>();
        for (var i = 0; i < rules.Count; i++)
        {
            if (string.IsNullOrEmpty(rules[i].Sku))
            {
                errors.Add(new FieldError($"rules[{i}].sku", "license_sku_unknown"));
            }
            else if (rules[i].Resource is { Length: > 0 } given && resources.TryGetValue(rules[i].Sku!, out var actual) && !string.Equals(given, actual, StringComparison.Ordinal))
            {
                errors.Add(new FieldError($"rules[{i}].resource", "policy_value_invalid"));
            }
        }

        if (errors.Count > 0)
        {
            throw new ValidationFailedException(errors);
        }

        return await DtoAsync(await writer.SetLicenseAutoClaimPolicyAsync(me.TenantId, r.Enabled, [.. rules.Select(x => x.Sku!)], me.Actor, ct), ct);
    }

    private async Task<LicenseAutoClaimPolicyDto> DtoAsync(LicenseAutoClaimPolicy p, CancellationToken ct)
    {
        var resources = await ResourcesBySkuAsync(ct);
        return new LicenseAutoClaimPolicyDto(p.Enabled, [.. p.Skus.Select(s => new AutoClaimRuleDto(resources.GetValueOrDefault(s, ""), s))]);
    }

    /// <summary>SKU → identifier of the resource it belongs to.</summary>
    private async Task<Dictionary<string, string>> ResourcesBySkuAsync(CancellationToken ct)
    {
        var owners = await licensing.SkuOwnersAsync(ct);
        var ids = owners.Values.Distinct().ToList();
        var identifiers = await db.ApiResources.IgnoreQueryFilters().AsNoTracking().Where(x => ids.Contains(x.Id)).ToDictionaryAsync(x => x.Id, x => x.Identifier, ct);
        return owners.Where(o => identifiers.ContainsKey(o.Value)).ToDictionary(o => o.Key, o => identifiers[o.Value], StringComparer.Ordinal);
    }
}

/// <summary>Contract 1.30 (B-24, docs/00 D69): the tenant's optional profile fields, with the policy's ETag.</summary>
public sealed record ProfileFieldPolicyResult(Features.Me.ProfileFieldsDto Policy, string ETag);

public sealed record GetProfileFieldPolicy : IRequest<ProfileFieldPolicyResult>;

public sealed record SetProfileFieldPolicyBody(bool Pronouns, bool NamePronunciation);

public sealed record SetProfileFieldPolicy(SetProfileFieldPolicyBody Body, string? IfMatch) : IRequest<ProfileFieldPolicyResult>;

public sealed class ProfileFieldPolicyHandlers(PolicyReader policies, IDirectoryWriter writer, ICurrentUser me) :
    IRequestHandler<GetProfileFieldPolicy, ProfileFieldPolicyResult>, IRequestHandler<SetProfileFieldPolicy, ProfileFieldPolicyResult>
{
    public async Task<ProfileFieldPolicyResult> Handle(GetProfileFieldPolicy r, CancellationToken ct)
    {
        // No row yet reads as defaults with an empty version: the same fixed ETag as no row.
        var p = await policies.ProfileFieldsAsync(me.TenantId, ct);
        return new ProfileFieldPolicyResult(new Features.Me.ProfileFieldsDto(p.Pronouns, p.NamePronunciation), DirectoryWriter.PolicyETag(p));
    }

    public async Task<ProfileFieldPolicyResult> Handle(SetProfileFieldPolicy r, CancellationToken ct)
    {
        var p = await writer.SetProfileFieldPolicyAsync(me.TenantId, r.Body.Pronouns, r.Body.NamePronunciation, r.IfMatch, me.Actor, ct);
        return new ProfileFieldPolicyResult(new Features.Me.ProfileFieldsDto(p.Pronouns, p.NamePronunciation), DirectoryWriter.PolicyETag(p));
    }
}

/// <summary>
/// Contract 1.52 (B-44, docs/00 D130): the profile card. <paramref name="Fields"/> what products show, in order; <paramref name="IsDefault"/> the
/// organisation has not chosen; <paramref name="Available"/> every field it may choose.
/// </summary>
public sealed record ProfileCardPolicyDto(IReadOnlyList<string> Fields, bool IsDefault, IReadOnlyList<ProfileCardChoice> Available);

/// <param name="Label">The display name of an extension attribute; null for the built-in fields.</param>
public sealed record ProfileCardChoice(string Name, string? Label, string Type);

public sealed record ProfileCardPolicyResult(ProfileCardPolicyDto Policy, string ETag);

public sealed record GetProfileCardPolicy : IRequest<ProfileCardPolicyResult>;

/// <param name="Fields">Null = the usual fields again; empty = only the name and the photo.</param>
public sealed record SetProfileCardBody(IReadOnlyList<string>? Fields);

public sealed record SetProfileCardPolicy(SetProfileCardBody Body, string? IfMatch) : IRequest<ProfileCardPolicyResult>;

public sealed class ProfileCardPolicyHandlers(PolicyReader policies, BlueIdDbContext db, IDirectoryWriter writer, ICurrentUser me) :
    IRequestHandler<GetProfileCardPolicy, ProfileCardPolicyResult>, IRequestHandler<SetProfileCardPolicy, ProfileCardPolicyResult>
{
    public async Task<ProfileCardPolicyResult> Handle(GetProfileCardPolicy r, CancellationToken ct) => await ResultAsync(await policies.ProfileFieldsAsync(me.TenantId, ct), ct);

    public async Task<ProfileCardPolicyResult> Handle(SetProfileCardPolicy r, CancellationToken ct) =>
        await ResultAsync(await writer.SetProfileCardAsync(me.TenantId, r.Body.Fields, r.IfMatch, me.Actor, ct), ct);

    private async Task<ProfileCardPolicyResult> ResultAsync(ProfileFieldPolicy p, CancellationToken ct)
    {
        var extensions = await db.ExtensionAttributes.AsNoTracking().Where(x => !x.Security).OrderBy(x => x.Name).ToListAsync(ct);
        return new ProfileCardPolicyResult(new ProfileCardPolicyDto(ProfileCards.FieldsOf(p), p.CardFields is null,
            [.. ProfileCards.BuiltIn.Select(f => new ProfileCardChoice(f.Key, null, f.Value)),
             .. extensions.Select(x => new ProfileCardChoice(ProfileCards.ExtensionPrefix + x.Name, x.DisplayName, x.Type == "STRING" ? "TEXT" : x.Type))]), DirectoryWriter.PolicyETag(p));
    }
}
